#!/usr/bin/env python3
"""Portable encrypted profile transfer; never overwrite or import proxy secrets."""
import argparse, getpass, json, os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path, PurePosixPath
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent.parent
sys.path.insert(0,str(PROJECT/'app/storage'))
import backup as b
import backup_ui as ui
from proxies import Catalogue, credentials


def profiles(manifest):
    model=b.m.model(); result=[]
    for key in manifest['entries']:
        p=PurePosixPath(key)
        if len(p.parts)==3 and p.parts[0]==b.WIRE_PROFILES and p.parts[2]=='config.json':
            name=model.name_check(p.parts[1]); prefix=b.WIRE_PROFILES+'/'+name+'/'
            entries=manifest['entries']
            if all(entries.get(prefix+x,{}).get('type')=='file' for x in b.m.FILES): result.append(name)
    return sorted(set(result))


def local_profiles():
    return [n for folder,n,_ in b.names(PROJECT) if folder==b.WIRE_PROFILES]


def local_proxies():
    return Catalogue().list()


def export_profile(path,password,name,downloads=True):
    b.m.model().name_check(name)
    p=b.safe_destination(path)
    b.need(HERE not in p.parents,'Destination cannot be inside the application transfer directory')
    info=b.updates.info()
    return b.create(p,password,selected=[name],archives=False,catalogues=False,settings=False,code=False,cache=True,downloads=downloads,components={'firefox':info})


def inspect(path,password):
    before=ui.fingerprint(path); result=b.read_snapshot(path,password)
    b.need(before==ui.fingerprint(path),'Archive changed while reading')
    b.need(profiles(result),'No transferable active profiles in archive')
    return result


def source_config(model,source,original,manifest):
    b.owned(source,stat.S_ISDIR)
    b.need(not (source/b.m.MARKER).exists(),'Interrupted edit in source profile')
    c=model.validate(json.loads(b.m.regular(source/'config.json').read_text()),original)
    b.need(json.loads(b.m.regular(source/'sing-box-dns.json').read_text())==model.gateway(c),'Invalid managed DNS template in source')
    oldhome=b.snapshot_home(manifest,original)
    b.need(b.m.regular(source/'home/firefox/user.js').read_text()==model.preferences(c,oldhome),'Source managed user.js differs; repair on original installation first')
    return c


def choose_port(model,c,requested=None):
    # Hold the profile creation lock across selection and publication.
    candidates=[requested] if requested is not None else range(1101,1200)
    for port in candidates:
        b.need(type(port) is int and 1101<=port<=1199,'Gateway port must be 1101..1199')
        c['gateway_port']=port
        try: model.check_port(c)
        except ValueError as e:
            if not str(e).startswith('Gateway port already assigned'):raise
            if requested is not None:raise
            continue
        if b.m.command(['ss','-H','-ltn',f'sport = :{port}']).strip():
            if requested is not None: raise ValueError('Gateway port already listening')
            continue
        return port
    raise ValueError('No free gateway port')


def import_profile(path,password,original,name,proxy,port=None,expected=None):
    model=b.m.model();model.name_check(original);model.name_check(name)
    b.password_bytes(password)
    if expected is not None:b.need(ui.fingerprint(path)==expected,'Archive changed; read it again')
    # Private staging under encrypted project home, outside managed profile root.
    base=b.backup_root(PROJECT);base.mkdir(mode=0o700,exist_ok=True);b.owned(base,stat.S_ISDIR)
    b.need(not base.stat().st_mode&0o077,'backups must be private (0700)')
    stage=Path(tempfile.mkdtemp(prefix='.cf-import-',dir=base))
    final=b.m.ROOT/name
    try:
        result=b.read_snapshot(path,password,stage,b.WIRE_PROFILES+'/'+original)
        if expected is not None:b.need(ui.fingerprint(path)==expected,'Archive changed; read it again')
        b.need(original in profiles(result),'Profile missing from archive')
        source=stage/b.WIRE_PROFILES/original
        c=source_config(model,source,original,result)
        # Never copy source proxy definitions or Keyring references.
        c.pop('upstream_port',None);c.pop('audio',None);c.pop('udp_mode',None);c.pop('http3',None);c.update(name=name,proxy_id=proxy)
        with b.offline(extra=(name,)):
            b.need(not final.exists() and not final.is_symlink(),'Profile already exists; choose a different name')
            cat=Catalogue();entries=cat.read();b.need(proxy in entries,'Choose an existing local proxy')
            entry=entries[proxy]
            if entry['auth']:
                secret=cat.keys().get(entry['secret_id']);credentials(secret['user'],secret['password'],entry['kind']);del secret
            choose_port(model,c,port);b.m.validate_target(model,c)
            # Keep only browser HOME, regenerate all three managed files locally.
            target=stage/'new';target.mkdir(mode=0o700)
            home=source/'home';b.owned(home,stat.S_ISDIR);b.owned(home/'firefox',stat.S_ISDIR)
            home.rename(target/'home')
            for sub in ('Downloads','.cache','.config','.local/share','.local/state'):
                (target/'home'/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
            for lock in ('lock','.parentlock','parent.lock'):
                p=target/'home/firefox'/lock
                if p.exists():b.need(p.is_file() and not p.is_symlink(),'Unexpected Firefox lock');p.unlink()
            b.m.atomic(target/'config.json',b.m.encoded(c));b.m.atomic(target/'sing-box-dns.json',b.m.encoded(model.gateway(c)))
            b.m.atomic(target/'home/firefox/user.js',model.preferences(c,final/'home').encode())
            b.sync_tree(target)
            b.rename2(target,final,1);b.m.syncdir(final.parent)
        return {'name':name,'port':c['gateway_port'],'proxy':proxy,'path':str(final),'source_commit':(result.get('components') or {}).get('firefox',{}).get('commit')}
    finally:shutil.rmtree(stage)


def sync_launchers():
    # Separate from transaction: a desktop problem must not report import failure.
    try:
        p=subprocess.run([sys.executable,str(PROJECT/'app/ui/desktop_entries.py'),'sync'],capture_output=True,text=True,timeout=30)
        if p.returncode:return 'Профиль сохранён. Ярлык: '+(p.stderr.strip() or p.stdout.strip())+'; нажми «Ярлыки» в менеджере.'
        return 'Ярлыки обновлены.'
    except (OSError,subprocess.SubprocessError) as e:return 'Профиль сохранён. Обнови ярлыки в менеджере: '+str(e)


def main():
    os.umask(0o077);b.need(os.getuid()!=0,'Run as normal user')
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='action',required=True)
    x=sub.add_parser('export');x.add_argument('name');x.add_argument('archive');x.add_argument('--no-downloads',action='store_true')
    x=sub.add_parser('inspect');x.add_argument('archive')
    x=sub.add_parser('import');x.add_argument('archive');x.add_argument('source');x.add_argument('name');x.add_argument('--proxy',required=True);x.add_argument('--port',type=int)
    sub.add_parser('proxies');a=p.parse_args()
    if a.action=='proxies':
        for k,v in local_proxies().items():print(k,v['name'],v['kind'],f"{v['host']}:{v['port']}")
        return
    password=getpass.getpass('Archive password: ')
    if a.action=='export':print(ui.report(export_profile(a.archive,password,a.name,not a.no_downloads)));print('PASS: export')
    elif a.action=='inspect':print(ui.report(inspect(a.archive,password)))
    else:print(json.dumps(import_profile(a.archive,password,a.source,a.name,a.proxy,a.port),indent=2));print(sync_launchers())

if __name__=='__main__':
    try:main()
    except Exception as e:raise SystemExit('ERROR: '+ui.error_text(e))
