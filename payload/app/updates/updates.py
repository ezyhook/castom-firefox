#!/usr/bin/env python3
"""User-side update checks, verified downloads and Flatpak transactions."""
import argparse, contextlib, fcntl, hashlib, importlib.util, ipaddress, json, os, platform, re, shutil, subprocess, sys, tarfile, tempfile, urllib.request
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent.parent
BACKEND=PROJECT/'app/core'
sys.path.insert(0,str(BACKEND))
from project_paths import ActivePaths
import offline_sandbox
BIN=Path('/usr/local/lib/castom-firefox/bin/sing-box')
ADMIN='/usr/local/lib/castom-firefoxd-v57/admin.py'
APP='org.mozilla.firefox'
APP_REF='app/org.mozilla.firefox/x86_64/stable'
PRIVATE_FLATPAK=BACKEND/'private-flatpak.py'
ROLLBACK_RECORD='firefox-private-previous.json'

def flatpak_args(*args):
    return ['/usr/bin/python3','-I',str(PRIVATE_FLATPAK),*map(str,args)]
API='https://api.github.com/repos/SagerNet/sing-box/releases/latest'
MAX=150*1024*1024
HEX=re.compile(r'[0-9a-f]{64}')
VERSION=re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')

def need(ok,msg):
    if not ok: raise ValueError(msg)

def command(*args,timeout=40):
    argv=[str(x) for x in args]
    if argv and argv[0]=='/usr/bin/flatpak': argv=flatpak_args(*argv[1:])
    r=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=timeout,env={**os.environ,'LC_ALL':'C.UTF-8'})
    if r.returncode: raise ValueError('Command failed: '+str(args[0])+'\n'+r.stdout[-3000:])
    return r.stdout.strip()

def stage_dir():
    # The old privileged update ABI is never used in layout v2.
    paths=ActivePaths(PROJECT); p=paths.directory('update-stage')
    if paths.version==2:
        # state/ exists before the marker is published; no implicit public parents.
        p.mkdir(mode=0o700,exist_ok=True)
    else: p.mkdir(mode=0o700,parents=True,exist_ok=True)
    need(p.resolve()==p and p.stat().st_uid==os.getuid() and not p.stat().st_mode&0o077,'Unsafe update stage directory')
    return p

@contextlib.contextmanager
def operation():
    fd=os.open(stage_dir()/'operation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally: os.close(fd)

def atomic(p,data,mode=0o600):
    fd,tmp=tempfile.mkstemp(prefix='.update-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
    finally: Path(tmp).unlink(missing_ok=True)

def release_asset(data):
    need(isinstance(data,dict) and data.get('draft') is False and data.get('prerelease') is False,'Stable release required')
    tag=data.get('tag_name',''); version=tag.removeprefix('v')
    need(VERSION.fullmatch(version),'Unexpected release version')
    name=f'sing-box-{version}-linux-amd64.tar.gz'
    assets=[a for a in data.get('assets',[]) if a.get('name')==name]
    need(len(assets)==1,'Official linux-amd64 archive missing')
    a=assets[0]; digest=a.get('digest') or ''
    need(digest.startswith('sha256:') and HEX.fullmatch(digest[7:]),'GitHub asset SHA256 unavailable; refusing download')
    url=f'https://github.com/SagerNet/sing-box/releases/download/{tag}/{name}'
    need(a.get('browser_download_url')==url and type(a.get('size')) is int and 0<a['size']<=MAX,'Unexpected release asset')
    return dict(version=version,sha256=digest[7:],url=url,size=a['size'],name=name)

def fetch(url,limit):
    req=urllib.request.Request(url,headers={'User-Agent':'CastomFirefox-5.7','Accept':'application/vnd.github+json' if url==API else 'application/octet-stream'})
    with urllib.request.urlopen(req,timeout=45) as response:
        need(response.geturl().startswith('https://'),'Non-HTTPS redirect rejected')
        data=response.read(limit+1)
    need(len(data)<=limit,'Download exceeds size limit')
    return data

def latest(): return release_asset(json.loads(fetch(API,4*1024*1024)))

def extract_binary(archive,asset):
    need(len(archive)==asset['size'] and hashlib.sha256(archive).hexdigest()==asset['sha256'],'Archive SHA256 or length mismatch')
    import io
    expected=asset['name'].removesuffix('.tar.gz')+'/sing-box'
    # Never extract arbitrary paths, links or extra executables from an archive.
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as t:
        result=None
        for m in t:
            if m.name!=expected: continue
            need(result is None and m.isfile() and 64<=m.size<=MAX,'Unsafe binary entry')
            with t.extractfile(m) as f: result=f.read(MAX+1)
        need(result is not None and len(result)<=MAX and result[:6]==b'\x7fELF\x02\x01' and result[18:20]==b'\x3e\x00','Linux amd64 ELF missing')
    return result

def sb_version(path):
    return offline_sandbox.version(path)

def controller():
    from rpc import call
    r=call('ping'); need(r.get('version')=='5.5','Expected controller API v5.5'); return r

def all_idle(flatpak=False,all_apps=False):
    active=command('/usr/bin/systemctl','list-units','--all','--state=active,activating,deactivating,reloading','--no-legend','--plain','castom-firefox*-*.service')
    need(not active,'Close all isolated browsers first:\n'+active)
    from rpc import call
    from backend import valid_name
    for p in ActivePaths(PROJECT).directory('profiles').glob('*/config.json'):
        need(valid_name(p.parent.name),'Unexpected profile name')
        call('idle',name=p.parent.name)
    # Managed profiles are checked above and protected by the update guard.
    # Flatpak ps is not installation-specific; do not block unrelated applications.

def model():
    spec=importlib.util.spec_from_file_location('cf57_config',HERE/'system/daemon.py'); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def validate_configs(binary):
    from proxies import Catalogue,validate
    from dns_settings import settings
    d=model(); cat=Catalogue().read(); count=0; skipped=[]
    for folder in ('profiles-v4','archives-v4'):
        for path in sorted(ActivePaths(PROJECT).wire_root(folder).glob('*/config.json')):
            need(path.resolve()==path and path.is_file(),'Unsafe profile config: '+str(path))
            c=json.loads(path.read_text()); pid=c.get('proxy_id')
            if pid is None and folder=='archives-v4': skipped.append(path.parent.name); continue
            need(pid in cat,'Assign valid proxy to '+path.parent.name+' before updating')
            item=cat[pid]; v=validate(*(item[k] for k in ('name','kind','host','port','auth')))
            try: ip=str(ipaddress.IPv4Address(v['host']))
            except ValueError: ip='192.0.2.1' # parser-only check, no bootstrap or connection
            ep={'kind':v['kind'],'host':v['host'],'ip':ip,'port':v['port'],'credentials':{'user':'probe','password':'probe'} if v['auth'] else None}
            dns,mode=settings(c); cfg=d.gateway_config(ep,c['gateway_port'],dns,mode)
            with tempfile.TemporaryDirectory(prefix='cf-update-check-') as td:
                file=Path(td)/'gateway.json'; atomic(file,json.dumps(cfg).encode());
                try: offline_sandbox.run(binary,'check',file,timeout=20)
                except ValueError: raise ValueError('Candidate rejected configuration of '+path.parent.name) from None
            count+=1
    return count,skipped

def prepare():
    ActivePaths(PROJECT).require_legacy_admin()
    need(platform.machine()=='x86_64','Only x86_64 supported')
    need(controller().get('updates')=='5.7','Install update controller first')
    all_idle(); asset=latest(); current=sb_version(BIN)
    if VERSION.fullmatch(current): need(tuple(map(int,asset['version'].split('.'))) >= tuple(map(int,current.split('.'))),'Refusing automatic downgrade')
    p=stage_dir(); data=extract_binary(fetch(asset['url'],asset['size']),asset)
    with tempfile.TemporaryDirectory(prefix='.candidate-',dir=p) as td:
        candidate=Path(td)/'sing-box'; atomic(candidate,data,0o700)
        need(sb_version(candidate)==asset['version'],'Candidate version mismatch')
        count,skipped=validate_configs(candidate)
        atomic(p/'sing-box',data,0o700)
    digest=hashlib.sha256(data).hexdigest()
    atomic(p/'manifest.json',json.dumps({'version':asset['version'],'binary_sha256':digest,'archive_sha256':asset['sha256'],'checked_profiles':count,'skipped_legacy_archives':skipped},indent=2).encode())
    return f'PASS: official archive SHA256; sing-box {asset["version"]}; checked {count} profile configurations. Legacy archives skipped: {", ".join(skipped) or "none"}\nRun explicitly:\nsudo /usr/bin/python3 -I {ADMIN} stage {digest}'

def trial(name):
    ActivePaths(PROJECT).require_legacy_admin()
    import backend as b,manage as m
    from proxies import Catalogue
    from endpoint import prepare as prepare_endpoint
    from rpc import call
    need(b.valid_name(name),'Invalid profile name')
    need(controller().get('updates')=='5.7','Install update controller first'); all_idle()
    with m.exclusive(name):
        profile=b.read_profile(name); catalogue=Catalogue()
        with catalogue.locked():
            item=catalogue.read().get(profile['upstream']); need(item,'Assign proxy first')
            secret=catalogue.keys().get(item['secret_id']) if item['auth'] else None
            ep=prepare_endpoint(item,secret)
            result=call('probe-update',name=name,endpoint=ep,gateway=profile['gateway'],dns=profile['dns'],ip_mode=profile['ip_mode'],wayland=os.environ.get('WAYLAND_DISPLAY',''))
    return str(result)+'\nTo activate:\nsudo /usr/bin/python3 -I '+ADMIN+' activate'

def info():
    def fp(opt): return command('/usr/bin/flatpak','info','--user',opt,APP_REF)
    ref=fp('--show-ref'); need(ref=='app/org.mozilla.firefox/x86_64/stable','Unexpected Firefox ref')
    commit=fp('--show-commit'); need(HEX.fullmatch(commit),'Invalid installed commit')
    runtime=fp('--show-runtime'); need(re.fullmatch(r'(?:runtime/)?[A-Za-z0-9._-]+/x86_64/[A-Za-z0-9._-]+',runtime),'Invalid runtime')
    origin=fp('--show-origin'); need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',origin),'Unexpected remote name')
    return dict(ref=ref,commit=commit,runtime=runtime.removeprefix('runtime/'),origin=origin,installation='castom-firefox-private')

def status():
    c=controller(); f=info(); ActivePaths(PROJECT).require_legacy_admin(); need(c.get('updates')=='5.7','Expected dedicated controller'); binary=BIN
    return 'Controller: '+str(c)+'\nFirefox: '+command('/usr/bin/flatpak','info','--user',APP_REF)+'\nSing-box: '+sb_version(binary)+'\nPath: '+str(binary)+'\nRuntime: '+f['runtime']+'\nPrevious sing-box: '+(sb_version(BIN.with_name('sing-box.previous')) if BIN.with_name('sing-box.previous').is_file() else 'none')

def check_data():
    f=info(); remote=command('/usr/bin/flatpak','remote-info','--user','--show-commit',f['origin'],f['ref'],timeout=90)
    need(HEX.fullmatch(remote),'Invalid remote commit'); a=latest(); c=controller(); ActivePaths(PROJECT).require_legacy_admin(); need(c.get('updates')=='5.7','Expected dedicated controller'); current=sb_version(BIN)
    newer=VERSION.fullmatch(current) is not None and tuple(map(int,a['version'].split('.')))>tuple(map(int,current.split('.')))
    return {'firefox_update':remote!=f['commit'],'singbox_update':newer,'installed_commit':f['commit'],'remote_commit':remote,'installed_singbox':current,'latest_singbox':a['version'],'archive_sha256':a['sha256']}

def check():
    x=check_data()
    return 'Firefox: '+('different remote commit available' if x['firefox_update'] else 'up to date')+'\nInstalled: '+x['installed_commit']+'\nRemote: '+x['remote_commit']+'\nInstalled sing-box: '+x['installed_singbox']+'\nLatest stable sing-box: '+x['latest_singbox']+'\nArchive SHA256: '+x['archive_sha256']

def preferences_path():
    return ActivePaths(PROJECT).setting('update-preferences.json')

def auto_enabled():
    p=preferences_path()
    try: return json.loads(p.read_text()).get('auto_check') is True
    except FileNotFoundError: return True
    except (OSError,ValueError,AttributeError): return False

def set_auto(value):
    p=preferences_path();p.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    need(not p.is_symlink() and p.parent.resolve()==p.parent,'Unsafe preferences path')
    atomic(p,json.dumps({'auto_check':bool(value)}).encode())

def flatpak_update(kind):
    all_idle(flatpak=True,all_apps=kind=='cleanup'); f=info(); p=stage_dir()
    if kind=='firefox':
        remote=command('/usr/bin/flatpak','remote-info','--user','--show-commit',f['origin'],f['ref'],timeout=90)
        need(HEX.fullmatch(remote),'Invalid remote commit')
        if remote==f['commit']: return 'Firefox is already up to date; previous rollback record preserved'
        atomic(p/ROLLBACK_RECORD,json.dumps(f).encode())
        return command('/usr/bin/flatpak','update','--user','-y',f['ref'],timeout=1800)
    if kind=='runtime': return command('/usr/bin/flatpak','update','--user','-y','runtime/'+f['runtime'],timeout=1800)
    if kind=='cleanup':
        need(sys.stdin.isatty() and sys.stdout.isatty(),'Interactive terminal required for Flatpak cleanup; use the GUI or run from a terminal')
        # Do not silently remove unused components. Let Flatpak show and confirm its transaction.
        r=subprocess.run(flatpak_args('uninstall','--user','--unused'),timeout=1800,env={**os.environ,'LC_ALL':'C.UTF-8'})
        need(r.returncode==0,'Flatpak cleanup cancelled or failed')
        return 'Flatpak cleanup dialog finished; inspect the installed runtime list'
    if kind=='rollback':
        old=json.loads((p/ROLLBACK_RECORD).read_text()); need(isinstance(old,dict) and old.get('installation')=='castom-firefox-private' and old['ref']==f['ref'] and old['origin']==f['origin'] and HEX.fullmatch(old['commit']),'Invalid rollback record')
        return command('/usr/bin/flatpak','update','--user','-y','--commit='+old['commit'],f['ref'],timeout=1800)
    raise ValueError('Unknown Flatpak operation')

def main():
    os.umask(0o077); need(os.getuid()!=0,'Run as normal user'); p=argparse.ArgumentParser(); p.add_argument('action',choices=['status','check','auto-check','prepare','trial','firefox','runtime','runtimes','cleanup','rollback']); p.add_argument('profile',nargs='?'); a=p.parse_args()
    with operation():
        if a.action=='status': out=status()
        elif a.action=='check': out=check()
        elif a.action=='auto-check':
            if not auto_enabled(): out='{}'
            else: out=json.dumps(check_data())
        elif a.action in ('prepare','trial'):
            from update_guard import guard
            with guard(exclusive=True):
                out=prepare() if a.action=='prepare' else trial(a.profile)
        elif a.action=='runtimes': out=command('/usr/bin/flatpak','list','--user','--runtime','--columns=application,arch,branch,version,size')
        elif a.action=='firefox':
            raise ValueError('Use app/storage/backup.py backup-update ARCHIVE.cfbackup to create a verified backup before updating Firefox')
        else:
            from update_guard import guard
            with guard(exclusive=True): out=flatpak_update(a.action)
    print(out)

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,tarfile.TarError) as e: raise SystemExit('ERROR: '+str(e))
