#!/usr/bin/env python3
"""Encrypted offline snapshots; no root, no Keyring access, no arbitrary tar extraction."""
import argparse, contextlib, ctypes, getpass, hashlib, io, json, os, re, shutil, stat, subprocess, sys, tarfile, tempfile
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent.parent
sys.path.insert(0,str(PROJECT/'app/core'))
from project_paths import ActivePaths, WIRE_PROFILES, WIRE_ARCHIVES, WIRE_PROXIES, WIRE_DNS
import manage as m
from proxies import Catalogue
from dns_catalog import Catalogue as DNSCatalogue
from update_guard import guard
from browser_model import BROWSERS, browser_from_config, browser_spec
import ui_state
sys.path.insert(0,str(PROJECT/'app/updates'))
import updates

FORMAT='castom-firefox-backup-1'
FORMAT_V2='castom-firefox-backup-2'
MANIFEST='manifest.json'
DATA=(WIRE_PROFILES,WIRE_ARCHIVES,WIRE_PROXIES,WIRE_DNS,'settings','sources')
SOURCE=('app','system','bpf','VERSION','castom-firefox')
MAX_BYTES=1024**4
MAX_FILES=300000
MAX_MANIFEST=64*1024**2
HEX=re.compile('[0-9a-f]{64}')

def need(ok,msg):
    if not ok: raise ValueError(msg)

def owned(p,kind):
    s=p.lstat(); need(kind(s.st_mode) and s.st_uid==os.getuid() and p.resolve()==p,'Unsafe file or directory: '+str(p)); return s

def backup_root(project=None):
    return ActivePaths(PROJECT if project is None else project).directory('backups')

def names(project):
    model=m.model(); result=[]
    for folder in (WIRE_PROFILES,WIRE_ARCHIVES):
        root=ActivePaths(project).wire_root(folder)
        if not root.exists() and not root.is_symlink(): continue
        owned(root,stat.S_ISDIR)
        for p in sorted(root.iterdir()):
            if folder == WIRE_PROFILES and p.name == ActivePaths(project).creation_lock_name: continue
            need(not p.name.startswith('.'),'Unfinished profile operation: '+str(p))
            if folder==WIRE_ARCHIVES:
                match=m.ID.fullmatch(p.name); need(match,'Invalid archive directory: '+str(p)); name=match[1]
            else: name=p.name
            model.name_check(name); owned(p,stat.S_ISDIR); result.append((folder,p.name,name))
    return result

@contextlib.contextmanager
def offline(extra=(),guard_held=False,ensure_dns=False):
    with contextlib.ExitStack() as stack:
        if not guard_held: stack.enter_context(guard(exclusive=True))
        updates.all_idle()
        before=names(PROJECT)
        for name in sorted({x[2] for x in before}|set(extra)):
            stack.enter_context(m.exclusive(name))
        stack.enter_context(Catalogue().locked())
        dns=ActivePaths(PROJECT).directory('dns')
        had_dns=dns.exists() or dns.is_symlink()
        if ensure_dns or had_dns:
            stack.enter_context(DNSCatalogue().locked());had_dns=True
        m.directory(m.ROOT)
        stack.enter_context(m.lock(m.ROOT/ActivePaths(PROJECT).creation_lock_name))
        need(before==names(PROJECT),'Profile list changed; retry')
        updates.all_idle()
        yield before
        need(had_dns==dns.exists(),'DNS catalogue changed; retry')

def mountpoints():
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        yield Path(re.sub(r'\\([0-7]{3})',lambda x:chr(int(x[1],8)),line.split()[4]))

def reject_mounts(root):
    for p in mountpoints(): need(p!=root and root not in p.parents,'Mounted filesystem inside data: '+str(p))

def omit(rel,cache,downloads):
    p=PurePosixPath(rel); parts=p.parts
    if parts[0]=='sources': return any(x in ('__pycache__','.git','stage') for x in parts)
    if parts[0] not in (WIRE_PROFILES,WIRE_ARCHIVES): return False
    if len(parts)<4 or parts[2]!='home': return False
    if not downloads and parts[3]=='Downloads': return True
    if parts[3] in BROWSERS and len(parts)==5 and parts[4] in ('lock','.parentlock','parent.lock'): return True
    if cache and (parts[3]=='.cache' or (parts[3] in BROWSERS and len(parts)>=5 and parts[4] in ('cache2','startupCache','shader-cache','thumbnails','crashes','minidumps'))): return True
    return False

def path_ok(name):
    need(isinstance(name,str) and 0<len(name)<=4096 and not any(ord(c)<32 or ord(c)==127 for c in name),'Invalid archive path')
    p=PurePosixPath(name)
    need(not p.is_absolute() and p.as_posix()==name and '..' not in p.parts and name not in ('.','') and p.parts[0] in DATA,'Unsafe archive path: '+name)
    return p

class HashReader:
    def __init__(self,f): self.f=f; self.hash=hashlib.sha256(); self.size=0
    def read(self,n=-1):
        b=self.f.read(n); self.hash.update(b); self.size+=len(b); return b

def tar_entry(t,src,rel,records,cache,downloads):
    path_ok(rel)
    if omit(rel,cache,downloads): return
    need(len(records)<MAX_FILES,'Too many files')
    s=src.lstat(); need(s.st_uid==os.getuid(),'Non-owned entry: '+str(src))
    need(src.resolve()==src,'Symlink refused: '+str(src))
    ti=tarfile.TarInfo(rel); ti.mtime=int(s.st_mtime); ti.uid=ti.gid=0; ti.mode=0o700 if stat.S_ISDIR(s.st_mode) else 0o600|(s.st_mode&0o100)
    if stat.S_ISDIR(s.st_mode):
        ti.type=tarfile.DIRTYPE;t.addfile(ti);records[rel]={'type':'dir'}
        for child in sorted(src.iterdir()): tar_entry(t,child,rel+'/'+child.name,records,cache,downloads)
    elif stat.S_ISREG(s.st_mode):
        need(s.st_size<=MAX_BYTES,'File too large')
        fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno()); need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns),'File changed: '+str(src))
            ti.size=s.st_size;r=HashReader(f);t.addfile(ti,r); b=os.fstat(f.fileno())
            need(r.size==s.st_size and (b.st_size,b.st_mtime_ns,b.st_ctime_ns)==(a.st_size,a.st_mtime_ns,a.st_ctime_ns),'File changed during backup: '+str(src))
        records[rel]={'type':'file','size':r.size,'sha256':r.hash.hexdigest()}
    else: raise ValueError('Special file refused: '+str(src))

def sources(selected,archives,catalogues,settings,code,entries):
    model=m.model(); valid={n for f,n,_ in entries if f==WIRE_PROFILES}
    need(selected is None or set(selected)<=valid,'Unknown selected profile')
    for folder,token,name in entries:
        if folder==WIRE_ARCHIVES and not archives: continue
        if folder==WIRE_PROFILES and selected is not None and token not in selected: continue
        p=ActivePaths(PROJECT).wire_root(folder)/token; reject_mounts(p); m.verified_files(model,p,name);yield p,folder+'/'+token
    if catalogues:
        Catalogue().read()
        if ActivePaths(PROJECT).directory('dns').exists(): DNSCatalogue().read()
        for folder in (WIRE_PROXIES,WIRE_DNS):
            p=ActivePaths(PROJECT).wire_root(folder)/'catalog.json'
            if p.exists() or p.is_symlink(): yield p,folder+'/catalog.json'
    if settings:
        profile_state=ui_state.state_path()
        for p in (profile_state, profile_state.with_name('layout-state.json'),
                  profile_state.with_name('language.json'), updates.preferences_path()):
            if p.exists() or p.is_symlink():
                p=p.parent.resolve(strict=True)/p.name
                yield p,'settings/'+p.name
    if code:
        for name in SOURCE:
            p=PROJECT/name
            if p.exists() or p.is_symlink(): reject_mounts(p);yield p,'sources/'+name

def password_bytes(password):
    need(isinstance(password,str) and 12<=len(password) and len(password.encode())<=512 and not any(c in password for c in '\n\r\x00'),'Password: 12+ characters, no newline/NUL, max 512 UTF-8 bytes')
    return password.encode()+b'\n'

@contextlib.contextmanager
def gpg_process(password, decrypt, source, target):
    # Passphrase via an anonymous pipe, not argv, environment, disk or shell.
    data=password_bytes(password)
    with tempfile.TemporaryDirectory(prefix='cf-gpg-') as home:
        r,w=os.pipe()
        try:
            os.write(w,data);os.close(w);w=-1
            args=['/usr/bin/gpg','--no-options','--homedir',home,'--batch','--no-tty','--pinentry-mode','loopback','--no-symkey-cache','--passphrase-fd',str(r),'--compress-algo','none']
            args+=['--decrypt'] if decrypt else ['--symmetric','--cipher-algo','AES256','--s2k-mode','3','--s2k-digest-algo','SHA512','--s2k-count','65011712']
            p=subprocess.Popen(args,stdin=source,stdout=target,stderr=subprocess.PIPE,pass_fds=(r,))
        finally:
            os.close(r)
            if w!=-1: os.close(w)
        try:
            yield p
        finally:
            if p.poll() is None: p.kill();p.wait()
            if p.stderr: p.stderr.close()

def finish(p,what):
    err=p.stderr.read() if p.stderr else b''; rc=p.wait(); need(rc==0,what+' failed (wrong password, damaged archive, or I/O error)')

def write_snapshot(out,password,entries,selected=None,archives=True,catalogues=True,settings=True,code=True,cache=True,downloads=True,components=None):
    records={}
    with gpg_process(password,False,subprocess.PIPE,out) as g:
        z=subprocess.Popen(['/usr/bin/zstd','-q','-3','-T1','-c'],stdin=subprocess.PIPE,stdout=g.stdin,stderr=subprocess.PIPE)
        g.stdin.close()
        try:
            with tarfile.open(fileobj=z.stdin,mode='w|',format=tarfile.PAX_FORMAT) as t:
                for p,rel in sources(selected,archives,catalogues,settings,code,entries): tar_entry(t,p,rel,records,cache,downloads)
                need(records,'No data selected')
                manifest={'format':FORMAT,'created':datetime.now(timezone.utc).isoformat(),'project':str(PROJECT),'uid':os.getuid(),'cache_excluded':cache,'downloads_included':downloads,'keyring_included':False,'components':components,'entries':records}
                if ActivePaths(PROJECT).version==2:
                    manifest.update(format=FORMAT_V2,layout=2)
                raw=json.dumps(manifest,ensure_ascii=True,sort_keys=True).encode();need(len(raw)<=MAX_MANIFEST,'Manifest too large')
                ti=tarfile.TarInfo(MANIFEST);ti.size=len(raw);ti.mode=0o600;t.addfile(ti,io.BytesIO(raw))
            z.stdin.close();finish(z,'Zstandard');finish(g,'Encryption')
        finally:
            if not z.stdin.closed:z.stdin.close()
            if z.poll() is None:z.kill();z.wait()
            z.stderr.close()
    return manifest

def safe_destination(path):
    raw=Path(path).expanduser().absolute();need(raw.name not in ('','.','..'),'Invalid destination');p=raw.parent.resolve(strict=True)/raw.name;need(p.parent.is_dir(),'Destination parent must exist')
    need(not p.exists() and not p.is_symlink(),'Destination already exists')
    paths=ActivePaths(PROJECT)
    forbidden=[PROJECT/root for root in (*SOURCE,'v5.5','v5.6','v5.7','v5.8','v5.9')]
    forbidden += [paths.directory(key) for key in ('profiles','archives','proxies','dns')]
    if paths.version==2:
        from project_paths import DIRECTORIES
        forbidden += [paths.directory(key) for key in DIRECTORIES if key not in ('backups','downloads')]
    for q in forbidden: need(q!=p and q not in p.parents,'Destination cannot be inside managed data')
    return p

def component_metadata():
    result={}
    for browser in BROWSERS:
        try:
            details=updates.browser_info(browser)
            if browser=='firefox' or details.get('ref')==browser_spec(browser).ref:
                result[browser]=details
        except (OSError,ValueError,subprocess.SubprocessError):
            continue
    return result or None


def create(path,password,guard_held=False,locked_entries=None,**options):
    password_bytes(password);p=safe_destination(path);need(p.name.endswith('.cfbackup'),'Use .cfbackup extension')
    fd,tmp=tempfile.mkstemp(prefix='.cf-backup-',dir=p.parent);tmp=Path(tmp)
    try:
        with (offline(guard_held=guard_held) if locked_entries is None else contextlib.nullcontext(locked_entries)) as entries,os.fdopen(fd,'wb') as f:
            fd=-1
            if 'components' not in options:
                # Record only the private deployment when available; backups must still work offline.
                options['components']=component_metadata()
            result=write_snapshot(f,password,entries,**options);f.flush();os.fsync(f.fileno())
        # Read back and verify encrypted output before publication.
        checked=read_snapshot(tmp,password);need(checked==result,'Backup verification mismatch')
        rename2(tmp,p,1);m.syncdir(p.parent)
        return result
    finally:
        tmp.unlink(missing_ok=True)
        if fd!=-1: os.close(fd)

def unique_manifest_fields(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,'Duplicate manifest field')
        result[key]=value
    return result


def scan_tar(stream,dest=None,select=None):
    records={}; manifest=None;total=0
    prefixes=(select,) if isinstance(select,str) else select
    with tarfile.open(fileobj=stream,mode='r|') as t:
        for ti in t:
            need(manifest is None,'Entries after manifest')
            if ti.name==MANIFEST:
                need(ti.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and 0<=ti.size<=MAX_MANIFEST,'Invalid manifest')
                with t.extractfile(ti) as f: manifest=json.load(f,object_pairs_hook=unique_manifest_fields)
                need(type(manifest) is dict,'Invalid manifest')
                continue
            path=path_ok(ti.name);need(ti.name not in records and len(records)<MAX_FILES,'Duplicate or too many entries')
            need(ti.type in (tarfile.DIRTYPE,tarfile.REGTYPE,tarfile.AREGTYPE),'Links and special entries prohibited')
            need(not any(records.get(str(parent),{}).get('type')=='file' for parent in path.parents),'File used as directory')
            target=dest.joinpath(*path.parts) if dest and (prefixes is None or any(ti.name==x or ti.name.startswith(x+'/') for x in prefixes)) else None
            if ti.isdir():
                need(ti.size==0,'Directory member must not contain data')
                records[ti.name]={'type':'dir'}
                if target:target.mkdir(mode=0o700,parents=True,exist_ok=True)
                continue
            total+=ti.size;need(0<=ti.size and total<=MAX_BYTES,'Archive exceeds extraction limit')
            h=hashlib.sha256();count=0
            if target:target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with t.extractfile(ti) as f, (target.open('xb') if target else contextlib.nullcontext()) as out:
                while data:=f.read(1024*1024):
                    h.update(data);count+=len(data)
                    if out:out.write(data)
                if out:out.flush();os.fsync(out.fileno())
            need(count==ti.size,'Truncated member')
            if target:
                target.chmod(0o600) # never automatically restore executable bits
                os.utime(target,(ti.mtime,ti.mtime))
            records[ti.name]={'type':'file','size':count,'sha256':h.hexdigest()}
    # Verify the complete hierarchy, including ancestors that appeared after
    # their children. Verify-only and selective extraction must agree.
    for name in records:
        need(not any(records.get(str(parent),{}).get('type')=='file'
                     for parent in PurePosixPath(name).parents),
             'File used as directory')
    # Drain decompressor so upstream authentication is checked even after tar EOF.
    while stream.read(1024*1024): pass
    need(type(manifest) is dict and manifest.get('format') in (FORMAT,FORMAT_V2) and manifest.get('keyring_included') is False and manifest.get('entries')==records,'Manifest or SHA256 mismatch')
    fields={'format','created','project','uid','cache_excluded','downloads_included','keyring_included','components','entries'}
    if manifest['format']==FORMAT_V2:
        need(type(manifest.get('layout')) is int and manifest['layout']==2,'Invalid snapshot layout')
        fields.add('layout')
    need(set(manifest)==fields and isinstance(manifest['project'],str) and manifest['project'].startswith('/') and not any(ord(c)<32 for c in manifest['project']) and type(manifest['uid']) is int and type(manifest['cache_excluded']) is bool and type(manifest['downloads_included']) is bool,'Invalid manifest metadata')
    components=manifest['components']
    if components is not None:
        need(type(components) is dict and components and set(components)<=BROWSERS.keys(),
             'Invalid component metadata')
        for browser, details in components.items():
            need(type(details) is dict and isinstance(details.get('commit'),str)
                 and HEX.fullmatch(details['commit'])
                 and ('ref' not in details or details['ref']==browser_spec(browser).ref),
                 'Invalid component metadata')
    datetime.fromisoformat(manifest['created'])
    return manifest

def read_snapshot(path,password,dest=None,select=None):
    raw=Path(path).expanduser().absolute();path=raw.parent.resolve(strict=True)/raw.name;owned(path,stat.S_ISREG)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    st=os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid():
        os.close(fd);raise ValueError('Unsafe archive file')
    with os.fdopen(fd,'rb') as source,gpg_process(password,True,source,subprocess.PIPE) as g:
        z=subprocess.Popen(['/usr/bin/zstd','-q','-d','-c'],stdin=g.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE);g.stdout.close()
        try:
            result=scan_tar(z.stdout,dest,select);finish(z,'Decompression');finish(g,'Authentication');return result
        finally:
            z.stdout.close()
            if z.poll() is None:z.kill();z.wait()
            z.stderr.close()

def sync_tree(root):
    for folder,dirs,files in os.walk(root,topdown=False):m.syncdir(Path(folder))

def extract(path,password,destination):
    p=safe_destination(destination)
    stage=Path(tempfile.mkdtemp(prefix='.cf-extract-',dir=p.parent))
    try:
        result=read_snapshot(path,password,stage)
        # Directory rename is non-overwriting for nonempty dirs, but explicitly
        # use Linux RENAME_NOREPLACE to reject even empty destinations.
        sync_tree(stage);rename2(stage,p,1);m.syncdir(p.parent);return result
    finally:
        if stage.exists():shutil.rmtree(stage)

def rename2(a,b,flag):
    libc=ctypes.CDLL(None,use_errno=True);fn=libc.renameat2
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(a),-100,os.fsencode(b),flag):
        err=ctypes.get_errno();raise OSError(err,os.strerror(err),str(b))

def snapshot_home(manifest,name):
    # Wire names are stable; the recorded layout selects the original managed HOME.
    m.model().name_check(name)
    root=Path(manifest['project'])
    if manifest.get('format')==FORMAT_V2:
        need(type(manifest.get('layout')) is int and manifest['layout']==2,'Invalid snapshot layout')
        return root/'data/profiles'/name/'home'
    need(manifest.get('format')==FORMAT,'Invalid snapshot format')
    return root/WIRE_PROFILES/name/'home'

def restore_managed(model,source,name,manifest):
    old=snapshot_home(manifest,name); new=ActivePaths(PROJECT).directory('profiles')/name/'home'
    if old==new:
        return m.verified_files(model,source,name)
    c=m.verified_files(model,source,name,expected_home=old)
    m.atomic(source/m.files_for(c)[2],model.preferences(c,new).encode())
    return m.verified_files(model,source,name)

def restore_profile(path,password,name,confirmation):
    model=m.model();model.name_check(name);need(confirmation==name,'Exact profile name confirmation required')
    backups=backup_root();backups.mkdir(mode=0o700,exist_ok=True);owned(backups,stat.S_ISDIR)
    need(backups.stat().st_mode&0o077==0,'backups must be private (0700)')
    stage=Path(tempfile.mkdtemp(prefix=ActivePaths(PROJECT).restore_prefix('restore'),dir=backups));keep=False
    try:
        result=read_snapshot(path,password,stage,WIRE_PROFILES+'/'+name)
        need(result.get('project')==str(PROJECT) and result.get('uid')==os.getuid(),'Different installation: use Extract, migration is not supported yet')
        source=stage/WIRE_PROFILES/name;need(source.is_dir(),'Profile absent from snapshot')
        if ActivePaths(PROJECT).version == 2:
            rename2(stage/WIRE_PROFILES,stage/'profiles',1)
            source=stage/'profiles'/name
        with offline(extra=(name,)):
            c=restore_managed(model,source,name,result);m.validate_target(model,c)
            need('proxy_id' in c,'Legacy profile needs migration first')
            for sub in ('Downloads','.cache','.config','.local/share','.local/state'):
                (source/'home'/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
            sync_tree(source)
            final=m.ROOT/name
            if final.exists() or final.is_symlink():
                owned(final,stat.S_ISDIR);reject_mounts(final)
                m.require_same_browser(m.verified_files(model,final,name),c)
                # Preserve the old directory even if fsync fails or process is interrupted.
                keep=True;rename2(source,final,2);m.syncdir(final.parent);m.syncdir(source.parent)
                return 'RESTORED: '+str(final)+'\nPREVIOUS PROFILE: '+str(source)
            rename2(source,final,1);m.syncdir(final.parent);return 'RESTORED: '+str(final)
    finally:
        if not keep:shutil.rmtree(stage)

def rollback_profile(token,name,confirmation):
    model=m.model();model.name_check(name);need(confirmation==name,'Exact profile name confirmation required')
    need(re.fullmatch(re.escape(ActivePaths(PROJECT).restore_prefix('restore'))+r'[a-z0-9_]{8}',token),'Invalid rollback directory ID')
    stage=owned(backup_root()/token,stat.S_ISDIR)
    source=backup_root()/token/('profiles' if ActivePaths(PROJECT).version == 2 else WIRE_PROFILES)/name
    with offline(extra=(name,)):
        final=m.ROOT/name
        for p in (source,final):owned(p,stat.S_ISDIR);reject_mounts(p);m.verified_files(model,p,name)
        c=m.verified_files(model,source,name);m.require_same_browser(m.verified_files(model,final,name),c);m.validate_target(model,c)
        need('proxy_id' in c,'Legacy profile needs migration first')
        rename2(source,final,2);m.syncdir(source.parent);m.syncdir(final.parent)
    return 'ROLLED BACK: '+str(final)+'\nPREVIOUS PROFILE: '+str(source)

def restore_archive(path,password,token,confirmation):
    match=m.ID.fullmatch(token);need(match and token==confirmation,'Exact archive ID confirmation required')
    name=match[1];model=m.model();model.name_check(name)
    backups=backup_root();backups.mkdir(mode=0o700,exist_ok=True);owned(backups,stat.S_ISDIR)
    need(backups.stat().st_mode&0o077==0,'backups must be private (0700)')
    stage=Path(tempfile.mkdtemp(prefix=ActivePaths(PROJECT).restore_prefix('archive'),dir=backups))
    try:
        result=read_snapshot(path,password,stage,WIRE_ARCHIVES+'/'+token)
        need(result.get('project')==str(PROJECT) and result.get('uid')==os.getuid(),'Different installation: use Extract')
        source=stage/WIRE_ARCHIVES/token;need(source.is_dir(),'Archive absent from snapshot')
        with offline(extra=(name,)):
            restore_managed(model,source,name,result)
            for sub in ('Downloads','.cache','.config','.local/share','.local/state'):(source/'home'/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
            sync_tree(source)
            final=m.directory(m.ARCHIVE)/token
            rename2(source,final,1);m.syncdir(final.parent)
        return 'RESTORED ARCHIVE: '+str(final)
    finally:shutil.rmtree(stage)

def restore_catalogues(path,password,confirmation):
    need(confirmation=='MERGE','Type MERGE to confirm non-destructive catalogue merge')
    backups=backup_root();backups.mkdir(mode=0o700,exist_ok=True);owned(backups,stat.S_ISDIR)
    need(backups.stat().st_mode&0o077==0,'backups must be private (0700)')
    stage=Path(tempfile.mkdtemp(prefix=ActivePaths(PROJECT).restore_prefix('catalog'),dir=backups));keep=False
    try:
        result=read_snapshot(path,password,stage,(WIRE_PROXIES,WIRE_DNS))
        need(result.get('project')==str(PROJECT) and result.get('uid')==os.getuid(),'Different installation: use Extract')
        if ActivePaths(PROJECT).version == 2:
            for old,new in ((WIRE_PROXIES,'proxies'),(WIRE_DNS,'dns')):
                if (stage/old).exists():rename2(stage/old,stage/new,1)
            pairs=[(Catalogue(),Catalogue(stage/'proxies')), (DNSCatalogue(),DNSCatalogue(stage/'dns'))]
        else:
            pairs=[(Catalogue(),Catalogue(stage/WIRE_PROXIES)), (DNSCatalogue(),DNSCatalogue(stage/WIRE_DNS))]
        found=[(live,incoming) for live,incoming in pairs if (incoming.root/'catalog.json').is_file()]
        need(found,'No catalogues in backup')
        with offline(ensure_dns=any(isinstance(a,DNSCatalogue) for a,b in found)):
            plans=[]
            for live,incoming in found:
                current=live.read();old=incoming.read()
                for key in old.keys()&current.keys():need(old[key]==current[key],'Catalogue conflict: '+key+'; no changes made')
                if isinstance(live,Catalogue):
                    # Preserve existing records, but never merge a new ambiguous name.
                    names={entry['name'].strip().casefold() for entry in current.values()}
                    for key in sorted(old.keys()-current.keys()):
                        name=old[key]['name'].strip()
                        need(name.casefold() not in names,'Proxy name conflict: '+name+'; proxy names must be unique before merging; no changes made')
                        names.add(name.casefold())
                combined={**current,**old}
                # Validate combined data against the existing catalogue reader,
                # including count limits and DNS case-insensitive duplicates.
                incoming.write(combined);incoming.read()
                target=live.root/'catalog.json'
                prev=target.read_bytes() if target.exists() else None
                if combined!=current:plans.append((target,prev,m.encoded(combined)))
            olddir=stage/'previous';olddir.mkdir(mode=0o700)
            for target,prev,new in plans:
                if prev is not None:m.atomic(olddir/(target.parent.name+'.json'),prev)
            done=[];keep=True
            try:
                for target,prev,new in plans:
                    done.append((target,prev));m.atomic(target,new)
            except BaseException:
                for target,prev in reversed(done):
                    if prev is None:target.unlink(missing_ok=True);m.syncdir(target.parent)
                    else:m.atomic(target,prev)
                raise
        return 'MERGED: '+str(len(plans))+' catalogues; old values: '+str(olddir)+'; Keyring secrets not restored'
    finally:
        if not keep:shutil.rmtree(stage)

def summary(result):
    e=result['entries']; return '\n'.join([f"FORMAT: {result['format']}",f"CREATED: {result['created']}",f"PROJECT: {result['project']}",f"FILES: {sum(v['type']=='file' for v in e.values())}",f"BYTES: {sum(v.get('size',0) for v in e.values())}",'KEYRING: excluded', 'FIREFOX COMMIT: '+str((result.get('components') or {}).get('firefox',{}).get('commit','not recorded')), *(['LIBREWOLF COMMIT: '+result['components']['librewolf']['commit']] if 'librewolf' in (result.get('components') or {}) else []), 'PROFILES: '+', '.join(sorted({PurePosixPath(n).parts[1] for n in e if n.startswith(WIRE_PROFILES+'/')})), 'ARCHIVES: '+', '.join(sorted({PurePosixPath(n).parts[1] for n in e if n.startswith(WIRE_ARCHIVES+'/')})), 'ROOTS: '+', '.join(sorted({PurePosixPath(n).parts[0] for n in e}))])

def backup_then_update(path,password,browser='firefox'):
    spec=browser_spec(browser)
    with updates.operation(),guard(exclusive=True):
        updates.all_idle(flatpak=True)
        with offline(guard_held=True) as entries:
            components=component_metadata() or {}
            components[spec.key]=updates.browser_info(spec.key)
            result=create(path,password,guard_held=True,locked_entries=entries,components=components)
            print('VERIFIED BACKUP: '+str(path),flush=True)
            return updates.flatpak_update(spec.key)

def main():
    os.umask(0o077);need(os.getuid()!=0,'Run as normal user')
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    for action in ('create','verify','extract','restore-profile','restore-archive','restore-catalogues','backup-update'):
        a=sub.add_parser(action);a.add_argument('archive')
        if action=='create':
            a.add_argument('--profile',action='append');a.add_argument('--no-archives',action='store_true');a.add_argument('--no-catalogues',action='store_true');a.add_argument('--no-settings',action='store_true');a.add_argument('--no-code',action='store_true');a.add_argument('--include-cache',action='store_true');a.add_argument('--no-downloads',action='store_true')
        elif action=='backup-update':a.add_argument('--browser',choices=tuple(BROWSERS),default='firefox')
        elif action=='extract':a.add_argument('destination')
        elif action in ('restore-profile','restore-archive'):a.add_argument('name');a.add_argument('--confirm',required=True)
        elif action=='restore-catalogues':a.add_argument('--confirm',required=True)
    rb=sub.add_parser('rollback-profile');rb.add_argument('token');rb.add_argument('name');rb.add_argument('--confirm',required=True)
    a=p.parse_args()
    if a.action=='rollback-profile':
        print(rollback_profile(a.token,a.name,a.confirm));print('PASS: rollback-profile');return
    need(sys.stdin.isatty(),'Password requires interactive terminal (or use GUI)');pw=getpass.getpass('Backup password: ')
    if a.action in ('create','backup-update'):need(pw==getpass.getpass('Repeat password: '),'Passwords differ')
    if a.action=='create': print(summary(create(a.archive,pw,selected=a.profile,archives=not a.no_archives,catalogues=not a.no_catalogues,settings=not a.no_settings,code=not a.no_code,cache=not a.include_cache,downloads=not a.no_downloads)))
    elif a.action=='verify': print(summary(read_snapshot(a.archive,pw)))
    elif a.action=='extract': print(summary(extract(a.archive,pw,a.destination)))
    elif a.action=='restore-profile':print(restore_profile(a.archive,pw,a.name,a.confirm))
    elif a.action=='restore-archive':print(restore_archive(a.archive,pw,a.name,a.confirm))
    elif a.action=='restore-catalogues':print(restore_catalogues(a.archive,pw,a.confirm))
    else: print(backup_then_update(a.archive,pw,a.browser))
    print('PASS: '+a.action)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,tarfile.TarError,subprocess.SubprocessError) as e:raise SystemExit('ERROR: '+str(e))
