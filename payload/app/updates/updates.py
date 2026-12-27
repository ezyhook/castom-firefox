#!/usr/bin/env python3
"""User-side update checks, verified downloads and Flatpak transactions."""
import argparse, contextlib, ctypes, fcntl, hashlib, ipaddress, json, os, platform, re, shutil, stat, subprocess, sys, tarfile, tempfile, time, urllib.request
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent.parent
BACKEND=PROJECT/'app/core'
sys.path.insert(0,str(BACKEND))
from project_paths import ActivePaths, LEGACY_BINARY, LEGACY_CONTROLLER_LIB
import offline_sandbox
from browser_model import BROWSERS, browser_spec
BIN=LEGACY_BINARY
ADMIN=str(LEGACY_CONTROLLER_LIB/'admin.py')
RUNTIME=Path('/var/cache/castom-firefoxd')  # Verified executable cache, not session state
APP='org.mozilla.firefox'
APP_REF='app/org.mozilla.firefox/x86_64/stable'
PRIVATE_FLATPAK=BACKEND/'private-flatpak.py'
ROLLBACK_RECORD='firefox-private-previous.json'


def rollback_record(browser):
    return browser_spec(browser).key+'-private-previous.json'


def installed_browsers():
    # The private wrapper verifies the mandatory Firefox deployment first.
    refs={row.strip().removeprefix('app/') for row in
          command('/usr/bin/flatpak','list','--user','--app','--columns=ref').splitlines()}
    installed = [key for key, spec in BROWSERS.items() if spec.ref.removeprefix('app/') in refs]
    need('firefox' in installed, 'Mandatory private Firefox ref missing from application list')
    return installed


def browser_info(browser):
    return info() if browser=='firefox' else info(browser)


def runtime_refs():
    return sorted({'runtime/'+browser_info(browser)['runtime']
                   for browser in installed_browsers()})


def flatpak_args(*args):
    return ['/usr/bin/python3','-I',str(PRIVATE_FLATPAK),*map(str,args)]
API='https://api.github.com/repos/SagerNet/sing-box/releases/latest'
PROXY_PROBE_URL='https://github.com/SagerNet/sing-box/releases/latest'
PROXY_PREFLIGHT_SECONDS=40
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
    # Keep private update state with the selected application layout.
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

def release_archive(asset):
    """Reuse only an archive matching the current official release metadata."""
    paths = ActivePaths(PROJECT)
    if paths.version == 1:
        return fetch(asset['url'], asset['size'])
    from project_paths import private_directory
    digest, size = asset['sha256'], asset['size']
    need(isinstance(digest,str) and HEX.fullmatch(digest)
         and type(size) is int and 0 < size <= MAX, 'Invalid archive metadata')
    root = paths.directory('downloads')/'sing-box'
    root.mkdir(mode=0o700, exist_ok=True)
    private_directory(root)
    file = root/(digest+'.tar.gz')
    if os.path.lexists(file):
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            st = os.fstat(stream.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                 and not st.st_mode & 0o077 and st.st_nlink == 1
                 and st.st_size == size, 'Unsafe cached release archive')
            data = stream.read(size+1)
        need(len(data)==size and hashlib.sha256(data).hexdigest()==digest,
             'Cached release archive SHA256 mismatch; remove the invalid cache entry explicitly')
        return data
    data = fetch(asset['url'], size)
    need(len(data)==size and hashlib.sha256(data).hexdigest()==digest,
         'Downloaded release archive SHA256 or length mismatch')
    atomic(file,data)
    fd = os.open(root,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    return data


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

def singbox_paths():
    """Return active, previous, candidate and administrator paths for this layout."""
    if ActivePaths(PROJECT).version==2:
        active=RUNTIME/'trusted/bin/sing-box'
        return active,active.with_name('sing-box.previous'),RUNTIME/'sing-box.candidate',str(RUNTIME/'trusted/controller/admin.py')
    return BIN,BIN.with_name('sing-box.previous'),BIN.with_name('sing-box.candidate'),ADMIN


def require_update_controller(status=None):
    status=controller() if status is None else status
    if ActivePaths(PROJECT).version==2:
        previous=status.get('previous_sha256')
        active=status.get('active_sha256')
        need(status.get('storage_layout')==2 and status.get('updates')=='runtime' and
             status.get('uid')==os.getuid() and isinstance(active,str) and HEX.fullmatch(active) and
             (previous is None or isinstance(previous,str) and HEX.fullmatch(previous) and previous!=active),
             'Expected protected runtime controller')
    else:
        need(status.get('updates')=='5.7','Expected dedicated legacy update controller')
    return status


def publish_content(data,digest):
    """Publish the persistent candidate as the user; never overwrite an approved blob."""
    paths=ActivePaths(PROJECT);need(paths.version==2 and HEX.fullmatch(digest) and hashlib.sha256(data).hexdigest()==digest,
                                    'Invalid content-addressed candidate')
    root=paths.directory('bin');root.mkdir(mode=0o700,exist_ok=True)
    root=paths.directory('bin');path=root/digest
    if os.path.lexists(path):
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077 and st.st_nlink==1 and
             st.st_size==len(data) and path.read_bytes()==data,'Conflicting persistent candidate')
        return path
    fd,tmp=tempfile.mkstemp(prefix='.candidate-',dir=root)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o600);f.write(data);f.flush();os.fsync(f.fileno())
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.renameat2(-100,os.fsencode(tmp),-100,os.fsencode(path),1):
            err=ctypes.get_errno();raise OSError(err,os.strerror(err))
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:Path(tmp).unlink(missing_ok=True)
    return path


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

def validate_baseline(binary):
    """Check all supported transport and IP-mode combinations offline.

    Documentation-only addresses and synthetic credentials are never contacted.
    Even a fresh installation with zero profiles must pass this matrix.
    """
    import gateway_model
    from dns_settings import PRESETS
    count = 0
    for kind in ('SOCKS5', 'HTTP', 'HTTPS'):
        for mode in ('dual', 'ipv4'):
            for auth in (False, True):
                ep = dict(kind=kind, host='proxy.example.invalid', ip='192.0.2.1',
                          port=1081, credentials={'user':'probe','password':'probe'} if auth else None)
                cfg = gateway_model.gateway_config(ep, 1101, PRESETS['Cloudflare'], mode)
                with tempfile.TemporaryDirectory(prefix='baseline-', dir=stage_dir()) as td:
                    file = Path(td)/'gateway.json'
                    atomic(file, json.dumps(cfg).encode())
                    try:
                        offline_sandbox.run(binary, 'check', file, timeout=20)
                    except ValueError:
                        raise ValueError(f'Candidate rejected baseline: {kind}/{mode}/auth={auth}') from None
                count += 1
    return count


def profile_configs(paths, folder):
    """Enumerate every layout-2 profile; missing configs are not silently skipped."""
    root = paths.directory(folder)
    if paths.version == 1:
        for path in sorted(root.glob('*/config.json')):
            yield path, None
        return
    from project_paths import private_directory
    import manage
    model = manage.model()
    for entry in sorted(root.iterdir()):
        if folder == 'profiles' and entry.name == paths.creation_lock_name:
            continue
        private_directory(entry)
        if folder == 'archives':
            match = manage.ID.fullmatch(entry.name)
            need(match is not None, 'Invalid archive identity: ' + entry.name)
            name = match[1]
        else:
            name = model.name_check(entry.name)
        need(not any(os.path.lexists(entry / marker) for marker in
                     ('.edit-pending', '.v51-edit-pending')),
             'Interrupted profile edit: ' + entry.name)
        yield entry/'config.json', name


def read_profile_config(path, name):
    """Bounded, owner-only read of a regular layout-2 configuration."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
             and not st.st_mode & 0o077 and st.st_nlink == 1
             and 0 < st.st_size <= 65536, 'Unsafe profile config: ' + str(path))
        data = stream.read(65537)
        need(len(data) <= 65536, 'Profile config too large: ' + str(path))
    import manage
    config = manage.model().validate(json.loads(data), name)
    need('proxy_id' in config, 'Layout 2 requires catalogue proxy: ' + str(path))
    return config


def validate_configs(binary):
    from proxies import Catalogue,validate
    from dns_settings import settings
    import gateway_model as d
    paths=ActivePaths(PROJECT)
    cat=Catalogue().read(); count=0; skipped=[]
    for folder in ('profiles','archives'):
        for path,name in profile_configs(paths,folder):
            need(path.resolve()==path and path.is_file(),'Unsafe profile config: '+str(path))
            c=read_profile_config(path,name) if paths.version==2 else json.loads(path.read_text())
            pid=c.get('proxy_id')
            if pid is None and folder=='archives': skipped.append(path.parent.name); continue
            need(pid in cat,'Assign valid proxy to '+path.parent.name+' before updating')
            item=cat[pid]; v=validate(*(item[k] for k in ('name','kind','host','port','auth')))
            try: ip=str(ipaddress.IPv4Address(v['host']))
            except ValueError: ip='192.0.2.1' # parser-only check, no bootstrap or connection
            ep={'kind':v['kind'],'host':v['host'],'ip':ip,'port':v['port'],'credentials':{'user':'probe','password':'probe'} if v['auth'] else None}
            dns,mode=settings(c); cfg=d.gateway_config(ep,c['gateway_port'],dns,mode)
            with tempfile.TemporaryDirectory(prefix='cf-update-check-', dir=stage_dir() if paths.version==2 else None) as td:
                file=Path(td)/'gateway.json'; atomic(file,json.dumps(cfg).encode());
                try: offline_sandbox.run(binary,'check',file,timeout=20)
                except ValueError: raise ValueError('Candidate rejected configuration of '+path.parent.name) from None
            count+=1
    return count,skipped

def prepare():
    need(platform.machine()=='x86_64','Only x86_64 supported')
    require_update_controller();active,_,_,admin=singbox_paths()
    all_idle(); asset=latest(); current=sb_version(active)
    if VERSION.fullmatch(current): need(tuple(map(int,asset['version'].split('.'))) >= tuple(map(int,current.split('.'))),'Refusing automatic downgrade')
    p=stage_dir(); data=extract_binary(release_archive(asset),asset)
    with tempfile.TemporaryDirectory(prefix='.candidate-',dir=p) as td:
        candidate=Path(td)/'sing-box'; atomic(candidate,data,0o700)
        need(sb_version(candidate)==asset['version'],'Candidate version mismatch')
        baseline=validate_baseline(candidate) if ActivePaths(PROJECT).version==2 else 0
        count,skipped=validate_configs(candidate)
        digest=hashlib.sha256(data).hexdigest()
        if ActivePaths(PROJECT).version==2:publish_content(data,digest)
        else:atomic(p/'sing-box',data,0o700)
    atomic(p/'manifest.json',json.dumps({'version':asset['version'],'binary_sha256':digest,'archive_sha256':asset['sha256'],'checked_baseline':baseline,'checked_profiles':count,'skipped_legacy_archives':skipped},indent=2).encode())
    return f'PASS: official archive SHA256; sing-box {asset["version"]}; checked {count} profile configurations. Legacy archives skipped: {", ".join(skipped) or "none"}\nRun explicitly:\nsudo /usr/bin/python3 -I -B {admin} stage {digest}'

def proxy_available(ep, *, timeout=5):
    """Check the existing release host as the user, through this proxy only."""
    from proxies import quote
    timeout=min(5,float(timeout))
    if not 0 < timeout <= 5:
        return False
    ip=str(ipaddress.IPv4Address(ep['ip']))
    scheme={'SOCKS5':'socks5h','HTTP':'http','HTTPS':'https'}[ep['kind']]
    # Keep the HTTPS proxy certificate name while pinning its resolved address.
    host=ep['host'] if ep['kind']=='HTTPS' else ip
    options=[('proxy',f'{scheme}://{host}:{ep["port"]}'),('noproxy',''),
             ('url',PROXY_PROBE_URL),('proto','=https'),
             ('connect-timeout',str(min(2,timeout))),('max-time',str(timeout)),
             ('output','/dev/null'),('write-out','%{http_code}')]
    if ep['kind']=='HTTPS':
        options.append(('resolve',f'{host}:{ep["port"]}:{ip}'))
    if ep['credentials']:
        secret=ep['credentials']
        options.append(('proxy-user',secret['user']+':'+secret['password']))
    lines=[f'{key} = {quote(value)}' for key,value in options]
    lines+=['head','silent','fail']
    if ep['kind']!='SOCKS5':lines.append('proxytunnel')
    # No curlrc, proxy environment, redirects, TLS bypass, or argv credentials.
    try:
        result=subprocess.run(['/usr/bin/curl','-q','--config','-'],
            input='\n'.join(lines)+'\n',text=True,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=timeout,check=False,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    except (OSError,subprocess.SubprocessError):
        return False
    return result.returncode==0 and re.fullmatch(r'[23][0-9]{2}',result.stdout.strip()) is not None


UOT_TRIAL_PREFIX = 'PASS: protected candidate SOCKS and TUN with UoT v2; all required BPF filters; EXTERNAL_IP='


def udp_trial_proxies():
    """Only non-archived profiles explicitly using UoT authorize a live UDP test."""
    paths = ActivePaths(PROJECT)
    selected = set()
    for path, name in profile_configs(paths, 'profiles'):
        config = read_profile_config(path, name)
        if config.get('udp_mode') == 'uot-v2':
            selected.add(config['proxy_id'])
    return selected


def automatic_trial():
    """Preflight configured proxies before issuing exactly one protected trial."""
    from proxies import Catalogue
    from endpoint import prepare as prepare_endpoint
    from rpc import call
    udp = udp_trial_proxies()
    catalogue = Catalogue()
    with catalogue.locked():
        entries = catalogue.read()
        need(entries, 'Configure a proxy before running the protected update test')
        if udp:
            need(all(entries.get(key, {}).get('kind') == 'SOCKS5' for key in udp),
                 'Each UoT profile needs an assigned SOCKS5 proxy')
            entries = {key: entries[key] for key in udp}
        # Prefer local endpoints, then stable catalogue order. Never use direct egress.
        order = sorted(entries, key=lambda ident: (
            not entries[ident]['host'].startswith('127.'), ident))
        ep = None
        deadline = time.monotonic() + PROXY_PREFLIGHT_SECONDS
        for ident in order:
            if time.monotonic() >= deadline:break
            item = entries[ident]
            try:
                secret = catalogue.keys().get(item['secret_id']) if item['auth'] else None
                remaining = deadline - time.monotonic()
                if remaining <= 0:break
                candidate = prepare_endpoint(item, secret, timeout=min(15,remaining))
                remaining = deadline - time.monotonic()
                if remaining <= 0:break
                if not proxy_available(candidate, timeout=min(5,remaining)):
                    continue
            except (OSError,ValueError,KeyError,subprocess.SubprocessError):
                continue
            ep = candidate
            break
        if udp:
            need(ep is not None, 'No usable SOCKS5 proxy assigned to a UoT profile')
            result = call('probe-auto', endpoint=ep, udp_mode='uot-v2')
            need(isinstance(result, str) and result.startswith(UOT_TRIAL_PREFIX),
                 'Controller did not confirm the UoT v2 candidate test')
            ipaddress.IPv4Address(result[len(UOT_TRIAL_PREFIX):])
            return result
        need(ep is not None, 'No usable configured proxy for protected update test; check your proxy catalogue and retry')
        # Do not retry an uncertain privileged RPC result or expose credentials in logs.
        return call('probe-auto',endpoint=ep)


def trial(name=None):
    import backend as b,manage as m
    from proxies import Catalogue
    from endpoint import prepare as prepare_endpoint
    from rpc import call
    require_update_controller();_,_,candidate,admin=singbox_paths();all_idle()
    if ActivePaths(PROJECT).version==2:
        need(name is None,'Automatic test does not accept a profile')
        result=automatic_trial()
        with candidate.open('rb') as f:suffix=' '+hashlib.file_digest(f,'sha256').hexdigest()
        action='activate-uot' if result.startswith(UOT_TRIAL_PREFIX) else 'activate'
        return result+'\nTo activate:\nsudo /usr/bin/python3 -I -B '+admin+' '+action+suffix
    need(b.valid_name(name),'Invalid profile name')
    with m.exclusive(name):
        profile=b.read_profile(name); catalogue=Catalogue()
        with catalogue.locked():
            item=catalogue.read().get(profile['upstream']); need(item,'Assign proxy first')
            secret=catalogue.keys().get(item['secret_id']) if item['auth'] else None
            ep=prepare_endpoint(item,secret)
            result=call('probe-update',name=name,endpoint=ep,gateway=profile['gateway'],dns=profile['dns'],ip_mode=profile['ip_mode'],wayland=os.environ.get('WAYLAND_DISPLAY',''))
    suffix=''
    if ActivePaths(PROJECT).version==2:
        with candidate.open('rb') as f:suffix=' '+hashlib.file_digest(f,'sha256').hexdigest()
    return str(result)+'\nTo activate:\nsudo /usr/bin/python3 -I -B '+admin+' activate'+suffix

def info(browser='firefox'):
    spec=browser_spec(browser)
    if browser!='firefox':
        command('/usr/bin/python3','-I',PRIVATE_FLATPAK,'verify-browser',spec.key)
    def fp(opt): return command('/usr/bin/flatpak','info','--user',opt,spec.ref)
    ref=fp('--show-ref'); need(ref==spec.ref,'Unexpected browser ref')
    commit=fp('--show-commit'); need(HEX.fullmatch(commit),'Invalid installed commit')
    runtime=fp('--show-runtime'); need(re.fullmatch(r'(?:runtime/)?[A-Za-z0-9._-]+/x86_64/[A-Za-z0-9._-]+',runtime),'Invalid runtime')
    origin=fp('--show-origin'); need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',origin),'Unexpected remote name')
    need(browser=='firefox' or origin=='flathub','Unexpected LibreWolf origin')
    return dict(ref=ref,commit=commit,runtime=runtime.removeprefix('runtime/'),origin=origin,installation='castom-firefox-private')

def status():
    c=require_update_controller();f=info();binary,previous,_,_=singbox_paths()
    return 'Controller: '+str(c)+'\nFirefox: '+command('/usr/bin/flatpak','info','--user',APP_REF)+'\nSing-box: '+sb_version(binary)+'\nPath: '+str(binary)+'\nRuntime: '+f['runtime']+'\nPrevious sing-box: '+(sb_version(previous) if previous.is_file() else 'none')


def check_data():
    f=info(); remote=command('/usr/bin/flatpak','remote-info','--user','--show-commit',f['origin'],f['ref'],timeout=90)
    need(HEX.fullmatch(remote),'Invalid remote commit');a=latest();require_update_controller();current=sb_version(singbox_paths()[0])
    newer=VERSION.fullmatch(current) is not None and tuple(map(int,a['version'].split('.')))>tuple(map(int,current.split('.')))
    result={'firefox_update':remote!=f['commit'],'singbox_update':newer,'installed_commit':f['commit'],'remote_commit':remote,'installed_singbox':current,'latest_singbox':a['version'],'archive_sha256':a['sha256']}
    if 'librewolf' in installed_browsers():
        wolf=info('librewolf')
        digest=command('/usr/bin/flatpak','remote-info','--user','--show-commit',
                       wolf['origin'],wolf['ref'],timeout=90)
        need(HEX.fullmatch(digest),'Invalid LibreWolf remote commit')
        result.update(librewolf_update=digest!=wolf['commit'],
                      installed_librewolf_commit=wolf['commit'],remote_librewolf_commit=digest)
    return result

def check():
    x=check_data()
    return ('LibreWolf: '+('different remote commit available' if x['librewolf_update'] else 'up to date')+'\n' if 'librewolf_update' in x else '')+'Firefox: '+('different remote commit available' if x['firefox_update'] else 'up to date')+'\nInstalled: '+x['installed_commit']+'\nRemote: '+x['remote_commit']+'\nInstalled sing-box: '+x['installed_singbox']+'\nLatest stable sing-box: '+x['latest_singbox']+'\nArchive SHA256: '+x['archive_sha256']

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

def read_browser_rollback(browser,current):
    path=stage_dir()/rollback_record(browser)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
             and not st.st_mode&0o077 and st.st_size<=4096,'Unsafe browser rollback record')
        old=json.loads(stream.read(4097))
    need(type(old) is dict and old.get('installation')=='castom-firefox-private'
         and old.get('ref')==browser_spec(browser).ref==current['ref']
         and old.get('origin')==current['origin'] and isinstance(old.get('commit'),str)
         and HEX.fullmatch(old['commit']),'Invalid browser rollback record')
    return old


def flatpak_update(kind, *, browser='firefox'):
    all_idle(flatpak=True,all_apps=kind=='cleanup')
    if kind in BROWSERS:
        browser=kind
    spec=browser_spec(browser)
    p=stage_dir()
    if kind in BROWSERS:
        f=browser_info(browser)
        remote=command('/usr/bin/flatpak','remote-info','--user','--show-commit',f['origin'],f['ref'],timeout=90)
        need(HEX.fullmatch(remote),'Invalid remote commit')
        if remote==f['commit']: return spec.title+' is already up to date; previous rollback record preserved'
        # Publish the current commit before the Flatpak transaction. If the
        # process crashes after deployment changes, this remains a usable
        # rollback target. Do not lose an older successful rollback if the
        # transaction fails without changing the installed Firefox.
        record=p/rollback_record(browser)
        previous_record=None
        if os.path.lexists(record):
            fd=os.open(record,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                st=os.fstat(stream.fileno())
                need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                     and not st.st_mode&0o077 and st.st_nlink==1
                     and st.st_size<=4096,'Unsafe browser rollback record')
                previous_record=stream.read(4097)
        atomic(record,json.dumps(f).encode())
        observed=None
        try:
            output=command('/usr/bin/flatpak','update','--user','-y',f['ref'],timeout=1800)
            observed=browser_info(browser)
            need(observed['commit']==remote and observed['ref']==f['ref']
                 and observed['origin']==f['origin'],
                 'Browser commit after update differs from expected remote; rollback is retained')
        except Exception:
            # A nonzero Flatpak exit may still leave a changed deployment.
            # Keep the new rollback target if state cannot be confirmed.
            if observed is None:
                try: observed=browser_info(browser)
                except Exception: observed=None
            if (observed is not None and observed['commit']==f['commit']
                    and observed['ref']==f['ref'] and observed['origin']==f['origin']):
                if previous_record is None:record.unlink()
                else:atomic(record,previous_record)
            raise
        return output
    if kind=='runtime':
        before=installed_browsers()
        refs=sorted({'runtime/'+browser_info(key)['runtime'] for key in before})
        need(refs,'No private browser runtimes')
        output=command('/usr/bin/flatpak','update','--user','-y',*refs,timeout=1800)
        need(installed_browsers()==before,'Installed browser set changed during runtime update')
        for key in before: browser_info(key)
        return output
    if kind=='cleanup':
        need(sys.stdin.isatty() and sys.stdout.isatty(),'Interactive terminal required for Flatpak cleanup; use the GUI or run from a terminal')
        # Do not silently remove unused components. Let Flatpak show and confirm its transaction.
        before=installed_browsers()
        for key in before: browser_info(key)
        r=subprocess.run(flatpak_args('uninstall','--user','--unused'),timeout=1800,env={**os.environ,'LC_ALL':'C.UTF-8'})
        need(r.returncode==0,'Flatpak cleanup cancelled or failed')
        need(installed_browsers()==before,'Installed browser set changed during cleanup')
        for key in before: browser_info(key)
        return 'Flatpak cleanup dialog finished; inspect the installed runtime list'
    if kind=='rollback':
        f=browser_info(browser)
        old=read_browser_rollback(browser,f)
        output=command('/usr/bin/flatpak','update','--user','-y','--commit='+old['commit'],f['ref'],timeout=1800)
        restored=browser_info(browser)
        need(restored['commit']==old['commit'] and restored['ref']==f['ref']
             and restored['origin']==f['origin'],'Browser rollback not confirmed')
        return output
    raise ValueError('Unknown Flatpak operation')

def main():
    os.umask(0o077); need(os.getuid()!=0,'Run as normal user'); p=argparse.ArgumentParser(); p.add_argument('action',choices=['status','check','auto-check','prepare','trial','firefox','librewolf','runtime','runtimes','cleanup','rollback','rollback-librewolf']); p.add_argument('profile',nargs='?'); a=p.parse_args()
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
        elif a.action in BROWSERS:
            raise ValueError('Use app/storage/backup.py backup-update ARCHIVE.cfbackup --browser '+a.action+' to create a verified backup before updating')
        else:
            from update_guard import guard
            with guard(exclusive=True): out=flatpak_update('rollback',browser='librewolf') if a.action=='rollback-librewolf' else flatpak_update(a.action)
    print(out)

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,tarfile.TarError) as e: raise SystemExit('ERROR: '+str(e))
