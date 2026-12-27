#!/usr/bin/python3 -I
"""Explicit root actions for RC3. No downloaded executable is run as root."""
import contextlib, ctypes, fcntl, hashlib, json, os, pwd, re, shutil, socket, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
# Frozen RC3 compatibility paths. No layout-2 code is executed from them.
# Root helper intentionally does not import the mutable user path contract.
LEGACY_LIB=Path('/usr/local/lib/castom-firefoxd-v57')
LEGACY_BASE=Path('/usr/local/lib/castom-firefox')
LEGACY_BIN=LEGACY_BASE/'bin/sing-box'
LEGACY_CONF=Path('/etc/castom-firefoxd-v52.json')
UNIT=Path('/etc/systemd/system/castom-firefoxd.service')
POLICY=Path('/usr/share/polkit-1/actions/io.github.castomfirefox.admin.policy')
POLICY_DATA=b'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.github.castomfirefox.admin">
    <description>Manage the protected Castom Firefox gateway</description>
    <message>Administrator authentication is required to manage sing-box</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/var/cache/castom-firefoxd/trusted/controller/admin.py</annotate>
  </action>
</policyconfig>
'''
DROP=UNIT.with_name(UNIT.name+'.d')
SERVICE=UNIT.name
RUN=Path('/run/castom-firefoxd')
CACHE=Path('/var/cache/castom-firefoxd')
LEGACY_PIN=Path('/sys/fs/bpf/castom_firefoxd_v55')
LEGACY_DATA_ROOTS=('profiles-v4','archives-v4','proxy-catalog','dns-catalog','deleted-v4','backups','v5.7/stage')
RUNTIME_PIN=Path('/sys/fs/bpf/castom_firefoxd')
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}
MAX=150*1024*1024
EXPECTED={'version':'5.5','updates':'5.7','gateway_security':'dynamic-uid-v2','performance':'batched-status-v1','gateway_audit':'cooperative-v1','relay_logging':'warning-v1'}
# Pinned against the controller already verified on Ubuntu, not a mutable manifest.
PINS={'admin.py': 'd80fdc5e5cef38d9c142aab3cb217565dfeacfc87a398d96a2fe48d6236a8356', 'daemon.py': 'c021936f9c7aba36b19491caf6be9026eb578c8a8d683634249b5cf77ecf69ed', 'dns-template.json': 'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924', 'dns_settings.py': '841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c', 'filter.c': '55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790', 'start-gateway.py': '3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e'}
# Independent reviewed pins for the new runtime controller. Legacy pins above
# stay unchanged for exact verification of RC3 installations and rollback.
RUNTIME_PINS={'admin.py': '95b116ae494e01a50ea4fb245b5d9a114c8d22d3e403b709d0fc33a7d3be4afa', 'daemon.py': 'ca31946280d866b5b49c70b6f86df2df57d8ef5ff423e49ca7476a7d295b45e8', 'dns-template.json': 'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924', 'dns_settings.py': '841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c', 'filter.c': '55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790', 'start-gateway.py': '3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e', 'bootstrap.py': '3f4ecafcf6b6a71f9625b8180f4fbe136ac059213104e86056d8b8bf6a4f766f'}
BOOTSTRAP_PIN='3f4ecafcf6b6a71f9625b8180f4fbe136ac059213104e86056d8b8bf6a4f766f'
RUNTIME_EXPECTED=dict(EXPECTED, updates='runtime', storage_layout=2)

def runtime_expected(record):
    # Old exact authorizations remain verifiable during rollback, but the
    # newly approved controller must advertise the new browser contract.
    expected=dict(RUNTIME_EXPECTED)
    if record['sources'] in (RUNTIME_PINS, dict(RUNTIME_PINS, **{'daemon.py': 'c3ee435b0faf26daaa52b9b5e48893189994997af5f6070469169c1f4cb17d4c'})):
        expected.update(browser_contract=1,browsers=['firefox','librewolf'])
    return expected

LEGACY_UNIT_DATA=b'''[Unit]
Description=Castom Firefox restricted network controller
After=local-fs.target
RequiresMountsFor=/sys/fs/bpf

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I /usr/local/lib/castom-firefoxd-v57/daemon.py
User=root
Group=root
UMask=0077
RuntimeDirectory=castom-firefoxd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
LimitCORE=0

[Install]
WantedBy=multi-user.target
'''

def need(ok,msg):
    if not ok:raise ValueError(msg)

def sha(data):return hashlib.sha256(data).hexdigest()
def exists(p):return os.path.lexists(p)

def protected(p,directory=False):
    for i in (p,*p.parents):
        st=i.lstat();want_dir=i!=p or directory
        need((stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode)) and st.st_uid==0 and not st.st_mode&0o022,'Unsafe privileged path: '+str(i))
    return p

def run(tool,*args):
    exe=shutil.which(tool,path=ENV['PATH']);need(exe,'Missing '+tool)
    return subprocess.run([exe,*map(str,args)],env=ENV,cwd='/',text=True,capture_output=True,check=True,timeout=90).stdout.strip()

def read_file(path,owners,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid in owners and not s.st_mode&0o022 and 0<s.st_size<=limit,'Unsafe input: '+str(path));data=f.read(limit+1)
    need(len(data)<=limit,'Input exceeds limit');return data

def sources(uid):
    out={}
    for name,digest in PINS.items():
        data=read_file(HERE/'payload/system/controller'/name,{uid,0},1024*1024)
        need(sha(data)==digest,'Controller source mismatch: '+name);out[name]=data
    return out

def binary(path,uid,digest):
    need(re.fullmatch(r'[0-9a-f]{64}',digest) and path.is_absolute() and path.resolve()==path,'Invalid binary path or checksum')
    data=read_file(path,{uid,0},MAX)
    need(len(data)>=64 and data[:6]==b'\x7fELF\x02\x01' and data[18:20]==b'\x3e\x00','Expected Linux amd64 ELF')
    need(sha(data)==digest,'Sing-box checksum differs from explicit approval')
    return data

def put(p,data,mode):
    protected(p.parent,True);need(not exists(p),'Refusing existing path: '+str(p))
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
    except BaseException:
        p.unlink(missing_ok=True);raise

def project_check(project,uid,legacy=False):
    need(project.is_absolute() and project.resolve()==project and re.fullmatch(r'/[A-Za-z0-9_./-]+',str(project)),'Invalid project path')
    st=project.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and not st.st_mode&0o022,'Unsafe project ownership')
    need(read_file(project/'VERSION',{uid},100) in ((b'6.0-rc3\n',b'6.0-rc2\n') if legacy else (b'6.0-rc3\n',)),'Expected RC3 application project')

def idle():
    need(not run('systemctl','list-units','--all','--state=active,activating,deactivating,reloading','--no-legend','--plain','castom-firefox*-*.service'),'Close all isolated browsers first')
    need(not any(x.split()[0].startswith('castom-firefox') for x in run('ip','netns','list').splitlines() if x.strip()),'Existing profile namespace; clean up with controller first')
    if (RUN/'runs').exists():need(not any((RUN/'runs').iterdir()),'Controller still has session markers')
    if LEGACY_PIN.exists():need(not any(LEGACY_PIN.iterdir()),'Controller still has BPF pins')

def prerequisites():
    need(os.uname().machine=='x86_64','x86_64 required')
    v=re.match(r'systemd (\d+)',run('systemctl','--version'));need(v and int(v.group(1))>=257,'systemd >= 257 required')
    for path,fs in (('/sys/fs/cgroup','cgroup2'),('/sys/fs/bpf','bpf')):need(run('findmnt','-n','-o','FSTYPE','--mountpoint',path)==fs,fs+' must be mounted')
    for tool in ('clang','bpftool','ip','ss','socat','curl','setpriv','systemd-run'):need(shutil.which(tool,path=ENV['PATH']),'Missing '+tool)

def fresh_guard():
    need(run('systemctl','show',SERVICE,'-p','LoadState','--value')=='not-found','Controller already installed; no replacement performed')
    for p in (LEGACY_LIB,LEGACY_BASE,LEGACY_CONF,UNIT,DROP,RUN,CACHE,LEGACY_PIN,RUNTIME_PIN,*[LEGACY_LIB.with_name('castom-firefoxd-v'+v) for v in ('52','54','55')]):
        need(not exists(p),'Existing Castom Firefox path: '+str(p))
    idle()

def api(uid,expected=EXPECTED):
    snippet='''import json,socket,struct,sys
with socket.socket(socket.AF_UNIX) as s:
 s.settimeout(2);s.connect('/run/castom-firefoxd/control.sock');assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0
 s.sendall(b'{"op":"ping"}\\n');r=json.loads(s.makefile('rb').readline(65537));assert r['ok'];v=r['result'];assert v['uid']==int(sys.argv[1]);assert all(v.get(k)==x for k,x in json.loads(sys.argv[2]).items())'''
    user=pwd.getpwuid(uid)
    for _ in range(40):
        try:run('setpriv',f'--reuid={uid}',f'--regid={user.pw_gid}','--init-groups','--','/usr/bin/python3','-I','-c',snippet,str(uid),json.dumps(expected));return
        except subprocess.CalledProcessError:time.sleep(.25)
    raise ValueError('Controller API verification failed')

def install(project,uid,binpath,digest):
    project_check(project,uid)
    need(json.loads(read_file(project/'fresh-install.json',{uid},4096))=={'origin':'fresh','uid':uid},'Expected fresh staged project')
    prerequisites();fresh_guard();code=sources(uid);data=binary(binpath,uid,digest)
    for parent in (LEGACY_LIB.parent,LEGACY_CONF.parent,UNIT.parent):protected(parent,True)
    created=[];files=[];started=False
    def directory(p):p.mkdir(mode=0o755);created.append(p);p.chmod(0o755)
    def file(p,d,m):put(p,d,m);files.append(p)
    try:
        directory(LEGACY_LIB);directory(LEGACY_BASE);directory(LEGACY_BIN.parent)
        for name,value in code.items():file(LEGACY_LIB/name,value,0o644)
        file(LEGACY_BIN,data,0o755)
        # Compile from the verified root-owned source, not a user writable source.
        includes=['-I/usr/include']
        if Path('/usr/include/x86_64-linux-gnu').is_dir():includes.append('-I/usr/include/x86_64-linux-gnu')
        obj=LEGACY_LIB/'filter.o';files.append(obj)
        run('clang','-target','bpfel','-O2','-g','-Wall','-Wextra','-Werror',*includes,'-c',LEGACY_LIB/'filter.c','-o',obj);obj.chmod(0o644)
        file(LEGACY_CONF,(json.dumps({'uid':uid,'project':str(project)})+'\n').encode(),0o600)
        file(UNIT,LEGACY_UNIT_DATA,0o644)
        run('systemctl','daemon-reload');started=True;run('systemctl','enable','--now',SERVICE);api(uid)
    except BaseException:
        # If stopping fails or sessions appeared, retain files for recovery.
        try:
            if started:run('systemctl','disable','--now',SERVICE);idle()
        except BaseException:
            print('REVIEW: controller stop/cleanup not verified; installed files retained',file=sys.stderr);raise
        for p in reversed(files):p.unlink(missing_ok=True)
        for p in reversed(created):p.rmdir()
        # The runtime/LEGACY_PIN paths were absent beforehand. Never remove live data.
        if started:
            for p in (RUN/'control.sock',RUN/'update.lock'):
                if exists(p):p.unlink()
            for p in (RUN/'runs',RUN,LEGACY_PIN):
                if exists(p):p.rmdir()
        run('systemctl','daemon-reload');raise
    print('PASS: fresh controller installed, API verified; dedicated sing-box copied, not executed as root')

def installed(project,uid,legacy=False):
    project_check(project,uid,legacy=legacy)
    c=json.loads(protected(LEGACY_CONF).read_text());need(c=={'uid':uid,'project':str(project)},'Controller belongs to a different project or user')
    for name,digest in PINS.items():need(sha(protected(LEGACY_LIB/name).read_bytes())==digest,'Unexpected controller source: '+name)
    protected(LEGACY_LIB/'filter.o');protected(LEGACY_BIN)
    need(str(LEGACY_LIB/'daemon.py') in run('systemctl','show',SERVICE,'-p','ExecStart','--value'),'Unexpected controller unit')

@contextlib.contextmanager
def system_lock():
    protected(RUN,True);fd=os.open(RUN/'update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,'Unsafe controller lock');fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def deactivate(project,uid):
    installed(project,uid)
    with system_lock():idle();run('systemctl','disable','--now',SERVICE);idle()
    print('PASS: controller disabled; code, profiles, credentials and Flatpak retained')

def remove_legacy(project,uid):
    """Remove only a verified RC3 system installation, retaining user data."""
    installed(project,uid)
    need(protected(UNIT).read_bytes()==LEGACY_UNIT_DATA,'Unexpected legacy unit')
    need(run('systemctl','show',SERVICE,'-p','FragmentPath','--value')==str(UNIT),'Unexpected unit location')
    need(not run('systemctl','show',SERVICE,'-p','DropInPaths','--value'),'Unexpected unit overrides')
    need(not exists(DROP),'Unexpected legacy drop-in directory')
    for folder,allowed in ((LEGACY_LIB,set(PINS)|{'filter.o'}),
                           (LEGACY_BASE,{'bin'}),
                           (LEGACY_BIN.parent,{'sing-box','sing-box.previous','sing-box.candidate'})):
        protected(folder,True)
        need({p.name for p in folder.iterdir()} <= allowed,'Unexpected legacy directory contents: '+str(folder))
        for p in folder.iterdir():
            protected(p,p==LEGACY_BIN.parent)
    with system_lock():
        # Empty retained namespaces can be removed, but never kill processes.
        need(not run('systemctl','list-units','--all','--state=active,activating,deactivating,reloading','--no-legend','--plain','castom-firefox*-*.service'),'Close all isolated browsers first')
        names=[line.split()[0] for line in run('ip','netns','list').splitlines() if line.strip() and line.split()[0].startswith('castom-firefox')]
        for name in names:
            need(re.fullmatch(r'castom-firefox4-[a-z][a-z0-9-]{0,19}',name),'Unexpected namespace')
            need(not run('ip','netns','pids',name),'Namespace still contains processes')
        for name in names:run('ip','netns','delete',name)
        idle()
        run('systemctl','disable','--now',SERVICE)
        idle()
        for folder in (LEGACY_LIB,LEGACY_BIN.parent):
            for p in folder.iterdir():protected(p).unlink()
            folder.rmdir()
        LEGACY_BASE.rmdir()
        protected(LEGACY_CONF).unlink()
        protected(UNIT).unlink()
        if exists(LEGACY_PIN):protected(LEGACY_PIN,True).rmdir()
        if exists(RUN):
            protected(RUN,True)
            need(shutil.rmtree.avoids_symlink_attacks,'Safe runtime cleanup unavailable')
            shutil.rmtree(RUN)
        run('systemctl','daemon-reload')
    print('PASS: legacy controller removed; user data and Flatpak retained')


def enable(project,uid):
    installed(project,uid);idle();run('systemctl','enable','--now',SERVICE);api(uid);print('PASS: controller enabled; API verified')

def reviewed_bootstrap(uid):
    """Load exactly the pinned bytes, never import a project module as root."""
    import types
    path=HERE/'trusted_runtime.py'
    handle=os.open(path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(handle)
        need(stat.S_ISREG(info.st_mode) and info.st_uid in (uid,0) and
             not info.st_mode&0o022 and info.st_nlink==1 and 0<info.st_size<=64*1024,
             'Unsafe trusted bootstrap input')
        fd=os.open('/proc/self/fd/'+str(handle),os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            data=f.read(64*1024+1)
        need(len(data)==info.st_size and sha(data)==BOOTSTRAP_PIN,'Trusted bootstrap pin mismatch')
    finally:os.close(handle)
    module=types.ModuleType('cf_reviewed_bootstrap')
    exec(compile(data,'<reviewed-runtime-bootstrap>','exec'),module.__dict__)
    return module,data


def runtime_plan(project,uid,digest):
    """Verify persistent data and produce an exact unit; never write as root."""
    bootstrap,code=reviewed_bootstrap(uid)
    record=bootstrap.build_record(project,uid,RUNTIME_PINS,digest)
    artifacts=bootstrap.verify_artifacts(record)
    unit=bootstrap.render_unit(record,code,BOOTSTRAP_PIN)
    return bootstrap,record,artifacts,unit


def runtime_fresh_marker(bootstrap,record):
    # This candidate never switches an existing legacy controller. Require
    # explicit layout and fresh markers staged by the desktop user.
    project=Path(record['project']);uid=record['uid']
    marker=b'{"layout":2}\n'
    fresh=bootstrap.canonical({'origin':'fresh','uid':uid})
    with bootstrap.data_fd(project,uid) as fd:
        bootstrap.read_pinned(fd,'state/install/layout.json',uid,bootstrap.sha(marker),128)
        bootstrap.read_pinned(fd,'state/install/fresh-install.json',uid,bootstrap.sha(fresh),128)
    for name in LEGACY_DATA_ROOTS:
        need(not exists(project/name),'Legacy data present; migration transaction required: '+name)


def runtime_unit_selected(unit):
    need(protected(UNIT).read_bytes()==unit,'Unexpected systemd authorization unit')
    need(run('systemctl','show',SERVICE,'-p','FragmentPath','--value')==str(UNIT),'Unexpected controller unit location')
    need(not run('systemctl','show',SERVICE,'-p','DropInPaths','--value'),'Unexpected controller unit overrides')
    need(run('systemctl','show',SERVICE,'-p','NeedDaemonReload','--value')=='no','Controller unit requires daemon-reload')


def verify_runtime(project,uid,digest):
    bootstrap,code,record,unit=lifecycle_authorization(project,uid)
    current=json.loads(protected(CACHE/'trusted/trust.json').read_text())
    need(current==record and record['active']==digest,'Unexpected active runtime authorization')
    artifacts=bootstrap.verify_artifacts(record)
    runtime_unit_selected(unit)
    bootstrap.verify_materialized(record,artifacts)
    need(protected(POLICY).read_bytes()==POLICY_DATA,'Unexpected Polkit policy')
    api(uid,dict(runtime_expected(record),project=str(project),active_sha256=digest,previous_sha256=record['previous']))
    print('PASS: layout-2 systemd authorization, protected runtime and controller API')


def require_exec_cache():
    parent=protected(CACHE.parent,True)
    need(not os.statvfs(parent).f_flag & os.ST_NOEXEC,'Executable cache parent is mounted noexec: '+str(parent))


# Exact authorization of the RC4 deployment before the noexec correction.
# This is a one-time compatibility check, not an accepted fresh runtime.
OLD_RUNTIME_PINS={'admin.py': 'b59e921e36c5365ea42a8f5c6f368e9c475f92ef394131f43355bb12b585aaf1', 'daemon.py': 'd47e6f8af1d72965142e5d53adb9c1978e01057750b81db1556d93858fdc70a3', 'dns-template.json': 'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924', 'dns_settings.py': '841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c', 'filter.c': '55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790', 'start-gateway.py': '3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e', 'bootstrap.py': '0900178523580e33dba33782af634b77a40de51c7595d1f9deaa9892ef106ffc'}
OLD_POLICY_DATA=POLICY_DATA.replace(b'/var/cache/castom-firefoxd/',b'/run/castom-firefoxd/')


def old_runtime(project,uid):
    import types
    code=protected(RUN/'trusted/controller/bootstrap.py').read_bytes()
    need(sha(code)==OLD_RUNTIME_PINS['bootstrap.py'],'Unrecognized pre-fix bootstrap')
    old=types.ModuleType('cf_reviewed_previous_bootstrap')
    exec(compile(code,'<reviewed-previous-bootstrap>','exec'),old.__dict__)
    record=old.validate_record(json.loads(protected(RUN/'trusted/trust.json').read_text()))
    need(record['uid']==uid and record['project']==str(project) and record['sources']==OLD_RUNTIME_PINS,
         'Unrecognized pre-fix authorization')
    unit=old.render_unit(record,code,OLD_RUNTIME_PINS['bootstrap.py'])
    runtime_unit_selected(unit)
    need(protected(POLICY).read_bytes()==OLD_POLICY_DATA,'Unrecognized pre-fix Polkit policy')
    return old,record,unit


def replace_system_file(path,data,mode=0o644):
    protected(path)
    fd,tmp=tempfile.mkstemp(prefix='.castom-repair-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            os.fchmod(stream.fileno(),mode);stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
        handle=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(handle)
        finally:os.close(handle)
    finally:Path(tmp).unlink(missing_ok=True)


@contextlib.contextmanager
def repair_admin_lock():
    protected(RUN,True)
    fd=os.open(RUN/'admin.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077,
             'Unsafe administrator lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)


def repair_runtime(project,uid):
    """Replace the exact pre-fix authorization, retaining all user artifacts."""
    require_exec_cache()
    with repair_admin_lock():
        old,previous,old_unit=old_runtime(project,uid)
        bootstrap,code=reviewed_bootstrap(uid)
        record=bootstrap.build_record(project,uid,RUNTIME_PINS,previous['active'],previous['previous'])
        bootstrap.verify_artifacts(record)
        new_unit=bootstrap.render_unit(record,code,BOOTSTRAP_PIN)
        need(not exists(CACHE),'Existing executable cache; review before repair')
        attempted=False
        try:
            with old.runtime_lock(RUN):
                old.require_idle_publication(RUN)
                attempted=True
                run('systemctl','stop',SERVICE)
                old.require_idle_publication(RUN)
                replace_system_file(UNIT,new_unit)
                replace_system_file(POLICY,POLICY_DATA)
                run('systemctl','daemon-reload')
            run('systemctl','start',SERVICE)
            verify_runtime(project,uid,record['active'])
        except BaseException:
            if attempted:
                with old.runtime_lock(RUN):
                    run('systemctl','stop',SERVICE)
                    old.require_idle_publication(RUN)
                    replace_system_file(UNIT,old_unit)
                    replace_system_file(POLICY,OLD_POLICY_DATA)
                    if exists(CACHE):
                        protected(CACHE,True)
                        need(shutil.rmtree.avoids_symlink_attacks,'Safe cache cleanup unavailable')
                        shutil.rmtree(CACHE)
                    run('systemctl','daemon-reload')
                print('REVIEW: old authorization restored; restore old user sources before restarting',file=sys.stderr)
            raise
    print('PASS: noexec-compatible controller activated')


def recover_runtime(project,uid):
    """Restart only the recognized pre-fix unit after user-side restoration."""
    with repair_admin_lock():
        old,record,_=old_runtime(project,uid)
        old.verify_artifacts(record)
        run('systemctl','start',SERVICE)
        api(uid,dict(runtime_expected(record),project=str(project),active_sha256=record['active'],previous_sha256=record['previous']))


PRE_UID_FIX_ADMIN_PIN='b8092ab728b408f3dd565819f01bf36369857611074e17b702133fe9f387c155'


PRE_MOUNT_FIX_DAEMON_PIN='fa3ef53f06a6e39df61ad40e55ea5b90e3a3c53239527965623c611738e5dc3e'

# Published cache authorizations must not inherit pins from a future revision.
CACHE_REVIEWED_COMMON={
    'dns-template.json':'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924',
    'dns_settings.py':'841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c',
    'filter.c':'55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790',
    'start-gateway.py':'3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e',
    'bootstrap.py':'3f4ecafcf6b6a71f9625b8180f4fbe136ac059213104e86056d8b8bf6a4f766f',
}


def cache_repair_pins():
    return (
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'b8092ab728b408f3dd565819f01bf36369857611074e17b702133fe9f387c155',
            'daemon.py':'fa3ef53f06a6e39df61ad40e55ea5b90e3a3c53239527965623c611738e5dc3e'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'fa3ef53f06a6e39df61ad40e55ea5b90e3a3c53239527965623c611738e5dc3e'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'b22ac33e64d40f5a4115ab605a13d8bb30ec2d61a23279d52d062f80e5d340c1'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'a53a866bda38a34be3b275013edfe9367c08babe039eb58c6e9a3c28fdffa5b9'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'091375a2ca18e3b28c45abe5e58d01019bd45a5e137b1db8c6ac1960b55c6d22'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'e26f47213c98e24d1dc41753a458d8574ae9601feb3d8b8aa5fb62200cc3bfb3'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'f431b41e4fa037702a913f7104af36c920cffcb643156a69384e7e84f5314ff2',
            'daemon.py':'7bdb5e67b76dee5c6f939f395615f7498163b63c079859a3c06f0357c50a2be1'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'d0ac63b771fc9e56118fdbf51f1f14e835db8f08764f30249feb9c745a1d6a55'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'8e59b687c177ba32efadc5027775bc7c66d7d8e9c5deb38871e4ec85acc5cb73'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'29b115776eab7b057d647ee85ee7fb3ef95baf25a31333c0160f10eacd06592a'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'3555dacd910dbccff9182ece72ca6cfba2ca33b397de559de882a61bf84120e2'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'f5293c3bb9a5034d69cb6cb2c66da2cd3977ecba84f1d8000b774e5f9be910f2'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'4ea0d98ff520e240e32930e5fbc516ffa1c8379225bac5d363f19c250d50d973',
            'daemon.py':'2ddf34aedf954187fa00fd85ba51284f7201c75ab521ac36bc97d590b4f87259'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'95b116ae494e01a50ea4fb245b5d9a114c8d22d3e403b709d0fc33a7d3be4afa',
            'daemon.py':'56119ab758ecdf81a84f0be21eb8a0d3447e86e73c62de768cbb00bb020d3298'}),
        dict(CACHE_REVIEWED_COMMON,**{
            'admin.py':'95b116ae494e01a50ea4fb245b5d9a114c8d22d3e403b709d0fc33a7d3be4afa',
            'daemon.py':'00e0efc91264f01ee0e0542bca214284709180db15340addec04a34717ebbda2'}),
        dict(RUNTIME_PINS,**{'daemon.py':'c3ee435b0faf26daaa52b9b5e48893189994997af5f6070469169c1f4cb17d4c'}),
        RUNTIME_PINS,
    )


def polkit_repair_record(project,uid):
    """Recognize only the previous or current exact cache-based authorization."""
    import base64
    bootstrap,code=reviewed_bootstrap(uid)
    raw=protected(UNIT).read_bytes()
    lines=[line.split(b'=',2)[2] for line in raw.splitlines()
           if line.startswith(b'Environment=CF_TRUST=')]
    need(len(lines)==1,'Expected one systemd authorization')
    record=bootstrap.validate_record(json.loads(base64.b64decode(lines[0],validate=True)))
    need(record['uid']==uid and record['project']==str(project) and
         record['sources'] in cache_repair_pins(),'Unknown controller authorization')
    unit=bootstrap.render_unit(record,code,BOOTSTRAP_PIN)
    runtime_unit_selected(unit)
    need(protected(POLICY).read_bytes()==POLICY_DATA,'Unexpected Polkit policy')
    return bootstrap,code,record,unit


def repair_polkit(project,uid):
    """Reauthorize reviewed cache-based controller sources; retain browser data."""
    require_exec_cache()
    with repair_admin_lock():
        bootstrap,code,old,old_unit=polkit_repair_record(project,uid)
        new=bootstrap.build_record(project,uid,RUNTIME_PINS,old['active'],old['previous'])
        bootstrap.verify_artifacts(new)
        if old==new:
            run('systemctl','start',SERVICE)
            verify_runtime(project,uid,new['active'])
            return
        new_unit=bootstrap.render_unit(new,code,BOOTSTRAP_PIN)
        attempted=False
        try:
            with bootstrap.runtime_lock(RUN):
                bootstrap.require_idle_publication(RUN)
                attempted=True
                run('systemctl','stop',SERVICE)
                bootstrap.require_idle_publication(RUN)
                replace_system_file(UNIT,new_unit)
                run('systemctl','daemon-reload')
            run('systemctl','start',SERVICE)
            verify_runtime(project,uid,new['active'])
        except BaseException:
            if attempted:
                with bootstrap.runtime_lock(RUN):
                    run('systemctl','stop',SERVICE)
                    bootstrap.require_idle_publication(RUN)
                    need(protected(UNIT).read_bytes() in (old_unit,new_unit),
                         'Authorization changed during repair')
                    replace_system_file(UNIT,old_unit)
                    run('systemctl','daemon-reload')
                print('REVIEW: previous authorization restored; restore previous controller sources',file=sys.stderr)
            raise
    print('PASS: corrected controller sources authorized')


def recover_polkit(project,uid):
    with repair_admin_lock():
        bootstrap,_,record,_=polkit_repair_record(project,uid)
        bootstrap.verify_artifacts(record)
        run('systemctl','start',SERVICE)
        bootstrap.verify_materialized(record,bootstrap.verify_artifacts(record))
        api(uid,dict(runtime_expected(record),project=str(project),active_sha256=record['active'],previous_sha256=record['previous']))


def runtime_revision(record):
    revisions=cache_repair_pins()
    for pins,name in zip(revisions,('rc4-cache-noexec','rc4-cache-polkit','rc4-cache-mounts','rc4-cache-startup','rc4-cache-relay-exit','rc4-cache-current','tun-worker-primitives','tun-managed-v1','tun-managed-v1-readiness','tun-managed-v1-mount-retry','tun-managed-v1-dns-retry','tun-managed-v1-udp','tun-managed-v1-udp-link-local','tun-managed-v1-udp-trial','tun-managed-v1-lifecycle-audit','browser-contract-v1','browser-contract-v1-lw-portal')):
        if record['sources']==pins:return name
    raise ValueError('Unsupported controller revision; use its documented compatibility repair first')


def lifecycle_record(bootstrap,record,project,uid):
    record=bootstrap.validate_record(record)
    need(record['uid']==uid and record['project']==str(project),'Controller belongs to a different project or user')
    runtime_revision(record)
    need(record==bootstrap.build_record(project,uid,record['sources'],record['active'],record['previous']),
         'Controller configuration differs from its project authorization')
    return record


def lifecycle_authorization(project,uid):
    """Read an exact supported unit without requiring a running controller."""
    bootstrap,code=reviewed_bootstrap(uid)
    raw=read_file(protected(UNIT),{0},128*1024)
    lines=[line.split(b'=',2)[2] for line in raw.splitlines() if line.startswith(b'Environment=CF_TRUST=')]
    need(len(lines)==1,'Expected a cache-based RC4 authorization; run the documented noexec repair first')
    import base64
    record=lifecycle_record(bootstrap,json.loads(base64.b64decode(lines[0],validate=True)),project,uid)
    need(raw==bootstrap.render_unit(record,code,BOOTSTRAP_PIN),'Unexpected systemd authorization unit')
    need(run('systemctl','show',SERVICE,'-p','FragmentPath','--value')==str(UNIT),'Unexpected controller unit location')
    need(not run('systemctl','show',SERVICE,'-p','DropInPaths','--value'),'Unexpected controller unit overrides')
    need(read_file(protected(POLICY),{0},16*1024)==POLICY_DATA,'Unexpected Polkit policy')
    return bootstrap,code,record,raw


def lifecycle_service_state():
    active=run('systemctl','show',SERVICE,'-p','ActiveState','--value')
    enabled=run('systemctl','show',SERVICE,'-p','UnitFileState','--value')
    reload=run('systemctl','show',SERVICE,'-p','NeedDaemonReload','--value')
    need(active in ('active','inactive','failed','activating','deactivating','reloading'),
         'Unexpected controller activity state')
    need(enabled in ('enabled','disabled'),'Unsupported controller enable state: '+enabled)
    need(reload in ('yes','no'),'Cannot inspect controller daemon-reload state')
    return dict(active=active=='active',enabled=enabled=='enabled',active_state=active,
                unit_file_state=enabled,daemon_reload_needed=reload=='yes')


def lifecycle_journal(bootstrap,code,project,uid):
    path=CACHE/'lifecycle.json'
    if not exists(path):return None
    raw=read_file(protected(path),{0},16*1024)
    info=path.lstat()
    need(stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,'Unsafe controller lifecycle journal')
    journal=json.loads(raw)
    need(type(journal) is dict and set(journal)=={'schema','record','authorization_sha256','active','enabled','phase'}
         and journal['schema']==1 and type(journal['schema']) is int
         and type(journal['active']) is bool and type(journal['enabled']) is bool
         and journal['phase'] in ('preparing','prepared','switching','restore-required','recovering'),
         'Invalid controller lifecycle journal')
    record=lifecycle_record(bootstrap,journal['record'],project,uid)
    need(journal['authorization_sha256']==sha(bootstrap.render_unit(record,code,BOOTSTRAP_PIN))
         and raw==bootstrap.canonical(journal),'Invalid lifecycle authorization digest')
    return journal


def lifecycle_state(project,uid):
    bootstrap,code,record,raw=lifecycle_authorization(project,uid)
    service=lifecycle_service_state()
    journal=lifecycle_journal(bootstrap,code,project,uid)
    need(read_file(protected(UNIT),{0},128*1024)==raw,'Authorization changed during inspection')
    return dict(schema=1,uid=uid,project=str(project),revision=runtime_revision(record),
                sources=record['sources'],active_sha256=record['active'],previous_sha256=record['previous'],
                authorization_sha256=sha(raw),pending=None if journal is None else dict(
                    phase=journal['phase'],authorization_sha256=journal['authorization_sha256'],
                    active=journal['active'],enabled=journal['enabled']),**service)


def lifecycle_directories():
    for path in (RUN,CACHE):
        protected(path.parent,True)
        if not exists(path):path.mkdir(mode=0o755);path.chmod(0o755)
        protected(path,True)


@contextlib.contextmanager
def lifecycle_locked(project,uid):
    # Validate before creating cache paths: an unsupported pre-noexec install
    # must remain untouched so its compatibility repair can still run.
    lifecycle_authorization(project,uid)
    lifecycle_directories()
    with repair_admin_lock():
        yield lifecycle_authorization(project,uid)


def lifecycle_write(bootstrap,journal,phase,create=False):
    journal=dict(journal,phase=phase)
    path=CACHE/'lifecycle.json';raw=bootstrap.canonical(journal)
    if create:
        protected(path.parent,True)
        fd,temp=tempfile.mkstemp(prefix='.castom-lifecycle-',dir=path.parent)
        try:
            with os.fdopen(fd,'wb') as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            libc=ctypes.CDLL(None,use_errno=True)
            if libc.renameat2(-100,os.fsencode(temp),-100,os.fsencode(path),1):
                error=ctypes.get_errno();raise OSError(error,os.strerror(error))
        finally:Path(temp).unlink(missing_ok=True)
    else:replace_system_file(path,raw,0o600)
    bootstrap.syncdir(CACHE)
    return journal


def lifecycle_clear(bootstrap):
    protected(CACHE/'lifecycle.json').unlink()
    bootstrap.syncdir(CACHE)


def lifecycle_expected(digest,raw):
    need(isinstance(digest,str) and re.fullmatch(r'[0-9a-f]{64}',digest) and sha(raw)==digest,
         'Controller authorization changed; inspect it again before continuing')


def lifecycle_stopped():
    state=lifecycle_service_state()
    need(not state['enabled'] and state['active_state'] in ('inactive','failed'),
         'Controller must remain disabled and stopped during source replacement')


def lifecycle_finish(bootstrap,record,code,journal):
    """Materialize approved bytes before restoring the previous service state."""
    bootstrap.materialize(record,runtime=RUN)
    if journal['enabled']:run('systemctl','enable',SERVICE)
    if journal['active']:run('systemctl','start',SERVICE)
    runtime_unit_selected(bootstrap.render_unit(record,code,BOOTSTRAP_PIN))
    bootstrap.verify_materialized(record,bootstrap.verify_artifacts(record),runtime=RUN)
    state=lifecycle_service_state()
    need(state['enabled']==journal['enabled'] and state['active']==journal['active'] and
         state['active_state'] in ('active','inactive'), 'Controller lifecycle state not restored')
    if journal['active']:
        api(record['uid'],dict(runtime_expected(record),project=record['project'],active_sha256=record['active'],
                              previous_sha256=record['previous']))


def prepare_runtime_upgrade(project,uid,digest):
    """Durably stop a known revision before the user replaces its source bytes."""
    with lifecycle_locked(project,uid) as (bootstrap,code,record,raw):
        lifecycle_expected(digest,raw)
        need(lifecycle_journal(bootstrap,code,project,uid) is None,'A controller update already requires recovery')
        state=lifecycle_service_state()
        need(state['active_state'] in ('active','inactive','failed') and not state['daemon_reload_needed'],
             'Controller state is changing; inspect it before preparing an update')
        bootstrap.verify_artifacts(record)
        with bootstrap.runtime_lock(RUN):
            bootstrap.require_idle_publication(RUN)
            journal=dict(schema=1,record=record,authorization_sha256=digest,active=state['active'],
                         enabled=state['enabled'],phase='preparing')
            journal=lifecycle_write(bootstrap,journal,'preparing',create=True)
            run('systemctl','disable','--now',SERVICE)
            lifecycle_stopped();bootstrap.require_idle_publication(RUN)
            lifecycle_write(bootstrap,journal,'prepared')
        return lifecycle_state(project,uid)


def lifecycle_restore_anchor(bootstrap,code,journal):
    """Keep the old unit stopped until the user has restored its old sources."""
    old=journal['record'];old_unit=bootstrap.render_unit(old,code,BOOTSTRAP_PIN)
    new=bootstrap.build_record(old['project'],old['uid'],RUNTIME_PINS,old['active'],old['previous'])
    new_unit=bootstrap.render_unit(new,code,BOOTSTRAP_PIN)
    with bootstrap.runtime_lock(RUN):
        need(read_file(protected(UNIT),{0},128*1024) in (old_unit,new_unit),
             'Authorization changed outside the controller update')
        # A crashed updater releases admin.lock. Refuse newly opened profiles
        # before stopping the broker that still owns their cleanup lifecycle.
        bootstrap.require_idle_publication(RUN)
        run('systemctl','disable','--now',SERVICE)
        lifecycle_stopped();bootstrap.require_idle_publication(RUN)
        if UNIT.read_bytes()!=old_unit:replace_system_file(UNIT,old_unit)
        run('systemctl','daemon-reload')
        lifecycle_write(bootstrap,journal,'restore-required')


def upgrade_runtime(project,uid,digest):
    with lifecycle_locked(project,uid) as (bootstrap,code,old,raw):
        journal=lifecycle_journal(bootstrap,code,project,uid)
        need(journal is not None and journal['phase']=='prepared','Prepare the controller update before replacing sources')
        lifecycle_expected(digest,raw)
        need(journal['authorization_sha256']==digest and journal['record']==old,'Unexpected prepared authorization')
        lifecycle_stopped()
        new=bootstrap.build_record(project,uid,RUNTIME_PINS,old['active'],old['previous'])
        new_unit=bootstrap.render_unit(new,code,BOOTSTRAP_PIN)
        try:
            with bootstrap.runtime_lock(RUN):
                bootstrap.require_idle_publication(RUN)
                bootstrap.verify_artifacts(new)
                journal=lifecycle_write(bootstrap,journal,'switching')
                replace_system_file(UNIT,new_unit)
                run('systemctl','daemon-reload')
            lifecycle_finish(bootstrap,new,code,journal)
        except BaseException:
            try:lifecycle_restore_anchor(bootstrap,code,journal)
            except BaseException:
                print('REVIEW: controller update recovery is incomplete; keep the lifecycle journal and source backup',file=sys.stderr)
                raise
            raise
        lifecycle_clear(bootstrap)
        return lifecycle_state(project,uid)


def abort_runtime_upgrade(project,uid,digest):
    """Stop a pending generation before the user restores its source backup."""
    with lifecycle_locked(project,uid) as (bootstrap,code,current,raw):
        journal=lifecycle_journal(bootstrap,code,project,uid)
        need(journal is not None,'No prepared controller update to abort')
        old_unit=bootstrap.render_unit(journal['record'],code,BOOTSTRAP_PIN)
        lifecycle_expected(digest,old_unit)
        # User sources can still belong to the new generation here. Only the
        # root-owned journal and known old/new unit authorize this quiesce.
        lifecycle_restore_anchor(bootstrap,code,journal)
        return lifecycle_state(project,uid)


def recover_runtime_upgrade(project,uid,digest=None):
    with lifecycle_locked(project,uid) as (bootstrap,code,current,raw):
        journal=lifecycle_journal(bootstrap,code,project,uid)
        if journal is None:
            if digest is not None:lifecycle_expected(digest,raw)
            bootstrap.verify_artifacts(current)
            return lifecycle_state(project,uid)
        old=journal['record'];old_unit=bootstrap.render_unit(old,code,BOOTSTRAP_PIN)
        if digest is not None:lifecycle_expected(digest,old_unit)
        # Verify the user's restored bytes before changing either authorization or state.
        bootstrap.verify_artifacts(old)
        lifecycle_restore_anchor(bootstrap,code,journal)
        journal=lifecycle_write(bootstrap,journal,'recovering')
        try:lifecycle_finish(bootstrap,old,code,journal)
        except BaseException:
            lifecycle_restore_anchor(bootstrap,code,journal)
            raise
        lifecycle_clear(bootstrap)
        return lifecycle_state(project,uid)


def set_runtime_enabled(project,uid,enabled):
    with lifecycle_locked(project,uid) as (bootstrap,code,record,raw):
        need(lifecycle_journal(bootstrap,code,project,uid) is None,'Recover the prepared controller update first')
        with bootstrap.runtime_lock(RUN):
            bootstrap.require_idle_publication(RUN)
            if enabled:bootstrap.verify_artifacts(record)
            else:
                run('systemctl','disable','--now',SERVICE)
                bootstrap.require_idle_publication(RUN)
        if enabled:
            run('systemctl','enable','--now',SERVICE)
            runtime_unit_selected(raw)
            bootstrap.verify_materialized(record,bootstrap.verify_artifacts(record),runtime=RUN)
            api(uid,dict(runtime_expected(record),project=str(project),active_sha256=record['active'],previous_sha256=record['previous']))
        state=lifecycle_state(project,uid)
        need(state['enabled']==enabled and state['active']==enabled and
             state['active_state'] in ('active','inactive'),'Controller enable state not verified')
        return state


def install_runtime(project,uid,digest):
    """Fresh root setup for a fully prepared layout 2; no legacy migration.

    This is an explicit root action, not selected by the current OneShot.
    Root writes only the systemd unit, Polkit policy and protected runtime.
    """
    bootstrap,record,artifacts,unit=runtime_plan(project,uid,digest)
    runtime_fresh_marker(bootstrap,record)
    prerequisites();fresh_guard();require_exec_cache()
    need(not exists(bootstrap.PIN),'Existing neutral BPF pin root; refusing to replace')
    need(shutil.which('pkexec',path=ENV['PATH']),'Missing pkexec (Polkit)')
    need(not exists(POLICY),'Existing Castom Firefox Polkit policy')
    started=False;policy_created=False
    put(UNIT,unit,0o644)
    try:
        put(POLICY,POLICY_DATA,0o644);policy_created=True
        run('systemctl','daemon-reload');runtime_unit_selected(unit)
        started=True;run('systemctl','enable','--now',SERVICE)
        verify_runtime(project,uid,digest)
    except BaseException:
        # Never remove the trust anchor or runtime while its processes may be
        # alive. If cleanup cannot be verified, keep state for recovery.
        try:
            if started:run('systemctl','disable','--now',SERVICE)
            idle()
            if exists(bootstrap.PIN):
                protected(bootstrap.PIN,True)
                need(not any(bootstrap.PIN.iterdir()),'Runtime BPF pins remain')
            if exists(RUN):
                protected(RUN,True);need(shutil.rmtree.avoids_symlink_attacks,'Safe runtime cleanup unavailable')
            need(protected(UNIT).read_bytes()==unit,'Controller authorization changed during rollback')
            if exists(bootstrap.PIN):bootstrap.PIN.rmdir()
            if exists(RUN):shutil.rmtree(RUN)
            if exists(CACHE):
                protected(CACHE,True);need(shutil.rmtree.avoids_symlink_attacks,'Safe cache cleanup unavailable');shutil.rmtree(CACHE)
            if policy_created:
                need(protected(POLICY).read_bytes()==POLICY_DATA,'Polkit policy changed during rollback')
                POLICY.unlink()
            UNIT.unlink();run('systemctl','daemon-reload')
        except BaseException:
            print('REVIEW: runtime cleanup not verified; retained state requires recovery',file=sys.stderr)
            raise
        raise
    print('PASS: fresh protected runtime controller installed; persistent artifacts remain in data/')


def main():
    need(os.getuid()==0,'Use sudo explicitly');uid=int(os.environ.get('SUDO_UID','0'));need(uid>0 and pwd.getpwuid(uid).pw_gid>0,'Run sudo from desktop user')
    os.umask(0o077)
    args=sys.argv[1:];need(len(args) in (2,3,4),'Usage: system-setup.py install PROJECT BINARY SHA256 | verify PROJECT | disable PROJECT | enable PROJECT | runtime-plan PROJECT SHA256 | runtime-install PROJECT SHA256 | runtime-verify PROJECT SHA256')
    action,project=args[:2];project=Path(project)
    if action=='install' and len(args)==4:install(project,uid,Path(args[2]),args[3])
    elif action=='runtime-plan' and len(args)==3:
        _,_,_,unit=runtime_plan(project,uid,args[2]);print('PASS: prospective layout-2 unit SHA-256:',sha(unit))
    elif action in ('runtime-polkit-repair','runtime-mount-repair') and len(args)==2:repair_polkit(project,uid)
    elif action in ('runtime-polkit-recover','runtime-mount-recover') and len(args)==2:recover_polkit(project,uid)
    elif action=='runtime-repair' and len(args)==2:repair_runtime(project,uid)
    elif action=='runtime-state' and len(args)==2:print(json.dumps(lifecycle_state(project,uid),sort_keys=True))
    elif action=='runtime-prepare' and len(args)==3:print(json.dumps(prepare_runtime_upgrade(project,uid,args[2]),sort_keys=True))
    elif action=='runtime-upgrade' and len(args)==3:print(json.dumps(upgrade_runtime(project,uid,args[2]),sort_keys=True))
    elif action=='runtime-abort' and len(args)==3:print(json.dumps(abort_runtime_upgrade(project,uid,args[2]),sort_keys=True))
    elif action=='runtime-disable' and len(args)==2:print(json.dumps(set_runtime_enabled(project,uid,False),sort_keys=True))
    elif action=='runtime-enable' and len(args)==2:print(json.dumps(set_runtime_enabled(project,uid,True),sort_keys=True))
    elif action=='runtime-recover' and len(args) in (2,3):
        if len(args)==2 and b'/run/castom-firefoxd/trusted/controller/daemon.py' in protected(UNIT).read_bytes():
            recover_runtime(project,uid)
        else:print(json.dumps(recover_runtime_upgrade(project,uid,args[2] if len(args)==3 else None),sort_keys=True))
    elif action=='runtime-install' and len(args)==3:install_runtime(project,uid,args[2])
    elif action=='runtime-verify' and len(args)==3:verify_runtime(project,uid,args[2])
    elif action=='verify' and len(args)==2:installed(project,uid,legacy=True);api(uid);print('PASS: controller belongs to this project and user')
    elif action=='remove-legacy' and len(args)==2:remove_legacy(project,uid)
    elif action=='disable' and len(args)==2:deactivate(project,uid)
    elif action=='enable' and len(args)==2:enable(project,uid)
    else:raise ValueError('Unexpected operation')

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:raise SystemExit('ERROR: '+str(e))
