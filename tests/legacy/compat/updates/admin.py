#!/usr/bin/env python3
"""Explicit administrator operations only; never execute downloaded code as root."""
import contextlib, fcntl, hashlib, json, os, pwd, re, shutil, socket, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path

HERE=Path(__file__).resolve().parent
OLD=Path('/usr/local/lib/castom-firefoxd-v55')
NEW=Path('/usr/local/lib/castom-firefoxd-v57')
BASE=Path('/usr/local/lib/castom-firefox')
BIN=BASE/'bin/sing-box'
CAND=BIN.with_name('sing-box.candidate')
PREV=BIN.with_name('sing-box.previous')
RUN=Path('/run/castom-firefoxd')
PROOF=RUN/'update-probe.json'
DROP=Path('/etc/systemd/system/castom-firefoxd.service.d/57-updates.conf')
CONF=Path('/etc/castom-firefoxd-v52.json')
OLD_HASH='a5722e1b5625080c27132c63ef20b1207e90ee9e4bbad8bf0aa71aa613ac9fa7'
SERVICE='castom-firefoxd.service'
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}
MAX=150*1024*1024

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(data): return hashlib.sha256(data).hexdigest()

def run(tool,*args):
    exe=shutil.which(tool,path=ENV['PATH']); need(exe,'Missing '+tool)
    return subprocess.run([exe,*map(str,args)],env=ENV,cwd='/',text=True,capture_output=True,check=True,timeout=60).stdout

def protected(p, directory=False):
    st=p.lstat()
    need((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) and st.st_uid==0 and not st.st_mode&0o022 and p.resolve()==p,'Unsafe root path: '+str(p))
    return p

def read_binary(p,uid):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno()); need(stat.S_ISREG(st.st_mode) and st.st_uid==uid and 64<=st.st_size<=MAX,'Unsafe binary source')
        data=f.read(MAX+1)
    need(len(data)<=MAX and data[:6]==b'\x7fELF\x02\x01' and data[18:20]==b'\x3e\x00','Expected Linux amd64 ELF')
    return data

def atomic(p,data,mode=0o644):
    protected(p.parent,True)
    if p.exists() or p.is_symlink(): protected(p)
    fd,tmp=tempfile.mkstemp(prefix='.cf57-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_DIRECTORY); os.fsync(d); os.close(d)
    finally: Path(tmp).unlink(missing_ok=True)

def check_idle():
    active=run('systemctl','list-units','--all','--state=active,activating,deactivating,reloading','--no-legend','--plain','castom-firefox*-*.service')
    need(not active.strip(),'Close all isolated browsers first: '+active)
    for line in run('ip','netns','list').splitlines():
        if line.strip() and line.split()[0].startswith('castom-firefox'):
            need(not run('ip','netns','pids',line.split()[0]).strip(),'Namespace has processes: '+line)
    if (RUN/'runs').exists(): need(not any((RUN/'runs').iterdir()),'Controller still has session markers')

@contextlib.contextmanager
def lock():
    protected(RUN,True)
    fd=os.open(RUN/'update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd); need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,'Unsafe update lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally: os.close(fd)

def config():
    need(os.getuid()==0,'Administrator authorization required')
    c=json.loads(protected(CONF).read_text()); uid=int(os.environ.get('SUDO_UID','0'))
    need(uid>0 and c['uid']==uid,'Run sudo from the configured desktop user')
    return c,uid

def api(uid,updated):
    u=pwd.getpwuid(uid)
    snippet='import json,socket,struct,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(1);s.connect("/run/castom-firefoxd/control.sock");assert struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0;s.sendall(b\'{"op":"ping"}\\n\');r=json.loads(s.makefile("rb").readline());assert r["ok"] and r["result"]["version"]=="5.5";assert (r["result"].get("updates")=="5.7")==bool(int(sys.argv[1]))'
    for _ in range(40):
        try: run('setpriv',f'--reuid={uid}',f'--regid={u.pw_gid}','--init-groups','--','/usr/bin/python3','-I','-c',snippet,str(int(updated))); return
        except subprocess.CalledProcessError: time.sleep(.2)
    raise ValueError('Controller API verification failed')

def install(c,uid):
    need(HERE==Path(c['project'])/'v5.7','Run installer from configured project')
    need('/usr/local/lib/castom-firefoxd-v55/daemon.py' in run('systemctl','show',SERVICE,'-p','ExecStart','--value'),'Expected active v5.5 controller')
    need(sha(protected(OLD/'daemon.py').read_bytes())==OLD_HASH,'Unknown v5.5 daemon; refusing upgrade')
    for p in (NEW,BASE,DROP): need(not p.exists() and not p.is_symlink(),'Already exists: '+str(p))
    check_idle()
    source=Path(pwd.getpwuid(uid).pw_dir)/'main/bin/sing-box'
    data=read_binary(source.resolve(),uid)
    # All root code is the explicitly authorized package. Existing BPF object is copied, never recompiled from a user-controlled file.
    switched=False
    try:
        NEW.mkdir(mode=0o755); BASE.mkdir(mode=0o755); BIN.parent.mkdir(mode=0o755)
        for p in (NEW,BASE,BIN.parent): p.chmod(0o755)
        for name in ('filter.o','filter.c','start-gateway.py','dns-template.json','dns_settings.py'):
            atomic(NEW/name,protected(OLD/name).read_bytes())
        atomic(NEW/'daemon.py',(HERE/'system/daemon.py').read_bytes())
        atomic(NEW/'admin.py',Path(__file__).read_bytes())
        atomic(BIN,data,0o755)
        check_idle(); switched=True; run('systemctl','stop',SERVICE); check_idle()
        DROP.parent.mkdir(mode=0o755,exist_ok=True)
        atomic(DROP,b'[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I /usr/local/lib/castom-firefoxd-v57/daemon.py\n')
        run('systemctl','daemon-reload'); run('systemctl','start',SERVICE); api(uid,True)
    except BaseException:
        if switched:
            run('systemctl','stop',SERVICE); DROP.unlink(missing_ok=True); run('systemctl','daemon-reload'); run('systemctl','start',SERVICE); api(uid,False)
        if NEW.exists(): shutil.rmtree(NEW)
        if BASE.exists(): shutil.rmtree(BASE)
        raise
    print('PASS: dedicated sing-box installed; previous controller preserved')

def change(c,uid,action,args):
    need(HERE==NEW,'Use installed administrator helper')
    protected(BASE,True); protected(BIN.parent,True); protected(BIN)
    need(str(NEW/'daemon.py') in run('systemctl','show',SERVICE,'-p','ExecStart','--value'),'Update controller not selected')
    need(run('systemctl','is-active',SERVICE).strip()=='active','Controller not active')
    with lock():
        check_idle()
        if action=='stage':
            need(len(args)==1 and re.fullmatch('[0-9a-f]{64}',args[0]),'Expected staged binary SHA256')
            data=read_binary(Path(c['project'])/'v5.7/stage/sing-box',uid)
            need(sha(data)==args[0],'Candidate digest mismatch')
            PROOF.unlink(missing_ok=True); atomic(CAND,data,0o755)
            print('PASS: candidate staged; run protected trial')
        elif action=='activate':
            need(not args,'Unexpected arguments')
            data=read_binary(protected(CAND),0)
            proof=json.loads(protected(PROOF).read_text())
            need(proof.get('sha256')==sha(data),'Candidate has not passed protected trial')
            need(0<=time.time()-proof['time']<=86400,'Trial expired')
            atomic(PREV,read_binary(BIN,0),0o755); atomic(BIN,data,0o755); PROOF.unlink(); CAND.unlink()
            print('PASS: candidate activated; previous binary retained')
        elif action=='revert-controller':
            need(not args,'Unexpected arguments')
            protected(DROP)
            run('systemctl','stop',SERVICE)
            DROP.unlink(); run('systemctl','daemon-reload'); run('systemctl','start',SERVICE); api(uid,False)
            print('PASS: original v5.5 controller restored; dedicated files preserved')
        elif action=='rollback':
            need(not args,'Unexpected arguments')
            previous=read_binary(protected(PREV),0); current=read_binary(BIN,0)
            # Keep rollback source until current has safely been switched.
            atomic(BIN,previous,0o755); atomic(PREV,current,0o755); PROOF.unlink(missing_ok=True)
            print('PASS: previous sing-box restored')
        else: raise ValueError('Unknown operation')

if __name__=='__main__':
    os.umask(0o077)
    try:
        c,uid=config(); action,*args=sys.argv[1:]
        if action=='install' and not args: install(c,uid)
        else: change(c,uid,action,args)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        raise SystemExit('ERROR: '+str(e))
