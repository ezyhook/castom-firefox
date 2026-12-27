#!/usr/bin/env python3
"""Shared migration primitives; no privileged changes."""
import contextlib
import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import check as baseline
from project_paths import LEGACY_MANAGER_PATHS

HERE=Path(__file__).resolve().parent
MANIFEST=json.loads((HERE/'manifest.json').read_text())
def need(ok,msg):
    if not ok: raise ValueError(msg)

def digest(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()

def owned_dir(p):
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and p.resolve()==p,'Unsafe directory (not a physical directory): '+str(p))
    need(s.st_uid==os.getuid(),f'Unsafe directory (owner UID {s.st_uid}, expected {os.getuid()}): {p}')
    need(not s.st_mode&0o022,f'Unsafe directory (mode {stat.S_IMODE(s.st_mode):04o}; group/other writable): {p}. For source checkouts, clone or extract with umask 077; see README.')
    return p

def read_local(p):
    if not p.exists() and not p.is_symlink():return None
    s=baseline.safe_regular(p,os.getuid())
    need(not s.st_mode&0o022,'Writable by others: '+str(p))
    return (p.read_bytes(),stat.S_IMODE(s.st_mode))

def live_check():
    for rel,h in MANIFEST['live_root'].items():
        state,msg=baseline.compare(baseline.ROOT_LIB/rel,h,0,True)
        need(state=='PASS','Root source differs: '+rel+' '+msg)
    baseline.safe_regular(baseline.ROOT_LIB/'filter.o',0,True)
    baseline.ping()
    exe=baseline.command('/usr/bin/systemctl','show','castom-firefoxd.service','-p','ExecStart','--value')
    need(str(baseline.ROOT_LIB/'daemon.py') in exe,'Unexpected controller service path')
    baseline.flatpak_locations()

def active_units():
    return baseline.command('/usr/bin/systemctl','list-units','--all','--state=active,activating,deactivating','--plain','--no-legend','castom-firefox4-*.service')

def manager_pids(project):
    paths={project/name for name in LEGACY_MANAGER_PATHS}
    found=[]
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            if proc.stat().st_uid!=os.getuid():continue
            args=(proc/'cmdline').read_bytes().split(b'\0')
            cwd=Path(os.readlink(proc/'cwd'))
            for arg in args[1:]:
                if arg.endswith(b'manager.py'):
                    p=Path(os.fsdecode(arg)); p=p if p.is_absolute() else cwd/p
                    if p.resolve() in paths:found.append(proc.name);break
        except (OSError,ValueError):continue
    return found

def idle(project):
    need(not active_units(),'Close all isolated browsers first')
    need(not manager_pids(project),'Close Castom Firefox Manager first')

def runtime_directory():
    runtime=Path(os.environ['XDG_RUNTIME_DIR'])
    need(runtime==Path('/run/user')/str(os.getuid()),'Invalid XDG_RUNTIME_DIR')
    owned_dir(runtime)
    need(not runtime.stat().st_mode&0o077,'Invalid XDG_RUNTIME_DIR permissions')
    return runtime

@contextlib.contextmanager
def lock():
    path=runtime_directory()/'castom-firefox-update.lock'
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and not s.st_mode&0o077,'Invalid update lock')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('Firefox session or update is active') from None
        current=path.lstat()
        need((s.st_dev,s.st_ino)==(current.st_dev,current.st_ino),'Update lock replaced')
        yield
    finally:os.close(fd)

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def write(p,value):
    owned_dir(p.parent)
    if value is None:
        if p.exists():p.unlink();syncdir(p.parent)
        return
    data,mode=value
    fd,tmp=tempfile.mkstemp(prefix='.cf6-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        os.replace(tmp,p);syncdir(p.parent)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def backup(project,files):
    root=project/'backups'
    if not root.exists():root.mkdir(mode=0o700)
    owned_dir(root)
    target=Path(tempfile.mkdtemp(prefix='v60-rc3-',dir=root)); os.chmod(target,0o700)
    for rel,x in files.items():
        if x is None:continue
        p=target/rel
        # Explicit permissions for every newly created backup directory,
        # independent of the caller's umask. Never chmod existing directories.
        parent=target
        for part in Path(rel).parent.parts:
            parent=parent/part
            parent.mkdir(mode=0o700,exist_ok=True)
            owned_dir(parent)
        write(p,x)
    metadata=json.dumps({rel:None if x is None else {'sha256':digest(x[0]),'mode':x[1]} for rel,x in files.items()},indent=2)+'\n'
    write(target/'state.json',(metadata.encode('utf-8'),0o600))
    syncdir(root)
    print('BACKUP:',target,flush=True)
    return target
