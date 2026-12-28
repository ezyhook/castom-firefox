#!/usr/bin/env python3
"""Explicit root migration of only the verified v5.10.18 daemon; reversible."""
import hashlib
import importlib.util
import json
import os
import pwd
import stat
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIB = Path('/usr/local/lib/castom-firefoxd-v57')
RUN = Path('/run/castom-firefoxd')
TARGET = LIB/'daemon.py'
BACKUP = LIB/'daemon.py.pre-logging-v51019'
SERVICE = 'castom-firefoxd.service'
OLD = '15d9eafb2a3e73c944aee2e8b2a8de9f299289b9134413c66886952c181aa2c3'
NEW = 'c021936f9c7aba36b19491caf6be9026eb578c8a8d683634249b5cf77ecf69ed'
HASHES = {
 'start-gateway.py':'3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e',
 'dns-template.json':'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924',
 'dns_settings.py':'841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c',
 'filter.c':'55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790',
 'admin.py':'d80fdc5e5cef38d9c142aab3cb217565dfeacfc87a398d96a2fe48d6236a8356',
}

def need(ok,msg):
    if not ok: raise ValueError(msg)

def digest(data): return hashlib.sha256(data).hexdigest()

def protected(p, directory=False):
    p=Path(p); s=p.lstat()
    need(p.resolve()==p and s.st_uid==0 and not s.st_mode&0o022 and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)), 'Unsafe root path: '+str(p))
    for par in p.parents:
        s=par.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'Unsafe parent: '+str(par))
    return p

def load_admin():
    protected(LIB,True)
    for name,h in HASHES.items():
        need(digest(protected(LIB/name).read_bytes())==h,'Unexpected installed source: '+name)
    protected(LIB/'filter.o')
    spec=importlib.util.spec_from_file_location('cf57_verified_admin', LIB/'admin.py')
    a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
    return a

def ping(a,uid,dynamic):
    user=pwd.getpwuid(uid)
    code='import json,socket,struct,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(2);s.connect("/run/castom-firefoxd/control.sock");assert struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0;s.sendall(b\'{"op":"ping"}\\n\');r=json.loads(s.makefile("rb").readline());v=r["result"];assert r["ok"] and v["version"]=="5.5" and v["updates"]=="5.7" and v["uid"]==int(sys.argv[1]);assert v.get("gateway_security")=="dynamic-uid-v2";assert v.get("performance")=="batched-status-v1";assert v.get("gateway_audit")=="cooperative-v1";assert v.get("relay_logging")== ("warning-v1" if int(sys.argv[2]) else None)'
    for _ in range(20):
        try:
            a.run('setpriv',f'--reuid={uid}',f'--regid={user.pw_gid}','--init-groups','--','/usr/bin/python3','-I','-c',code,str(uid),str(int(dynamic)))
            return
        except subprocess.CalledProcessError:
            time.sleep(.25)
    raise ValueError('Controller API verification failed')

def switch(a,uid,current,replacement,dynamic):
    # Lock is held by caller and runtime dir must survive service stop.
    a.check_idle()
    proof=RUN/'update-probe.json'
    if proof.exists() or proof.is_symlink(): protected(proof).unlink()
    try:
        a.run('systemctl','stop',SERVICE)
        a.check_idle()
        a.atomic(TARGET,replacement)
        a.run('systemctl','start',SERVICE)
        ping(a,uid,dynamic)
    except BaseException:
        print('ERROR: migration failed; restoring previous daemon',file=sys.stderr,flush=True)
        a.run('systemctl','stop',SERVICE)
        a.check_idle()
        a.atomic(TARGET,current)
        a.run('systemctl','start',SERVICE)
        ping(a,uid,not dynamic)
        raise

def migrate(a,uid,action,payload):
    need(digest(payload)==NEW,'Invalid migration payload')
    protected(RUN,True); protected(RUN/'runs',True)
    need(str(TARGET) in a.run('systemctl','show',SERVICE,'-p','ExecStart','--value'),'Unexpected controller ExecStart')
    need(a.run('systemctl','show',SERVICE,'-p','RuntimeDirectoryPreserve','--value').strip()=='yes','Runtime directory must survive service stop')
    with a.lock():
        a.check_idle()
        current=protected(TARGET).read_bytes(); h=digest(current)
        need(h in (OLD,NEW),'Unknown installed daemon; no changes made')
        if BACKUP.exists() or BACKUP.is_symlink():
            previous=protected(BACKUP).read_bytes()
            need(digest(previous)==OLD,'Unexpected saved controller')
        else:
            previous=None
        if action=='install':
            need(a.run('systemctl','is-active',SERVICE).strip()=='active','Controller must be active')
            if h==NEW:
                need(previous is not None,'Missing original controller backup')
                ping(a,uid,True); print('PASS: already installed'); return
            if previous is None: a.atomic(BACKUP,current,0o600)
            switch(a,uid,current,payload,True)
            print('PASS: relay warning logging installed; v5.10.18 retained')
        elif action=='rollback':
            if h==OLD:
                ping(a,uid,False); print('PASS: v5.10.18 controller already selected'); return
            need(previous is not None,'Original controller backup missing')
            switch(a,uid,current,previous,False)
            print('PASS: v5.10.18 controller restored')
        else: raise ValueError('Use install or rollback')

def main():
    need(os.getuid()==0,'Use sudo from configured desktop user')
    need(len(sys.argv)==2 and sys.argv[1] in ('install','rollback'),'Use install or rollback')
    os.umask(0o077); sys.dont_write_bytecode=True
    a=load_admin(); c,uid=a.config()
    need(HERE==Path(c['project'])/'v5.10.19','Run from configured project')
    migrate(a,uid,sys.argv[1],(HERE/'system/daemon.py').read_bytes())

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,RuntimeError,KeyError,subprocess.SubprocessError) as e: raise SystemExit('ERROR: '+str(e))
