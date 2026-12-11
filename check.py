#!/usr/bin/env python3
"""Read-only inventory of a v5.10.17 UI / v5.10.19 controller installation."""
import argparse
import hashlib
import json
import os
import pwd
import socket
import stat
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
from project_paths import LEGACY_CONTROLLER_LIB, LEGACY_FLATPAK
# Legacy-only inventory used for validating an existing RC3 installation.
ROOT_LIB = LEGACY_CONTROLLER_LIB
REF = 'app/org.mozilla.firefox/x86_64/stable'
EXPECTED = {'version':'5.5','updates':'5.7','gateway_security':'dynamic-uid-v2',
            'performance':'batched-status-v1','gateway_audit':'cooperative-v1','relay_logging':'warning-v1'}

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def safe_regular(path, uid=None, root=False):
    s=path.lstat()
    if not stat.S_ISREG(s.st_mode) or path.resolve()!=path:
        raise ValueError('not a regular non-symlink path')
    if uid is not None and s.st_uid!=uid:
        raise ValueError('unexpected owner')
    if root:
        if s.st_mode&0o022:
            raise ValueError('root file writable by others')
        for p in path.parents:
            a=p.lstat()
            if not stat.S_ISDIR(a.st_mode) or a.st_uid!=0 or a.st_mode&0o022:
                raise ValueError('unsafe root parent: '+str(p))
    return s

def compare(path, digest, uid, root=False):
    try:
        safe_regular(path,uid,root)
        actual=sha(path)
        if actual!=digest:
            return 'DIFFERENT',actual
        return 'PASS',''
    except (OSError,ValueError) as e:
        return 'UNKNOWN',str(e)

def command(*args,env=None):
    r=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=12,check=True)
    return r.stdout.strip()

def ping():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(8);s.connect('/run/castom-firefoxd/control.sock')
        if struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=0:
            raise ValueError('Controller peer is not root')
        s.sendall(b'{"op":"ping"}\n')
        with s.makefile('rb') as f: r=json.loads(f.readline(65537))
        if not r.get('ok') or not isinstance(r.get('result'),dict):raise ValueError('Invalid controller response')
        v=r['result']
        if v.get('uid')!=os.getuid() or any(v.get(k)!=x for k,x in EXPECTED.items()):raise ValueError('Unexpected controller API: '+str(v))
        return {k:v[k] for k in EXPECTED}

def flatpak_locations():
    home=Path(pwd.getpwuid(os.getuid()).pw_dir)
    store=home/LEGACY_FLATPAK; st=store.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077 or store.resolve()!=store:raise ValueError('Unsafe private Flatpak store')
    env={**os.environ,'HOME':str(home),'LC_ALL':'C.UTF-8','FLATPAK_USER_DIR':str(store)}
    normal_env={k:v for k,v in env.items() if k!='FLATPAK_USER_DIR'}
    def info(e,opt,ref):return command('/usr/bin/flatpak','info','--user',opt,ref,env=e)
    app=Path(info(env,'--show-location',REF)); runtime=info(env,'--show-runtime',REF).removeprefix('runtime/')
    run=Path(info(env,'--show-location','runtime/'+runtime))
    import re
    if not re.fullmatch(r'[A-Za-z0-9._-]+/x86_64/[A-Za-z0-9._-]+',runtime):raise ValueError('Unexpected runtime ref')
    for path,ref in ((app,REF),(run,'runtime/'+runtime)):
        if path.parent!=store/ref or not re.fullmatch(r'[0-9a-f]{64}',path.name) or path.resolve()!=path or not path.is_dir():raise ValueError('Deployment outside private installation: '+str(path))
    normal=Path(info(normal_env,'--show-location',REF)).resolve()
    if normal==app or normal.is_relative_to(store):raise ValueError('Ordinary and private deployment overlap')
    return {'private_app':str(app),'private_runtime':str(run),'normal_app':str(normal)}
