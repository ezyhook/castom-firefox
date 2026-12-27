#!/usr/bin/python3 -I
"""All managed Flatpak commands use the independent user installation."""
import os
import pwd
import re
import stat
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from project_paths import ActivePaths
from browser_model import DEFAULT_BROWSER, browser_spec

FLATPAK='/usr/bin/flatpak'
REF=browser_spec().ref

def need(ok, message):
    if not ok: raise ValueError(message)

def store_env():
    uid=os.getuid()
    need(uid!=0,'Private Flatpak must run as normal user')
    home=Path(pwd.getpwuid(uid).pw_dir)
    store=ActivePaths(Path(__file__).resolve().parent.parent.parent).directory('flatpak')
    st=store.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and not st.st_mode&0o077,
         'Private Flatpak directory must be owned by user and mode 0700')
    need(store.resolve()==store,'Private Flatpak directory must not use symlinks')
    xdg=Path(os.environ.get('XDG_DATA_HOME') or home/'.local/share')
    if not xdg.is_absolute(): xdg=home/'.local/share'
    ordinary=(xdg/'flatpak').resolve()
    default=(home/'.local/share/flatpak').resolve()
    for path in (ordinary,default):
        need(path!=store and path not in store.parents and store not in path.parents,
             'Private and ordinary Flatpak directories overlap')
    env={**os.environ,'HOME':str(home),'FLATPAK_USER_DIR':str(store)}
    return store,env

def verify(store,env, *, browser=DEFAULT_BROWSER):
    # The chosen ref comes only from the fixed model. A missing LibreWolf
    # deployment must never be treated as a verified Firefox deployment.
    ref=browser_spec(browser).ref
    need(env.get('FLATPAK_USER_DIR')==str(store),
         'Private Flatpak verification store mismatch')
    def info(ref,option):
        r=subprocess.run([FLATPAK,'info','--user',option,ref],env={**env,'LC_ALL':'C.UTF-8'},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=8)
        need(r.returncode==0,'Private Flatpak deployment missing: '+ref+'; '+r.stderr[-400:])
        return r.stdout.strip()
    def location(ref):
        path=Path(info(ref,'--show-location'))
        prefix=store/ref
        need(path.is_absolute() and path.parent==prefix and re.fullmatch(r'[0-9a-f]{64}',path.name) and path.is_dir() and path.resolve()==path,
             'Deployment outside private Flatpak: '+str(path))
    location(ref)
    runtime=info(ref,'--show-runtime').removeprefix('runtime/')
    need(re.fullmatch(r'[A-Za-z0-9._-]+/x86_64/[A-Za-z0-9._-]+',runtime),'Unexpected runtime')
    location('runtime/'+runtime)
    if browser != DEFAULT_BROWSER:
        need(info(ref,'--show-origin')=='flathub',
             'Unexpected LibreWolf origin')
        result=subprocess.run([FLATPAK,'remotes','--user','--columns=name,url,options'],
                              env={**env,'LC_ALL':'C.UTF-8'},stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=8)
        rows=[row.split() for row in result.stdout.splitlines() if row.strip()]
        need(result.returncode==0 and len(rows)==1 and len(rows[0])>=2
             and rows[0][0]=='flathub'
             and rows[0][1].rstrip('/')=='https://dl.flathub.org/repo'
             and 'no-gpg-verify' not in result.stdout,
             'Unrecognized or unsigned private LibreWolf remote')

def main(args):
    if args == ['store-path']:
        print(store_env()[0]); return
    if args and args[0]=='verify-browser':
        need(len(args)==2,'Expected one browser type')
        spec=browser_spec(args[1])
        store,env=store_env()
        verify(store,env,browser=spec.key)
        print('PASS: independent '+spec.title+' and runtime')
        return
    if args and args[0]=='run-browser':
        need(len(args)>3 and '--' in args[2:], 'Invalid managed browser launch')
        spec=browser_spec(args[1])
        boundary=args.index('--',2)
        options=args[2:boundary]
        need('--user' in options and all(opt.startswith('--') and opt!='--system'
             and not opt.startswith('--installation') for opt in options),
             'Only private user installation is supported')
        store,env=store_env()
        verify(store,env,browser=spec.key)
        os.execve(FLATPAK,[FLATPAK,'run',*options,spec.ref,*args[boundary+1:]],env)
        return
    need(args and args[0] in ('info','list','remote-info','run','update','uninstall'),'Unexpected private Flatpak command')
    need('--user' in args and not any(a=='--system' or a.startswith('--installation') for a in args),'Only private user installation is supported')
    store,env=store_env()
    verify(store,env)
    os.execve(FLATPAK,[FLATPAK,*args],env)

if __name__=='__main__':
    try: main(sys.argv[1:])
    except (OSError,ValueError,subprocess.SubprocessError) as e: raise SystemExit('ERROR: '+str(e)+' (no ordinary Flatpak fallback)')
