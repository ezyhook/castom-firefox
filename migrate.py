#!/usr/bin/env python3
"""RC2 migration: new application tree, unchanged privileged controller."""
import contextlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import helpers as h
from project_paths import LEGACY_BRIDGE, LEGACY_LAUNCH_BRIDGE, LEGACY_MANAGER_BRIDGE

HERE=Path(__file__).resolve().parent
M=json.loads((HERE/'manifest.json').read_text())
SWITCH=(LEGACY_LAUNCH_BRIDGE,LEGACY_BRIDGE,LEGACY_MANAGER_BRIDGE,'castom-firefox','VERSION')
TREES=('app','system')

def need(ok,msg): h.need(ok,msg)
def digest(data): return h.digest(data)
def file(p): return h.read_local(p)
def entries(root):
    h.owned_dir(root)
    results={}
    for p in root.rglob('*'):
        if p.is_symlink(): raise ValueError('Symlink refused: '+str(p))
        if p.is_dir(): h.owned_dir(p)
        else:
            data,mode=file(p)
            results[str(p.relative_to(root))]=digest(data)
    return results

def verify_package():
    for folder,key in (('payload','payload'),('original','original')):
        need(entries(HERE/folder)==M[key],'Package integrity failed: '+folder)
    need(set(M['original'])==set(SWITCH),'Unexpected rollback manifest')
    for rel in SWITCH:need(M['original'][rel]==M['old'][rel],'Original mismatch: '+rel)

def expected_tree(name):return {k[len(name)+1:]:v for k,v in M['payload'].items() if k.startswith(name+'/')}
def verify_tree(project,name):
    p=project/name
    if not p.exists() and not p.is_symlink(): return False
    actual=entries(p)
    previous=[{k[len(name)+1:]:v for k,v in revision.items() if k.startswith(name+'/')}
              for revision in (M['legacy_payload'],*M.get('previous_payloads',[]))]
    need(actual in (expected_tree(name),*previous),'Existing tree is not a known source revision: '+name)
    return True

def inspect(project,allow_damaged_trees=False):
    h.owned_dir(project); files={}; selected=[]
    from project_paths import layout_version
    need(layout_version(project)==1,'Layout 2 is not supported by the legacy migration')
    for rel,old in M['old'].items():
        x=file(project/rel); need(x is not None,'Missing installed file: '+rel)
        sha=digest(x[0]); new=M['payload'].get(rel) if rel in SWITCH else None
        need(sha==old or sha==new,'Unexpected installed file: '+rel)
        if rel in SWITCH:
            files[rel]=x;selected.append(sha==new)
    trees={}
    for name in TREES:
        try:trees[name]=verify_tree(project,name)
        except (OSError,ValueError):
            if not allow_damaged_trees:raise
            trees[name]=False
            print('REVIEW: damaged or modified tree retained:',name)
    state='rc2' if all(selected) else 'rc1' if not any(selected) else 'partial'
    if state=='rc2' and not all(trees.values()): state='partial'
    return state,files,trees

def manager_pids(project):
    found=set(h.manager_pids(project))
    target=project/'app/ui/manager.py'
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            if proc.stat().st_uid!=os.getuid():continue
            args=(proc/'cmdline').read_bytes().split(b'\0');cwd=Path(os.readlink(proc/'cwd'))
            for arg in args[1:]:
                if arg.endswith(b'manager.py'):
                    p=Path(os.fsdecode(arg));p=p if p.is_absolute() else cwd/p
                    if p.resolve()==target:found.add(proc.name)
        except (OSError,ValueError):continue
    return sorted(found)

def idle(project):
    need(not h.active_units(),'Close all isolated browsers first')
    need(not manager_pids(project),'Close Castom Firefox Manager first')

def stage_tree(project,name):
    if verify_tree(project,name):return
    # Publish only a complete verified directory. Never replace an existing tree.
    with tempfile.TemporaryDirectory(prefix='.cf6-rc2-',dir=project) as td:
        temp=Path(td)/name
        shutil.copytree(HERE/'payload'/name,temp)
        for p in [temp,*temp.rglob('*')]:
            if p.is_dir():p.chmod(0o700)
            else:p.chmod(0o700 if p.stat().st_mode&0o100 else 0o600)
        need(entries(temp)==expected_tree(name),'Staged tree integrity failed: '+name)
        need(not (project/name).exists() and not (project/name).is_symlink(),'Tree appeared during migration: '+name)
        # Linux renameat2 with RENAME_NOREPLACE prevents an empty directory race.
        import ctypes
        libc=ctypes.CDLL(None,use_errno=True)
        rc=libc.renameat2(-100,os.fsencode(temp),-100,os.fsencode(project/name),1)
        if rc:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        h.syncdir(project)

def change(project,action):
    state,files,trees=inspect(project,allow_damaged_trees=action=='rollback')
    if action=='upgrade':
        need(state!='partial','Interrupted migration: use --rollback first')
        if state=='rc2':print('PASS: RC2 already installed');return
        for name in TREES:stage_tree(project,name)
        folder='payload';order=SWITCH;want='rc2'
    else:
        if state=='rc1':print('PASS: RC1 already selected; staged trees retained');return
        folder='original';order=tuple(reversed(SWITCH));want='rc1'
    h.backup(project,files)
    touched=[]
    try:
        for rel in order:
            need(file(project/rel)==files[rel],'File changed during migration: '+rel)
            touched.append(rel)
            data=(HERE/folder/rel).read_bytes()
            h.write(project/rel,(data,files[rel][1]))
        need(inspect(project,allow_damaged_trees=action=='rollback')[0]==want,'Post-install integrity check failed')
    except BaseException:
        for rel in reversed(touched):h.write(project/rel,files[rel])
        raise
    print('PASS: '+('6.0 RC2 relocated application installed' if want=='rc2' else 'RC1 restored; app/system retained for inspection'))

def main():
    need(len(sys.argv)==2 and sys.argv[1] in ('--check','--upgrade','--rollback'),'Use --check, --upgrade or --rollback')
    need(os.getuid()!=0,'Run as normal desktop user');os.umask(0o077)
    project=HERE.parent;verify_package()
    if sys.argv[1]=='--check':
        state,_,trees=inspect(project);h.live_check();print('STATE:',state);print('TREES:',json.dumps(trees));print('ACTIVE SERVICES:',h.active_units() or 'none');print('MANAGER PIDS:',manager_pids(project) or 'none');print('PASS: read-only migration check');return
    with h.lock():
        idle(project);h.live_check();idle(project);change(project,sys.argv[1][2:])

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:raise SystemExit('ERROR: '+str(e))
