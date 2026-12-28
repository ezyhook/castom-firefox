#!/usr/bin/env python3
"""Legacy-layout regression adapters for shared application modules.

This suite intentionally retains RC1 fixtures and the historical controllers.
Current layout-2 coverage lives in test_fresh_*, test_runtime_* and lifecycle
tests; neither set replaces desktop acceptance of the built release artifact.
"""
import os,subprocess,shutil,tempfile,sys
from pathlib import Path
HERE=Path(__file__).resolve().parents[2]
EXCLUDE={'updates':{'test_install_user_idempotent'},'storage':{'test_install_patch_and_idempotence'},'transfer':{'test_installer'}}
LOADER='''import sys,unittest
excluded=set(sys.argv[1:]); suite=unittest.defaultTestLoader.discover('.')
def flatten(s):
    for t in s:
        if isinstance(t,unittest.TestSuite):yield from flatten(t)
        elif t.id().rsplit('.',1)[-1] not in excluded:yield t
result=unittest.TextTestRunner(verbosity=1).run(unittest.TestSuite(flatten(suite)))
print('RESULT: tests=%d failures=%d errors=%d skipped=%d'%(result.testsRun,len(result.failures),len(result.errors),len(result.skipped)))
sys.exit(not result.wasSuccessful())'''
if os.getuid()==0:raise SystemExit('Run tests as non-root')
failed=False
with tempfile.TemporaryDirectory(prefix='cf6-rc2-tests-') as td:
    temp=Path(td);home=temp/'home';home.mkdir(mode=0o700)
    project=temp/'project';shutil.copytree(HERE/'tests/fixtures/rc1',project)
    shutil.copytree(HERE/'payload',project,dirs_exist_ok=True)
    env={**os.environ,'HOME':str(home),'XDG_CONFIG_HOME':str(home/'config'),'XDG_DATA_HOME':str(home/'data'),'XDG_CACHE_HOME':str(home/'cache'),'XDG_STATE_HOME':str(home/'state'),'PYTHONDONTWRITEBYTECODE':'1','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'}
    for group in ('core','ui','updates','storage','transfer','controller'):
        folder=project/'app'/group if group!='controller' else project/'controller-tests'
        shutil.copytree(HERE/'tests/legacy/compat'/group,folder,dirs_exist_ok=True)
        if group=='controller':shutil.copytree(project/'system/controller',folder/'system',dirs_exist_ok=True)
        # Historic installer tests read the RC1 fixture, not the relocated tree.
        if group in ('updates','storage','transfer'):
            for filename in ('install_user.py','install_v58.py','install.py','admin.py'):
                p=folder/filename
                if p.exists():
                    s=p.read_text();s=s.replace('PROJECT=HERE.parent','PROJECT=HERE.parent.parent').replace('PROJECT = HERE.parent','PROJECT = HERE.parent.parent');p.write_text(s)
        print('\n==========',group,'==========',flush=True)
        proc=subprocess.run([sys.executable,'-B','-c',LOADER,*sorted(EXCLUDE.get(group,()))],cwd=folder,env=env,timeout=240)
        failed|=proc.returncode!=0
raise SystemExit(failed)
