"""Offline real Flatpak/OSTree deployment fixture, no network or browser launch.

Only run with the actual CLI dependencies installed. All XDG data and both
stores are private temporary directories. The unsigned remote is a local,
synthetic test fixture, never an installer setting or upstream repository.
"""
import contextlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import flatpak_migration as m

RUNTIME='org.castomfirefox.TestRuntime'
ARCH='x86_64'
BRANCH='stable'


@contextlib.contextmanager
def command_diagnostics():
    try:
        yield
    except subprocess.CalledProcessError as exc:
        raise AssertionError(f'{exc}\nstdout:\n{exc.stdout or ""}\nstderr:\n{exc.stderr or ""}') from exc


@unittest.skipUnless(os.getuid()!=0 and all(os.access(x,os.X_OK) for x in (m.FLATPAK,m.OSTREE,m.RSYNC)),
                     'Real Flatpak, OSTree and rsync required as non-root')
class RealMigration(unittest.TestCase):
    def test_local_deployment_and_fsck(self):
        with command_diagnostics(), tempfile.TemporaryDirectory(prefix='cf-real-flatpak-') as name:
            base=Path(name)
            repo=base/'remote';source=base/'old';data=base/'data'
            for path in (source,data,base/'xdg-data',base/'xdg-config',base/'xdg-cache',base/'xdg-state'):
                path.mkdir(mode=0o700)
            with patch.dict(os.environ, XDG_DATA_HOME=str(base/'xdg-data'),XDG_CONFIG_HOME=str(base/'xdg-config'),
                            XDG_CACHE_HOME=str(base/'xdg-cache'),XDG_STATE_HOME=str(base/'xdg-state')):
                env=m.environment(source)
                runtime=base/'runtime-build';(runtime/'usr/bin').mkdir(parents=True)
                # build-export requires files/ even when --runtime exports usr/.
                (runtime/'files').mkdir()
                (runtime/'metadata').write_text('[Runtime]\nname='+RUNTIME+'\nruntime='+RUNTIME+'/'+ARCH+'/'+BRANCH+'\nsdk='+RUNTIME+'/'+ARCH+'/'+BRANCH+'\n')
                (runtime/'usr/bin/fixture').write_bytes(b'local synthetic runtime data\n')
                app=base/'app-build';(app/'files/bin').mkdir(parents=True);(app/'export').mkdir()
                (app/'metadata').write_text('[Application]\nname=org.mozilla.firefox\nruntime='+RUNTIME+'/'+ARCH+'/'+BRANCH+'\nsdk='+RUNTIME+'/'+ARCH+'/'+BRANCH+'\ncommand=fixture\n')
                exe=app/'files/bin/fixture';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o755)
                def fp(*args):return m.command([m.FLATPAK,*args],env,timeout=120)
                fp('build-export','--runtime','--arch='+ARCH,str(repo),str(runtime),BRANCH)
                fp('build-export','--arch='+ARCH,str(repo),str(app),BRANCH)
                fp('remote-add','--user','--no-gpg-verify','fixture',repo.as_uri())
                fp('install','--user','--noninteractive','--assumeyes','--no-related','--no-deps','fixture','runtime/'+RUNTIME+'/'+ARCH+'/'+BRANCH,m.FIREFOX)
                before=m.deployments(source)
                after=m.stage_store(source,data/'flatpak',())
                self.assertEqual(before,after)
                self.assertEqual(m.deployments(data/'flatpak'),before)
                self.assertTrue(source.is_dir())
                self.assertFalse((base/'xdg-data/flatpak/repo').exists())

if __name__=='__main__':unittest.main(verbosity=2)
