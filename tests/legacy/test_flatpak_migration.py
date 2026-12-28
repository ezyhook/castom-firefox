"""Copy real files with rsync; simulate Flatpak/OSTree CLI, no host stores."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import flatpak_migration as m

APP=m.FIREFOX
RUNTIME='runtime/org.freedesktop.Platform/x86_64/25.08'
COMMIT='a'*64
RUNTIME_COMMIT='b'*64


class Migration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='cf-flatpak-migrate-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.source=self.base/'old';self.source.mkdir(mode=0o700)
        self.data=self.base/'data';self.data.mkdir(mode=0o700)
        self.target=self.data/'flatpak'
        self.file(self.source/'repo/config',b'[core]\nmode=bare-user-only\n')
        (self.source/'repo/refs').mkdir()
        obj=self.file(self.source/'repo/objects/aa/object.file',b'object data')
        self.app=self.source/APP/COMMIT;self.app.mkdir(parents=True)
        self.runtime=self.source/RUNTIME/RUNTIME_COMMIT;self.runtime.mkdir(parents=True)
        os.link(obj,self.app/'linked-object')
        (self.app/'sandbox-link').symlink_to('/usr/bin/example')
        (self.app.parent/'active').symlink_to(COMMIT)
        (self.runtime.parent/'active').symlink_to(RUNTIME_COMMIT)
        os.setxattr(obj,'user.cf-test',b'attribute')
        obj.chmod(0o444)
        self.commands=[]
        self.real_command=m.command
        self.mock=patch.multiple(m,FLATPAK='/usr/bin/true',OSTREE='/usr/bin/false',command=self.command)
        self.mock.start();self.addCleanup(self.mock.stop)

    def file(self,path,content):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(content);return path

    def command(self,args,env,timeout=3600):
        self.commands.append((list(args),dict(env)))
        if args[0]==m.RSYNC:
            return self.real_command(args,env,timeout)
        store=Path(env['FLATPAK_USER_DIR'])
        if args[0]==m.OSTREE:
            self.assertEqual(args,[m.OSTREE,'--repo='+str(store/'repo'),'fsck'])
            self.assertEqual(store,self.target)
            return 'fsck OK'
        self.assertEqual(args[0],m.FLATPAK)
        self.assertIn('--user',args)
        self.assertIn(store,(self.source,self.target))
        if args[1]=='list':return APP if '--app' in args else RUNTIME.removeprefix('runtime/')
        if args[1]=='remotes':return 'flathub\thttps://dl.flathub.org/repo/'
        ref=args[-1];commit=COMMIT if ref==APP else RUNTIME_COMMIT
        if '--show-commit' in args:return commit
        if '--show-origin' in args:return 'flathub'
        if '--show-runtime' in args:return RUNTIME
        if '--show-location' in args:return str(store/ref/commit)
        raise AssertionError(args)

    def stage(self,mounts=()):return m.stage_store(self.source,self.target,mounts)

    def test_verified_copy_keeps_hardlinks_symlinks_modes_and_xattrs(self):
        expected=m.snapshot(self.source,())
        refs,runtime,remotes=self.stage()
        self.assertEqual(set(refs),{APP,RUNTIME});self.assertEqual(runtime,RUNTIME)
        self.assertEqual(m.snapshot(self.target,()),expected)
        self.assertEqual(m.snapshot(self.source,()),expected)
        a=self.target/'repo/objects/aa/object.file';b=self.target/APP/COMMIT/'linked-object'
        self.assertEqual(a.stat().st_ino,b.stat().st_ino)
        self.assertNotEqual(a.stat().st_ino,(self.source/'repo/objects/aa/object.file').stat().st_ino)
        self.assertEqual(os.getxattr(a,'user.cf-test'),b'attribute')
        self.assertEqual(os.readlink(self.target/APP/COMMIT/'sandbox-link'),'/usr/bin/example')
        self.assertFalse(any('--system' in args for args,_ in self.commands))

    def test_existing_target_never_replaced(self):
        self.target.mkdir();sentinel=self.file(self.target/'sentinel',b'keep')
        with self.assertRaisesRegex(ValueError,'already exists'):self.stage()
        self.assertEqual(sentinel.read_bytes(),b'keep')

    def test_ordinary_flatpak_store_refused(self):
        with patch.dict(os.environ,XDG_DATA_HOME=str(self.data)):
            with self.assertRaisesRegex(ValueError,'overlaps ordinary'):self.stage()
        self.assertFalse(self.target.exists())

    def test_source_mount_refused(self):
        with self.assertRaisesRegex(ValueError,'Mounted filesystem'):self.stage((self.source/'repo',))
        self.assertFalse(self.target.exists())

    def test_special_file_refused(self):
        os.mkfifo(self.source/'fifo')
        with self.assertRaisesRegex(ValueError,'Special file'):self.stage()
        self.assertFalse(self.target.exists())

    def test_absolute_old_store_link_refused(self):
        (self.source/'old-link').symlink_to(self.app)
        with self.assertRaisesRegex(ValueError,'Absolute link'):self.stage()
        self.assertFalse(self.target.exists())

    def test_external_parent_repo_refused(self):
        (self.source/'repo/config').write_text('[core]\nparent=/other/repo\n')
        with self.assertRaisesRegex(ValueError,'External parent'):self.stage()
        self.assertFalse(self.target.exists())

    def test_outside_deployment_refused(self):
        def outside(args,env,timeout=3600):
            if '--show-location' in args:return '/tmp/not-the-store'
            return self.command(args,env,timeout)
        with patch.object(m,'command',side_effect=outside):
            with self.assertRaisesRegex(ValueError,'outside'):self.stage()
        self.assertFalse(self.target.exists())

    def test_corrupted_copy_removed_source_preserved(self):
        def corrupt(args,env,timeout=3600):
            result=self.command(args,env,timeout)
            if args[0]==m.RSYNC:
                self.file(self.target/'new-file',b'different')
            return result
        before=m.snapshot(self.source,())
        with patch.object(m,'command',side_effect=corrupt):
            with self.assertRaisesRegex(ValueError,'differ'):self.stage()
        self.assertFalse(self.target.exists());self.assertEqual(m.snapshot(self.source,()),before)

    def test_fsck_failure_preserves_source(self):
        def fail(args,env,timeout=3600):
            if args[0]==m.OSTREE:raise OSError('fsck failed')
            return self.command(args,env,timeout)
        before=m.snapshot(self.source,())
        with patch.object(m,'command',side_effect=fail):
            with self.assertRaisesRegex(OSError,'fsck failed'):self.stage()
        self.assertFalse(self.target.exists());self.assertEqual(m.snapshot(self.source,()),before)

    def test_source_change_after_copy_refused(self):
        def change(args,env,timeout=3600):
            result=self.command(args,env,timeout)
            if args[0]==m.RSYNC:self.file(self.source/'unexpected',b'new data')
            return result
        with patch.object(m,'command',side_effect=change):
            with self.assertRaisesRegex(ValueError,'Source Flatpak changed'):self.stage()
        self.assertFalse(self.target.exists());self.assertEqual((self.source/'unexpected').read_bytes(),b'new data')

    def test_ref_change_refused(self):
        def change(args,env,timeout=3600):
            if args[1]=='remotes' and env['FLATPAK_USER_DIR']==str(self.target):return 'other\thttps://example.invalid/'
            return self.command(args,env,timeout)
        with patch.object(m,'command',side_effect=change):
            with self.assertRaisesRegex(ValueError,'refs, commits'):self.stage()
        self.assertFalse(self.target.exists());self.assertTrue(self.source.exists())


if __name__=='__main__':unittest.main(verbosity=2)
