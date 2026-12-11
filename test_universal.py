"""Focused tests for the RC4 orchestration layer; no privileged commands."""
import contextlib
import io
import tarfile
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call
import universal as u
import installer as i

ENV={'distro':'ubuntu','arch':'x86_64','desktop':'GNOME','session':'wayland','wayland':True,'bus':True}

class Universal(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.project=Path(td.name)/'project';self.binary=Path(td.name)/'sing-box'
        data=bytearray(100);data[:6]=b'\x7fELF\x02\x01';data[18:20]=b'\x3e\x00'
        self.binary.write_bytes(data);self.binary.chmod(0o700)
        self.digest=i.baseline.sha(self.binary)
        self.packages=patch.object(u,'missing_packages',return_value=[]);self.packages.start();self.addCleanup(self.packages.stop)
        self.desktop_report=patch.object(u,'desktop_report');self.desktop_report.start();self.addCleanup(self.desktop_report.stop)

    def test_checkout_permissions(self):
        checkout=self.project
        previous=os.umask(0o002)
        try:
            checkout.mkdir()
            (checkout/'client.py').write_text('pass\n')
        finally:
            os.umask(previous)
        self.assertEqual(checkout.stat().st_mode&0o777,0o775)
        with self.assertRaisesRegex(ValueError,'mode 0775; group/other writable'):
            i.rc2.entries(checkout)
        self.assertEqual(checkout.stat().st_mode&0o777,0o775)
        checkout.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'Writable by others'):
            i.rc2.entries(checkout)
        (checkout/'client.py').chmod(0o644)
        self.assertEqual(i.rc2.entries(checkout),{'client.py':i.h.digest(b'pass\n')})

    @contextlib.contextmanager
    def checkout(self, parent=None):
        root=self.project if parent is None else parent/'arbitrary-source-name'
        root.mkdir(mode=0o700)
        shutil.copytree(i.HERE/'payload',root/'payload')
        for path in (root/'payload',*(root/'payload').rglob('*')):
            path.chmod(0o700 if path.is_dir() or path.stat().st_mode&0o100 else 0o600)
        with patch.object(i,'HERE',root):
            yield root

    def test_default_is_physical_checkout_not_home(self):
        with self.checkout() as root:
            self.assertEqual(i.default_project(),root)
            self.assertEqual(u.classify(root,'absent'),'fresh')
            with self.assertRaisesRegex(ValueError,'actual project'):
                u.classify(root,'existing')
            self.assertFalse((root/'app').exists())
            alias=root.parent/'link'
            alias.symlink_to(root,target_is_directory=True)
            self.assertEqual(i.project_path(alias/'payload/..'),root)

    def test_checkout_relative_plan_does_not_write(self):
        with self.checkout() as root:
            before=i.rc2.entries(root)
            with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i,'dependencies',return_value=[]),patch.object(u.subprocess,'run') as command:
                u.install(i.default_project(),plan=True)
                command.assert_not_called()
            self.assertEqual(before,i.rc2.entries(root))
            self.assertFalse((root/i.CHECKOUT_MARK).exists())

    def test_checkout_fresh_resume_and_nested_parent(self):
        with self.checkout() as root:
            before=i.rc2.entries(root/'payload')
            i.fresh(root)
            self.assertEqual(i.inspect(root)[0][0],i.NEW)
            self.assertEqual(i.rc2.entries(root/'payload'),before)
            self.assertEqual(u.classify(root,'absent'),'resume')
            self.assertEqual(u.classify(root,'existing'),'finish')
            self.assertFalse((root/i.CHECKOUT_MARK).exists())
            self.assertEqual(i.default_project(),root)
            with self.checkout(parent=root) as nested:
                self.assertEqual(i.default_project(),root)
                self.assertEqual(u.classify(root,'existing'),'finish')
                self.assertFalse((nested/'app').exists())

    def test_checkout_recovers_interrupted_staging(self):
        with self.checkout() as root:
            publish=i.publish_no_replace
            calls=[]
            def fail_after_one(source,target):
                if calls:raise OSError('simulated interruption')
                publish(source,target);calls.append(target)
            with patch.object(i,'publish_no_replace',side_effect=fail_after_one):
                with self.assertRaisesRegex(OSError,'simulated interruption'):i.fresh(root)
            self.assertTrue((root/i.CHECKOUT_MARK).exists())
            self.assertFalse((root/i.MARK).exists())
            self.assertEqual(u.classify(root,'absent'),'fresh')
            i.fresh(root)
            self.assertTrue(i.inspect(root)[1])
            self.assertFalse((root/i.CHECKOUT_MARK).exists())

    def test_checkout_refuses_conflicts_without_overwriting(self):
        with self.checkout() as root:
            sentinel=root/'app';sentinel.mkdir();(sentinel/'personal').write_text('keep')
            with self.assertRaisesRegex(ValueError,'refusing to merge'):u.classify(root,'absent')
            self.assertEqual((sentinel/'personal').read_text(),'keep')
            self.assertFalse((root/i.CHECKOUT_MARK).exists())

    def test_checkout_refuses_modified_interrupted_payload(self):
        with self.checkout() as root:
            i.h.write(root/i.CHECKOUT_MARK,(b'{"origin":"checkout-staging","uid":'+str(os.getuid()).encode()+b'}',0o600))
            (root/'VERSION').write_text('unknown')
            with self.assertRaisesRegex(ValueError,'source differs'):i.fresh(root)
            self.assertEqual((root/'VERSION').read_text(),'unknown')

    def test_unknown_distro_refused(self):
        with self.assertRaisesRegex(ValueError,'Only Ubuntu and Arch'):
            u.preflight({**ENV,'distro':'debian'})

    def test_x11_refused(self):
        with self.assertRaisesRegex(ValueError,'Wayland'):
            u.preflight({**ENV,'session':'x11'})

    def test_unsupported_arch_refused(self):
        with self.assertRaisesRegex(ValueError,'x86_64'):
            u.preflight({**ENV,'arch':'aarch64'})

    def test_fresh_resume_finish(self):
        self.assertEqual(u.classify(self.project,'absent'),'fresh')
        i.fresh(self.project)
        self.assertEqual(u.classify(self.project,'absent'),'resume')
        self.assertEqual(u.classify(self.project,'existing'),'finish')

    def test_refuse_new_project_with_controller(self):
        with self.assertRaisesRegex(ValueError,'actual project'):
            u.classify(self.project,'existing')
        self.assertFalse(self.project.exists())

    def test_refuse_arbitrary_directory(self):
        self.project.mkdir();(self.project/'sentinel').write_text('keep')
        with self.assertRaises(ValueError):u.classify(self.project,'absent')
        self.assertEqual((self.project/'sentinel').read_text(),'keep')

    def test_partial_privileged_install_refused(self):
        path=self.project;path.mkdir()
        with patch.object(u,'SYSTEM_PATHS',(path,)),patch.object(i,'run',return_value='not-found'):
            with self.assertRaisesRegex(ValueError,'manual review'):u.controller_state()

    def test_plan_no_mutation(self):
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i,'dependencies',return_value=[]),patch.object(i,'fresh') as fresh,patch.object(u.subprocess,'run') as command:
            u.install(self.project,plan=True)
            fresh.assert_not_called();command.assert_not_called()
        self.assertFalse(self.project.exists())

    def test_binary_requires_independent_hash(self):
        self.assertEqual(u.approved_binary(self.binary,self.digest),(self.binary,self.digest))
        for digest in (None,'0'*64):
            with self.assertRaises(ValueError):u.approved_binary(self.binary,digest)
        self.binary.chmod(0o777)
        with self.assertRaises(ValueError):u.approved_binary(self.binary,self.digest)

    def test_download_failure_no_project_mutation(self):
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(i,'dependencies',return_value=[]),patch.object(u,'compile_probe'),patch.object(u,'download_release',side_effect=ValueError('bad download')),patch.object(i,'fresh') as fresh,patch('builtins.input',return_value='INSTALL'):
            with self.assertRaisesRegex(ValueError,'bad download'):u.install(self.project)
            fresh.assert_not_called()

    def test_release_extract_only_expected_member(self):
        archive=self.binary.parent/'asset.tar.gz';dest=self.binary.parent/'extracted';dest.mkdir()
        data=bytearray(100);data[:6]=b'\x7fELF\x02\x01';data[18:20]=b'\x3e\x00'
        with tarfile.open(archive,'w:gz') as tar:
            for name in (u.ASSET_MEMBER,'../../outside'):
                info=tarfile.TarInfo(name);info.size=len(data);tar.addfile(info,io.BytesIO(data))
        with patch.multiple(u,ASSET_SIZE=archive.stat().st_size,ASSET_SHA256=i.baseline.sha(archive)):
            path,digest=u.extract_release(archive,dest)
            self.assertEqual(path.read_bytes(),data)
            self.assertEqual(digest,i.baseline.sha(path))
            self.assertEqual(list(dest.iterdir()),[path])
            self.assertEqual(path.stat().st_mode&0o777,0o700)
        with patch.multiple(u,ASSET_SIZE=archive.stat().st_size,ASSET_SHA256='0'*64):
            with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):u.extract_release(archive,dest)

    def test_release_refuses_symlink_member(self):
        archive=self.binary.parent/'asset.tar.gz';dest=self.binary.parent/'extracted';dest.mkdir()
        with tarfile.open(archive,'w:gz') as tar:
            info=tarfile.TarInfo(u.ASSET_MEMBER);info.type=tarfile.SYMTYPE;info.linkname='/etc/passwd';tar.addfile(info)
        with patch.multiple(u,ASSET_SIZE=archive.stat().st_size,ASSET_SHA256=i.baseline.sha(archive)):
            with self.assertRaisesRegex(ValueError,'regular sing-box'):u.extract_release(archive,dest)
        self.assertFalse(any(dest.iterdir()))

    def test_successful_stage_order(self):
        events=[]
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(i,'dependencies',return_value=[]),patch.object(u,'compile_probe',side_effect=lambda:events.append('compile')),patch.object(i,'fresh',side_effect=lambda p:events.append('fresh')),patch.object(i,'flatpak_install',side_effect=lambda p:events.append('flatpak')),patch.object(i,'check_sing_box',side_effect=lambda *a:events.append('sandbox') or self.digest),patch.object(i,'desktop',side_effect=lambda *a:events.append('desktop')),patch.object(i,'live_check',side_effect=lambda p:events.append('verify')),patch.object(u.subprocess,'run',side_effect=lambda command,**kw:events.append(command[4])),patch('builtins.input',return_value='INSTALL'):
            u.install(self.project,self.binary,self.digest)
        self.assertEqual(events,['compile','fresh','flatpak','sandbox','install','desktop','verify','verify'])

    def test_resume_skips_fresh(self):
        i.fresh(self.project)
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(i,'dependencies',return_value=[]),patch.object(u,'compile_probe'),patch.object(i,'fresh') as fresh,patch.object(i,'flatpak_install',side_effect=ValueError('network failure')),patch('builtins.input',return_value='INSTALL'):
            with self.assertRaisesRegex(ValueError,'network failure'):u.install(self.project,self.binary,self.digest)
            fresh.assert_not_called()
        self.assertTrue(i.inspect(self.project)[1])

    def test_arch_upgrade_requires_rerun(self):
        with patch.object(u,'environment',return_value={**ENV,'distro':'arch','desktop':'Hyprland'}),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(i,'dependencies',return_value=['missing']),patch.object(u,'missing_packages',return_value=['gtk4']),patch.object(u.subprocess,'run') as command,patch.object(i,'fresh') as fresh,patch('builtins.input',return_value='INSTALL'):
            with self.assertRaises(SystemExit) as exc:u.install(self.project)
            self.assertEqual(exc.exception.code,75)
            command.assert_called_once_with(['/usr/bin/sudo','/usr/bin/pacman','-Syu','--needed','gtk4'],check=True)
            fresh.assert_not_called()

    def test_capability_failure_does_not_repeat_package_upgrade(self):
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='absent'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(i,'dependencies',return_value=['curl HTTP/2']),patch.object(u.subprocess,'run') as command,patch('builtins.input',return_value='INSTALL'):
            with self.assertRaisesRegex(ValueError,'Unmet requirements'):u.install(self.project)
            command.assert_not_called()

    def test_missing_package_commands_are_minimal(self):
        self.assertEqual(u.commands_for('ubuntu',['socat']),[['/usr/bin/sudo','/usr/bin/apt-get','update'],['/usr/bin/sudo','/usr/bin/apt-get','install','socat']])
        self.assertEqual(u.commands_for('arch',['bpf']),[['/usr/bin/sudo','/usr/bin/pacman','-Syu','--needed','bpf']])
        self.assertEqual(u.commands_for('arch',[]),[])

    def test_query_local_packages(self):
        self.packages.stop()
        replies=[subprocess.CompletedProcess([],0,'installed',''),subprocess.CompletedProcess([],1,'','missing')]
        with patch.object(i,'PKGS',{'ubuntu':['one','two']}),patch.object(u.subprocess,'run',side_effect=replies) as run:
            self.assertEqual(u.missing_packages('ubuntu'),['two'])
            self.assertEqual(run.call_args_list[0].args[0],['/usr/bin/dpkg-query','-W','-f=${db:Status-Status}','one'])
        replies=[subprocess.CompletedProcess([],0,'one\n',''),subprocess.CompletedProcess([],1,'','missing')]
        with patch.object(i,'PKGS',{'arch':['one','two']}),patch.object(u.subprocess,'run',side_effect=replies) as run:
            self.assertEqual(u.missing_packages('arch'),['two'])
            self.assertEqual(run.call_args_list[0].args[0],['/usr/bin/pacman','-Qq','one'])

    def test_desktop_activatable_provider_is_not_started(self):
        self.desktop_report.stop()
        with patch.object(i,'run',side_effect=['(false,)',"(['org.freedesktop.secrets'],)",'C\nen_US.utf8','org.gnome.Nautilus.desktop']) as run,contextlib.redirect_stdout(io.StringIO()) as output:
            u.desktop_report(ENV)
            self.assertIn('D-Bus activatable',output.getvalue())
            self.assertIn('host en_US.UTF-8 locale available',output.getvalue())
            self.assertEqual(run.call_count,4)
            self.assertNotIn('StartServiceByName',str(run.call_args_list))

    def test_download_uses_https_only_and_validates(self):
        with patch.object(u.subprocess,'run') as command,patch.object(u,'extract_release',return_value=(self.binary,self.digest)) as extract:
            self.assertEqual(u.download_release(self.project),(self.binary,self.digest))
            args=command.call_args.args[0]
            self.assertEqual(args[:2],['/usr/bin/curl','-q'])
            self.assertEqual(args[args.index('--proto')+1],'=https')
            self.assertEqual(args[args.index('--proto-redir')+1],'=https')
            self.assertEqual(args[-1],u.ASSET_URL)
            extract.assert_called_once_with(self.project/u.ASSET_NAME,self.project)

    def test_installed_syncs_desktop_after_controller_verification(self):
        i.fresh(self.project);(self.project/i.MARK).unlink()
        events=[]
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='existing'),patch.object(i,'live_check'),patch.object(i.h,'lock',return_value=contextlib.nullcontext()),patch.object(i.rc2,'idle'),patch.object(u.subprocess,'run',side_effect=lambda *a,**kw:events.append('verify')),patch.object(i,'desktop',side_effect=lambda *a:events.append(a)):
            u.install(self.project)
        self.assertEqual(events,['verify','verify',(self.project,'sync')])

    def test_installed_plan_does_not_sync_desktop(self):
        i.fresh(self.project);(self.project/i.MARK).unlink()
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='existing'),patch.object(u.subprocess,'run') as command,patch.object(i,'desktop') as desktop:
            u.install(self.project,plan=True)
            command.assert_not_called();desktop.assert_not_called()

    def test_installed_rejects_foreign_controller_before_sync(self):
        i.fresh(self.project);(self.project/i.MARK).unlink()
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='existing'),patch.object(i,'live_check'),patch.object(u.subprocess,'run',side_effect=ValueError('wrong project')),patch.object(i,'desktop') as desktop:
            with self.assertRaisesRegex(ValueError,'wrong project'):u.install(self.project)
            desktop.assert_not_called()

    def test_desktop_manager_and_all_profile_paths(self):
        i.fresh(self.project)
        for name in ('demo','us-copy'):
            profile=self.project/'profiles-v4'/name;profile.mkdir();(profile/'config.json').write_text('{}')
        base=self.project.parent/'xdg-data'
        with patch.dict(os.environ,{'XDG_DATA_HOME':str(base)}):
            i.desktop(self.project,'sync')
            apps=base/'applications';prefix='io.github.castomfirefox.'
            bridge=str(self.project/'v5.6/desktop_action.py')
            manager=apps/(prefix+'Manager.desktop')
            self.assertIn('Exec=/usr/bin/python3 '+bridge+' manager\n',manager.read_text())
            for name in ('demo','us-copy'):
                profile=apps/(prefix+'Profile-'+name+'.desktop');text=profile.read_text()
                for verb in ('start','downloads','edit','status','stop'):
                    self.assertIn('Exec=/usr/bin/python3 '+bridge+' '+verb+' '+name+'\n',text)
                self.assertIn('Icon='+str(base/'castom-firefox/desktop-icons/v562'/(prefix+'Profile.png'))+'\n',text)
            self.assertEqual(i.verify_desktop(self.project),2)
            manager.write_text(manager.read_text().replace(bridge,'/wrong/path.py'))
            with self.assertRaisesRegex(ValueError,'Unexpected desktop entry'):i.verify_desktop(self.project)
            i.desktop(self.project,'sync')
            (base/'castom-firefox/desktop-icons/v562'/(prefix+'Profile.png')).unlink()
            with self.assertRaises(FileNotFoundError):i.verify_desktop(self.project)

    def test_finish_requires_verified_project(self):
        i.fresh(self.project)
        with patch.object(u,'environment',return_value=ENV),patch.object(u,'preflight'),patch.object(u,'controller_state',return_value='existing'),patch.object(i,'live_check'),patch.object(u.subprocess,'run',side_effect=ValueError('wrong project')),patch.object(i,'desktop') as desktop:
            with self.assertRaisesRegex(ValueError,'wrong project'):u.install(self.project)
            desktop.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
