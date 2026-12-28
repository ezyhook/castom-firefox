#!/usr/bin/env python3
import hashlib,importlib.util,json,os,shutil,subprocess,sys,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import installer as i
import migrate as rc2
spec=importlib.util.spec_from_file_location('setup',i.HERE/'system-setup.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)

class Installer(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.project=self.root/'project'
    def existing(self):
        # Frozen RC2 payload from af4f49bf, not the current release payload.
        # Verify every archived byte against the compatibility manifest before
        # creating a fixture, so an unrelated file can never enter this tree.
        self.project.mkdir(mode=0o700)
        with tarfile.open(i.HERE/'tests/fixtures/rc2-payload.tar.xz','r:xz') as archive:
            members=archive.getmembers()
            self.assertEqual({m.name for m in members},set(rc2.M['legacy_payload']))
            self.assertEqual(len(members),len(rc2.M['legacy_payload']))
            for member in members:
                self.assertTrue(member.isfile())
                self.assertNotIn('..',Path(member.name).parts)
                self.assertFalse(Path(member.name).is_absolute())
                data=archive.extractfile(member).read()
                self.assertEqual(hashlib.sha256(data).hexdigest(),rc2.M['legacy_payload'][member.name])
                target=self.project/member.name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                target.write_bytes(data);target.chmod(0o700 if member.mode&0o100 else 0o600)
        for p in self.project.rglob('*'):
            if p.is_dir():p.chmod(0o700)
        (self.project/'profiles-v4').mkdir(mode=0o700);(self.project/'profiles-v4'/'sentinel').write_text('preserve')
    def test_exact_payload_and_system_pins(self):
        rc2.verify_package();self.assertEqual(s.PINS,rc2.M['live_root']);self.assertEqual(s.sources(os.getuid()).keys(),s.PINS.keys())
    def test_fresh_under_all_umasks(self):
        for mask in (0,2,0o22,0o77):
            prev=os.umask(mask)
            try:
                p=self.root/f'fresh-{mask}';i.fresh(p);self.assertEqual(i.inspect(p)[0][0],i.NEW);self.assertTrue(i.inspect(p)[1])
                for d in i.DATA:self.assertEqual((p/d).stat().st_mode&0o777,0o700)
                self.assertEqual(subprocess.check_output([p/'castom-firefox','version'],text=True).strip(),'6.0-rc3')
                self.assertFalse(any((p/'profiles-v4').iterdir()))
            finally:os.umask(prev)
    def test_fresh_real_module_paths(self):
        i.fresh(self.project)
        script = """import sys,pathlib
p=pathlib.Path(sys.argv[1]);sys.path[:0]=[str(p/'app'/g) for g in ('ui','core','updates','storage','transfer')]
import backend,manage,updates,backup,transfer,manager_shell,appearance,desktop_action
assert backend.PROJECT==manage.PROJECT==updates.PROJECT==backup.PROJECT==transfer.PROJECT==p
assert manager_shell.APP_VERSION=='6.0-rc3'
assert appearance.ICONS['transfer']=='object-flip-horizontal-symbolic'
assert updates.stage_dir()==p/'v5.7/stage'
assert desktop_action.route('manager')[1]==str(p/'app/ui/manager.py')
assert all((p/x).is_file() for x in manager_shell.TOOLS.values())
assert all((p/v/(module+'.py')).is_file() for v,module in manager_shell.PANEL_MODULES.values())
"""
        subprocess.run([sys.executable,'-B','-c',script,str(self.project)],check=True)
    def test_fresh_refuses_existing(self):
        self.project.mkdir();(self.project/'sentinel').write_text('keep')
        with self.assertRaises(ValueError):i.fresh(self.project)
        self.assertEqual((self.project/'sentinel').read_text(),'keep')
    def test_fresh_refuses_symlink(self):
        self.project.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):i.fresh(self.project)
    def test_fresh_no_rc2_rollback(self):
        i.fresh(self.project)
        with self.assertRaises(ValueError):i.change(self.project,'rollback')
    def test_upgrade_rollback_repeat(self):
        self.existing();old={p.relative_to(self.project):p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        i.change(self.project,'upgrade');i.change(self.project,'upgrade');self.assertEqual(i.inspect(self.project)[0][0],i.NEW)
        i.change(self.project,'rollback');i.change(self.project,'rollback');self.assertEqual(i.inspect(self.project)[0][0],i.OLD)
        for rel,data in old.items():self.assertEqual((self.project/rel).read_bytes(),data)
    def test_rc2_python_bridge_without_exec(self):
        self.existing();bridge=self.project/'v5.6/desktop_action.py';bridge.chmod(0o600)
        i.change(self.project,'upgrade');self.assertEqual(i.inspect(self.project)[0][0],i.NEW)
        self.assertEqual(bridge.stat().st_mode&0o777,0o600)
    def test_required_shell_executable_refused(self):
        self.existing();(self.project/'v5.5/launch-netns.sh').chmod(0o600)
        with self.assertRaisesRegex(ValueError,'Missing executable bit'):
            i.inspect(self.project)
    def test_modified_source_refused(self):
        self.existing();(self.project/'app/core/backend.py').write_text('local edit')
        with self.assertRaises(ValueError):i.change(self.project,'upgrade')
        self.assertEqual((self.project/'VERSION').read_bytes(),i.OLD)
    def test_wrong_version_refused(self):
        self.existing();(self.project/'VERSION').write_text('other')
        with self.assertRaises(ValueError):i.inspect(self.project)
    def test_symlink_source_refused(self):
        self.existing();p=self.project/'app/core/backend.py';p.unlink();p.symlink_to(i.HERE/'payload/app/core/backend.py')
        with self.assertRaises(ValueError):i.inspect(self.project)
    def test_write_failure_restores(self):
        self.existing();real=i.h.write
        def fail(p,v):
            real(p,v)
            if p==self.project/'VERSION' and v[0]==i.NEW:raise OSError('simulated failure after write')
        with patch.object(i.h,'write',side_effect=fail),self.assertRaises(OSError):i.change(self.project,'upgrade')
        self.assertEqual((self.project/'VERSION').read_bytes(),i.OLD)
    def test_package_plans(self):
        with patch.object(i,'os_id',return_value='ubuntu'):self.assertEqual(i.package_plan()[1][:3],['/usr/bin/sudo','/usr/bin/apt-get','install'])
        with patch.object(i,'os_id',return_value='arch'):self.assertEqual(i.package_plan()[0][:4],['/usr/bin/sudo','/usr/bin/pacman','-Syu','--needed'])
        for packages in i.PKGS.values():self.assertIn('bubblewrap',packages);self.assertIn('zstd',packages);self.assertNotIn('sing-box',packages)
    def test_binary_approval(self):
        p=self.root/'binary';data=bytearray(100);data[:6]=b'\x7fELF\x02\x01';data[18:20]=b'\x3e\x00';p.write_bytes(data);p.chmod(0o700)
        digest=hashlib.sha256(data).hexdigest();self.assertEqual(s.binary(p,os.getuid(),digest),data)
        with self.assertRaises(ValueError):s.binary(p,os.getuid(),'0'*64)
        p.chmod(0o777)
        with self.assertRaises(ValueError):s.binary(p,os.getuid(),digest)
    def test_root_refuses_existing_service(self):
        with patch.object(s,'run',return_value='loaded'),self.assertRaises(ValueError):s.fresh_guard()
    def test_root_idle_refuses_active_sessions(self):
        with patch.object(s,'run',return_value='active unit'),self.assertRaises(ValueError):s.idle()
    def test_fresh_root_install_and_rollback_mocked(self):
        i.fresh(self.project);uid=os.getuid();root=self.root/'fake-root';root.mkdir()
        lib=root/'lib';base=root/'base';conf=root/'config';unit=root/'service';binpath=base/'bin/sing-box';runpath=root/'run';pin=root/'pin'
        def fake_run(tool,*args):
            if tool=='clang':Path(args[-1]).write_bytes(b'fake object')
            return ''
        with patch.multiple(s,LEGACY_LIB=lib,LEGACY_BASE=base,LEGACY_BIN=binpath,LEGACY_CONF=conf,UNIT=unit,RUN=runpath,LEGACY_PIN=pin),patch.object(s,'prerequisites'),patch.object(s,'fresh_guard'),patch.object(s,'protected',side_effect=lambda p,*a:p),patch.object(s,'binary',return_value=b'approved'),patch.object(s,'run',side_effect=fake_run),patch.object(s,'idle'),patch.object(s,'api',side_effect=ValueError('bad ping')):
            with self.assertRaises(ValueError):s.install(self.project,uid,self.root/'unused','0'*64)
            self.assertFalse(lib.exists());self.assertFalse(base.exists());self.assertFalse(conf.exists());self.assertFalse(unit.exists())
        with patch.multiple(s,LEGACY_LIB=lib,LEGACY_BASE=base,LEGACY_BIN=binpath,LEGACY_CONF=conf,UNIT=unit,RUN=runpath,LEGACY_PIN=pin),patch.object(s,'prerequisites'),patch.object(s,'fresh_guard'),patch.object(s,'protected',side_effect=lambda p,*a:p),patch.object(s,'binary',return_value=b'approved'),patch.object(s,'run',side_effect=fake_run),patch.object(s,'api'):
            s.install(self.project,uid,self.root/'unused','0'*64)
            self.assertEqual(binpath.read_bytes(),b'approved');self.assertEqual(json.loads(conf.read_text())['uid'],uid);self.assertEqual((lib/'daemon.py').read_bytes(),(i.HERE/'payload/system/controller/daemon.py').read_bytes())
    def test_no_default_flatpak_mutations(self):
        # Installed path verification is always the existing private wrapper.
        self.existing()
        with patch.object(i,'load_private') as load:
            load.return_value.store_env.return_value=(self.root/'private',{'FLATPAK_USER_DIR':str(self.root/'private')})
            i.flatpak_verify(self.project);load.return_value.verify.assert_called_once()
    def test_deactivate_requires_idle(self):
        import contextlib
        with patch.object(s,'installed'),patch.object(s,'system_lock',return_value=contextlib.nullcontext()),patch.object(s,'idle',side_effect=ValueError('busy')),patch.object(s,'run') as run:
            with self.assertRaises(ValueError):s.deactivate(self.project,os.getuid())
            run.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
