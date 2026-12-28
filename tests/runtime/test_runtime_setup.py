"""Layout-2 root handoff and staged data tests; never enable a real service."""
import contextlib
import importlib.util
import io
import json
import os
import pwd
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

import runtime_stage as stage
import trusted_runtime as runtime

SETUP=stage.root_setup()
HERE=Path(__file__).resolve().parents[2]


class RuntimeSetup(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='cf-runtime-setup-');self.addCleanup(temp.cleanup)
        self.project=Path(temp.name)/'chosen-project';self.project.mkdir(mode=0o700)
        self.data=self.project/'data';self.data.mkdir(mode=0o700)
        self.uid=os.getuid()
        if self.uid==0:self.uid=pwd.getpwnam('nobody').pw_uid
        self.binary=self.project/'approved'
        raw=bytearray(100);raw[:6]=b'\x7fELF\x02\x01';raw[18:20]=b'\x3e\x00'
        self.binary.write_bytes(raw);self.binary.chmod(0o600);self.digest=runtime.sha(raw)
        if os.getuid()==0:
            # Root fixture only; real staging is strictly user-only.
            for name in ('system','system/controller','config','bin'):(self.data/name).mkdir(mode=0o700)
            for name in runtime.SOURCE_FILES:(self.data/'system/controller'/name).write_bytes(stage.source(name).read_bytes())
            (self.data/'config/controller.json').write_bytes(runtime.config_bytes(self.project,self.uid))
            (self.data/'bin'/self.digest).write_bytes(raw)
            for p in (self.project,*self.project.rglob('*')):
                os.chown(p,self.uid,-1);p.chmod(0o700 if p.is_dir() else 0o600)
        else:
            stage.prepare(self.project,self.data,self.binary,self.digest)

    def markers(self):
        for name in ('state','state/install'):
            p=self.data/name;p.mkdir(mode=0o700,exist_ok=True)
            if os.getuid()==0:os.chown(p,self.uid,-1)
        for name,value in (('layout.json',b'{"layout":2}\n'),('fresh-install.json',runtime.canonical({'origin':'fresh','uid':self.uid}))):
            p=self.data/'state/install'/name;p.write_bytes(value);p.chmod(0o600)
            if os.getuid()==0:os.chown(p,self.uid,-1)

    def test_pins_match_exact_reviewed_sources(self):
        self.assertEqual(SETUP.BOOTSTRAP_PIN,runtime.sha(Path(runtime.__file__).read_bytes()))
        self.assertEqual(SETUP.RUNTIME_PINS,{name:runtime.sha(stage.source(name).read_bytes()) for name in runtime.SOURCE_FILES})
        self.assertNotEqual(SETUP.RUNTIME_PINS['daemon.py'],SETUP.PINS['daemon.py'])
        self.assertNotEqual(SETUP.RUNTIME_PINS['admin.py'],SETUP.PINS['admin.py'])

    def test_plan_verifies_real_staged_sources_and_writes_nothing(self):
        before={str(p.relative_to(self.project)):p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        with patch.object(SETUP,'run') as command,patch.object(SETUP,'put') as put:
            bootstrap,record,artifacts,unit=SETUP.runtime_plan(self.project,self.uid,self.digest)
            command.assert_not_called();put.assert_not_called()
        self.assertEqual(record['uid'],self.uid)
        self.assertEqual(record['project'],str(self.project))
        self.assertEqual(artifacts['controller/daemon.py'][0],stage.source('daemon.py').read_bytes())
        self.assertIn(b'ExecStart=/usr/bin/python3 -I -B /var/cache/castom-firefoxd/trusted/controller/daemon.py',unit)
        self.assertNotIn(b'/usr/local/lib/',unit)
        self.assertIn(b'CacheDirectory=castom-firefoxd',unit)
        self.assertEqual(artifacts['controller/admin.py'][1],0o755)
        self.assertEqual(artifacts['bin/sing-box'][1],0o755)
        self.assertEqual(bootstrap.PIN,Path('/sys/fs/bpf/castom_firefoxd'))
        after={str(p.relative_to(self.project)):p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        self.assertEqual(before,after)

    def test_refuse_tampered_persistent_controller(self):
        (self.data/'system/controller/daemon.py').write_bytes(b'tampered')
        with patch.object(SETUP,'put') as put,self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            SETUP.runtime_plan(self.project,self.uid,self.digest)
        put.assert_not_called()

    def test_refuse_unreviewed_bootstrap(self):
        with patch.object(SETUP,'BOOTSTRAP_PIN','0'*64),self.assertRaisesRegex(ValueError,'pin mismatch'):
            SETUP.runtime_plan(self.project,self.uid,self.digest)

    def test_fresh_markers_required_and_no_mixed_layout(self):
        bootstrap,record,_,_=SETUP.runtime_plan(self.project,self.uid,self.digest)
        with self.assertRaises((OSError,ValueError)):SETUP.runtime_fresh_marker(bootstrap,record)
        self.markers();SETUP.runtime_fresh_marker(bootstrap,record)
        (self.project/'profiles-v4').mkdir()
        with self.assertRaisesRegex(ValueError,'Legacy data present'):
            SETUP.runtime_fresh_marker(bootstrap,record)

    def test_existing_controller_refused_before_any_system_write(self):
        self.markers()
        with patch.object(SETUP,'prerequisites'),patch.object(SETUP,'fresh_guard',side_effect=ValueError('Controller already installed')),patch.object(SETUP,'put') as put:
            with self.assertRaisesRegex(ValueError,'Controller already installed'):
                SETUP.install_runtime(self.project,self.uid,self.digest)
            put.assert_not_called()

    def test_root_install_writes_unit_and_policy(self):
        self.markers()
        bootstrap,record,artifacts,unit=SETUP.runtime_plan(self.project,self.uid,self.digest)
        with patch.object(SETUP,'runtime_plan',return_value=(bootstrap,record,artifacts,unit)),patch.object(SETUP,'prerequisites'),patch.object(SETUP,'fresh_guard'),patch.object(SETUP,'exists',return_value=False),patch.object(SETUP,'require_exec_cache'),patch.object(SETUP.shutil,'which',return_value='/usr/bin/pkexec'),patch.object(SETUP,'put') as put,patch.object(SETUP,'runtime_unit_selected') as selected,patch.object(SETUP,'run') as run,patch.object(SETUP,'verify_runtime') as verify:
            SETUP.install_runtime(self.project,self.uid,self.digest)
        self.assertEqual(put.call_args_list,[call(SETUP.UNIT,unit,0o644),call(SETUP.POLICY,SETUP.POLICY_DATA,0o644)])
        selected.assert_called_once_with(unit)
        run.assert_has_calls([call('systemctl','daemon-reload'),call('systemctl','enable','--now',SETUP.SERVICE)])
        verify.assert_called_once_with(self.project,self.uid,self.digest)

    def test_failed_install_keeps_user_data_and_removes_owned_unit(self):
        self.markers()
        bootstrap,record,artifacts,unit=SETUP.runtime_plan(self.project,self.uid,self.digest)
        before={str(p.relative_to(self.project)):p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        fake=self.project.parent/'fake-unit';run_dir=self.project.parent/'fake-run';pin=self.project.parent/'fake-pin'
        def put(path,data,mode):path.write_bytes(data);path.chmod(mode)
        with patch.object(bootstrap,'PIN',pin),patch.multiple(SETUP,UNIT=fake,RUN=run_dir,POLICY=fake.with_suffix('.policy'),CACHE=self.project.parent/'fake-cache'),patch.object(SETUP,'require_exec_cache'),patch.object(SETUP.shutil,'which',return_value='/usr/bin/pkexec'),patch.object(SETUP,'runtime_plan',return_value=(bootstrap,record,artifacts,unit)),patch.object(SETUP,'prerequisites'),patch.object(SETUP,'fresh_guard'),patch.object(SETUP,'put',side_effect=put),patch.object(SETUP,'protected',side_effect=lambda p,*a:p),patch.object(SETUP,'runtime_unit_selected'),patch.object(SETUP,'run') as run,patch.object(SETUP,'idle'),patch.object(SETUP,'verify_runtime',side_effect=ValueError('mock API failed')):
            with self.assertRaisesRegex(ValueError,'mock API failed'):
                SETUP.install_runtime(self.project,self.uid,self.digest)
        self.assertFalse(fake.exists())
        self.assertFalse(fake.with_suffix('.policy').exists())
        self.assertIn(call('systemctl','disable','--now',SETUP.SERVICE),run.mock_calls)
        after={str(p.relative_to(self.project)):p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        self.assertEqual(before,after)

    @unittest.skipIf(os.getuid()==0,'User-only staging')
    def test_staging_is_idempotent_and_rejects_conflict(self):
        first=stage.prepare(self.project,self.data,self.binary,self.digest)
        second=stage.prepare(self.project,self.data,self.binary,self.digest)
        self.assertEqual(first,second)
        self.assertFalse((self.data/'state/install/layout.json').exists())
        wrong=self.data/'system/controller/admin.py';wrong.write_bytes(b'local edit')
        with self.assertRaisesRegex(ValueError,'Conflicting staged artifact'):
            stage.prepare(self.project,self.data,self.binary,self.digest)
        self.assertEqual(wrong.read_bytes(),b'local edit')

    def test_runtime_daemon_uses_canonical_browser_entry_and_locked_update(self):
        folder=self.project.parent/'controller';folder.mkdir()
        for name in runtime.SOURCE_FILES:shutil.copyfile(stage.source(name),folder/name)
        spec=importlib.util.spec_from_file_location('runtime_daemon_test',folder/'daemon.py')
        daemon=importlib.util.module_from_spec(spec);spec.loader.exec_module(daemon)
        broker=daemon.Broker({'uid':self.uid,'project':str(self.project)})
        self.assertEqual(daemon.BIN,runtime.BIN);self.assertEqual(daemon.CONF,runtime.CONF)
        self.assertEqual(daemon.PINROOT,runtime.PIN)
        self.assertEqual(broker.browser_command('demo'),['/usr/bin/bash',self.project/'app/core/launch-netns.sh','demo'])
        with self.assertRaises(ValueError):broker.browser_command('../invalid')
        trust=folder/'trust.json';record=runtime.build_record(self.project,self.uid,SETUP.RUNTIME_PINS,self.digest)
        trust.write_bytes(runtime.canonical(record))
        with patch.object(daemon,'TRUST',trust):status=broker.dispatch({'op':'ping'})
        self.assertEqual(status['project'],str(self.project))
        ep=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1096,credentials=None)
        req=dict(op='probe-auto',endpoint=ep)
        self.assertEqual(daemon.validate(req),('probe-auto',None))
        with self.assertRaises(ValueError):daemon.validate(dict(req,name='demo'))
        with patch.object(daemon,'update_lock') as lock,patch.object(broker,'automatic_probe',return_value='ok') as probe:
            self.assertEqual(broker.dispatch(dict(req,project=str(self.project),storage_layout=2)),'ok')
            lock.assert_called_once();probe.assert_called_once_with(req)
        for req in ({'op':'idle','name':'demo'}, {'op':'idle','name':'demo','project':'/foreign','storage_layout':2}, {'op':'idle','name':'demo','project':str(self.project),'storage_layout':1}):
            with self.assertRaisesRegex(ValueError,'project or layout mismatch'):broker.dispatch(req)
        for key,value in SETUP.RUNTIME_EXPECTED.items():self.assertEqual(status[key],value)
        self.assertEqual(status['active_sha256'],self.digest);self.assertIsNone(status['previous_sha256'])
        with patch.object(daemon,'validate',return_value=('probe-update','demo')),patch.object(daemon,'update_lock') as lock,patch.object(broker,'start',return_value='ok') as start:
            self.assertEqual(broker.dispatch({'op':'probe-update','project':str(self.project),'storage_layout':2}),'ok');lock.assert_called_once();start.assert_called_once_with('demo',{'op':'probe-update'},trial=True)


if __name__=='__main__':unittest.main(verbosity=2)
