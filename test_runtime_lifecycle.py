"""RC4 lifecycle transactions with real files and a simulated service manager.

No test changes host units, starts a service, executes a downloaded binary,
or requires privilege. Existing trusted-runtime tests cover root ownership.
"""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import runtime_stage
import trusted_runtime


class RuntimeLifecycle(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='cf-lifecycle-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.project=self.root/'project';self.project.mkdir(mode=0o700)
        self.data=self.project/'data';self.data.mkdir(mode=0o700)
        for name in ('system','system/controller','config','bin'):
            (self.data/name).mkdir(mode=0o700)
        self.setup=runtime_stage.root_setup()
        spec=importlib.util.spec_from_file_location('cf_lifecycle_bootstrap',Path(trusted_runtime.__file__))
        self.bootstrap=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.bootstrap)
        self.code=Path(trusted_runtime.__file__).read_bytes()
        self.uid=os.getuid()
        if self.uid==0:self.skipTest('These lifecycle tests model a desktop user, not root')
        binary=bytearray(100);binary[:6]=b'\x7fELF\x02\x01';binary[18:20]=b'\x3e\x00'
        self.binary=bytes(binary);self.digest=self.bootstrap.sha(binary)
        self.record=self.bootstrap.build_record(self.project,self.uid,self.setup.RUNTIME_PINS,self.digest)
        for name in self.bootstrap.SOURCE_FILES:
            self.write(self.data/'system/controller'/name,runtime_stage.source(name).read_bytes())
        self.write(self.data/'config/controller.json',self.bootstrap.config_bytes(self.project,self.uid))
        self.write(self.data/'bin'/self.digest,self.binary)
        self.unit=self.root/'controller.service';self.policy=self.root/'controller.policy'
        self.run_dir=self.root/'run';self.cache=self.root/'cache'
        self.run_dir.mkdir();self.cache.mkdir()
        self.write(self.unit,self.bootstrap.render_unit(self.record,self.code,self.setup.BOOTSTRAP_PIN),0o644)
        self.write(self.policy,self.setup.POLICY_DATA,0o644)
        self.loaded=self.unit.read_bytes()
        self.active='active';self.enabled='enabled';self.events=[]
        self.namespaces=[];self.busy=False;self.fail_materialize=False;self.fail_disable=False
        self.materialized=self.record
        self.update_locked=False
        self.enterContext(patch.multiple(self.setup,UNIT=self.unit,POLICY=self.policy,RUN=self.run_dir,CACHE=self.cache))
        self.enterContext(patch.multiple(self.bootstrap,RUN=self.run_dir,CACHE=self.cache,
                                        PIN=self.root/'pins',LEGACY_PIN=self.root/'legacy-pins'))
        self.enterContext(patch.object(self.setup,'reviewed_bootstrap',return_value=(self.bootstrap,self.code)))
        self.enterContext(patch.object(self.setup,'protected',side_effect=lambda path,*a:path))
        self.enterContext(patch.object(self.bootstrap,'protected_directory',side_effect=lambda path:path))
        original_read=self.setup.read_file
        self.enterContext(patch.object(self.setup,'read_file',side_effect=lambda path,owners,limit:
                                      original_read(path,{self.uid} if owners=={0} else owners,limit)))
        self.enterContext(patch.object(self.setup,'repair_admin_lock',side_effect=contextlib.nullcontext))
        self.enterContext(patch.object(self.bootstrap,'runtime_lock',side_effect=self.update_lock))
        self.enterContext(patch.object(self.bootstrap.subprocess,'run',side_effect=self.host_query))
        self.enterContext(patch.object(self.setup,'run',side_effect=self.systemctl))
        self.enterContext(patch.object(self.bootstrap,'materialize',side_effect=self.materialize))
        self.enterContext(patch.object(self.bootstrap,'verify_materialized',side_effect=self.verify_materialized))
        self.api=self.enterContext(patch.object(self.setup,'api'))

    def write(self,path,content,mode=0o600):
        path.write_bytes(content);path.chmod(mode)

    @contextlib.contextmanager
    def update_lock(self,path):
        self.assertEqual(path,self.run_dir)
        self.assertFalse(self.update_locked,'Nested root update lock would deadlock bootstrap')
        self.update_locked=True
        try:yield
        finally:self.update_locked=False

    def host_query(self,args,**kwargs):
        if args[:2]==['/usr/bin/systemctl','list-units']:
            value='castom-firefox4-browser-demo.service active\n' if self.busy else ''
        elif args==['/usr/bin/ip','netns','list']:
            value=''.join(name+'\n' for name in self.namespaces)
        elif args[:3]==['/usr/bin/ip','netns','pids']:
            value=''
        else:raise AssertionError('Unexpected host operation: '+repr(args))
        return subprocess.CompletedProcess(args,0,value,'')

    def systemctl(self,tool,*args):
        self.assertEqual(tool,'systemctl')
        if args[0]=='show':
            return {'FragmentPath':str(self.unit),'DropInPaths':'','ActiveState':self.active,
                    'UnitFileState':self.enabled,'NeedDaemonReload':'no' if self.loaded==self.unit.read_bytes() else 'yes'}[args[3]]
        self.events.append(args[0])
        if args[0]=='disable':
            if (self.cache/'lifecycle.json').exists():
                # The durable intent must already exist before systemd changes.
                self.assertIn(self.journal()['phase'],('preparing','prepared','switching','restore-required','recovering'))
            self.enabled='disabled'
            if '--now' in args:self.active='inactive'
            if self.fail_disable:
                self.fail_disable=False
                raise subprocess.CalledProcessError(1,['systemctl',*args])
        elif args[0]=='enable':
            self.enabled='enabled'
            if '--now' in args:self.active='active'
        elif args[0]=='start':
            self.assertFalse(self.update_locked,'systemd bootstrap must acquire update.lock itself')
            self.active='active'
        elif args[0]=='daemon-reload':self.loaded=self.unit.read_bytes()
        else:raise AssertionError('Unexpected service operation: '+repr(args))
        return ''

    def materialize(self,record,runtime):
        self.assertEqual(runtime,self.run_dir)
        self.assertFalse(self.update_locked)
        self.bootstrap.verify_artifacts(record)
        if self.fail_materialize:
            self.fail_materialize=False
            raise ValueError('simulated materialization failure')
        self.materialized=record
        self.events.append('materialize')

    def verify_materialized(self,record,artifacts,runtime):
        self.assertEqual(runtime,self.run_dir)
        self.assertEqual(self.materialized,record)
        self.assertEqual(artifacts,self.bootstrap.verify_artifacts(record))

    def journal(self):
        return json.loads((self.cache/'lifecycle.json').read_text())

    def state(self):return self.setup.lifecycle_state(self.project,self.uid)

    def prepare(self):
        digest=self.state()['authorization_sha256']
        self.setup.prepare_runtime_upgrade(self.project,self.uid,digest)
        return digest

    def test_state_accepts_each_published_cache_revision_while_stopped(self):
        self.active='inactive';self.enabled='disabled'
        for pins in self.setup.cache_repair_pins():
            record=self.bootstrap.build_record(self.project,self.uid,pins,self.digest)
            self.write(self.unit,self.bootstrap.render_unit(record,self.code,self.setup.BOOTSTRAP_PIN),0o644)
            self.loaded=self.unit.read_bytes()
            before={p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
            state=self.state()
            self.assertEqual(state['sources'],pins)
            self.assertFalse(state['active']);self.assertFalse(state['enabled'])
            self.assertIsNone(state['pending'])
            self.assertEqual(before,{p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        self.api.assert_not_called();self.assertEqual(self.events,[])

    def test_state_refuses_wrong_user_project_unknown_pins_and_changed_unit(self):
        with self.assertRaisesRegex(ValueError,'different project or user'):
            self.setup.lifecycle_state(self.root/'foreign',self.uid)
        with self.assertRaisesRegex(ValueError,'different project or user'):
            self.setup.lifecycle_state(self.project,self.uid+1)
        record=dict(self.record,sources=dict(self.record['sources'],**{'daemon.py':'0'*64}))
        self.write(self.unit,self.bootstrap.render_unit(record,self.code,self.setup.BOOTSTRAP_PIN),0o644)
        with self.assertRaisesRegex(ValueError,'Unsupported controller revision'):self.state()
        self.write(self.unit,self.bootstrap.render_unit(self.record,self.code,self.setup.BOOTSTRAP_PIN)+b'# extra\n',0o644)
        with self.assertRaisesRegex(ValueError,'Unexpected systemd authorization'):self.state()
        self.assertEqual(self.events,[])

    def test_stale_authorization_and_live_profiles_refuse_prepare(self):
        with self.assertRaisesRegex(ValueError,'authorization changed'):
            self.setup.prepare_runtime_upgrade(self.project,self.uid,'0'*64)
        self.busy=True
        with self.assertRaisesRegex(ValueError,'Managed services remain'):self.prepare()
        self.assertFalse((self.cache/'lifecycle.json').exists())
        self.assertEqual(self.events,[])

    def test_prepare_is_durable_and_abort_restores_previous_service_state(self):
        digest=self.prepare()
        state=self.state()
        self.assertFalse(state['active']);self.assertFalse(state['enabled'])
        self.assertEqual(state['pending']['phase'],'prepared')
        self.assertTrue(state['pending']['active']);self.assertTrue(state['pending']['enabled'])
        self.assertEqual(self.journal()['authorization_sha256'],digest)
        result=self.setup.recover_runtime_upgrade(self.project,self.uid,digest)
        self.assertTrue(result['active']);self.assertTrue(result['enabled']);self.assertIsNone(result['pending'])
        self.api.assert_called_once()

    def test_interrupted_prepare_recovers_from_durable_intent(self):
        digest=self.state()['authorization_sha256'];self.fail_disable=True
        with self.assertRaises(subprocess.CalledProcessError):
            self.setup.prepare_runtime_upgrade(self.project,self.uid,digest)
        self.assertEqual(self.journal()['phase'],'preparing')
        self.assertEqual(self.active,'inactive');self.assertEqual(self.enabled,'disabled')
        result=self.setup.recover_runtime_upgrade(self.project,self.uid,digest)
        self.assertTrue(result['active']);self.assertTrue(result['enabled']);self.assertIsNone(result['pending'])

    def test_initial_journal_crash_never_publishes_partial_final_file(self):
        journal=dict(schema=1,record=self.record,authorization_sha256=self.state()['authorization_sha256'],
                     active=True,enabled=True,phase='preparing')
        pid=os.fork()
        if pid==0:
            original_fdopen=self.setup.os.fdopen
            class InterruptedWriter:
                def __init__(self,stream):self.stream=stream
                def __enter__(self):return self
                def __exit__(self,*args):return self.stream.__exit__(*args)
                def fileno(self):return self.stream.fileno()
                def write(self,data):
                    self.stream.write(data[:17]);self.stream.flush()
                    os._exit(37)  # No finally/close handler, as with a killed updater.
            self.setup.os.fdopen=lambda fd,*args,**kwargs:InterruptedWriter(original_fdopen(fd,*args,**kwargs))
            try:self.setup.lifecycle_write(self.bootstrap,journal,'preparing',create=True)
            finally:os._exit(99)
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),37)
        final=self.cache/'lifecycle.json'
        self.assertFalse(final.exists())
        partial=list(self.cache.glob('.castom-lifecycle-*'))
        self.assertEqual(len(partial),1);self.assertEqual(partial[0].stat().st_size,17)
        self.assertIsNone(self.state()['pending'])
        self.setup.lifecycle_write(self.bootstrap,journal,'preparing',create=True)
        self.assertEqual(final.read_bytes(),self.bootstrap.canonical(journal))
        with self.assertRaises(FileExistsError):
            self.setup.lifecycle_write(self.bootstrap,journal,'prepared',create=True)
        self.assertEqual(final.read_bytes(),self.bootstrap.canonical(journal))

    def test_upgrade_verifies_all_sources_and_recovery_waits_for_restoration(self):
        digest=self.prepare();path=self.data/'system/controller/daemon.py';before=path.read_bytes()
        self.write(path,b'incomplete user source publication')
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            self.setup.upgrade_runtime(self.project,self.uid,digest)
        self.assertEqual(self.journal()['phase'],'restore-required')
        self.assertEqual(self.active,'inactive');self.assertEqual(self.enabled,'disabled')
        events=list(self.events)
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            self.setup.recover_runtime_upgrade(self.project,self.uid,digest)
        self.assertEqual(self.events,events)
        self.write(path,before)
        result=self.setup.recover_runtime_upgrade(self.project,self.uid,digest)
        self.assertTrue(result['active']);self.assertIsNone(result['pending'])

    def test_failed_upgrade_keeps_recoverable_old_authorization(self):
        old=self.unit.read_bytes();digest=self.prepare();self.fail_materialize=True
        with self.assertRaisesRegex(ValueError,'materialization failure'):
            self.setup.upgrade_runtime(self.project,self.uid,digest)
        self.assertEqual(self.unit.read_bytes(),old)
        self.assertEqual(self.journal()['phase'],'restore-required')
        self.assertEqual(self.active,'inactive');self.assertEqual(self.enabled,'disabled')
        self.assertIsNone(self.setup.recover_runtime_upgrade(self.project,self.uid,digest)['pending'])

    def test_upgrade_preserves_disabled_inactive_state(self):
        self.active='inactive';self.enabled='disabled';digest=self.prepare()
        result=self.setup.upgrade_runtime(self.project,self.uid,digest)
        self.assertFalse(result['active']);self.assertFalse(result['enabled']);self.assertIsNone(result['pending'])
        self.assertNotIn('start',self.events);self.assertNotIn('enable',self.events)
        self.api.assert_not_called()

    def test_enable_disable_allow_empty_retained_namespaces(self):
        self.namespaces=['castom-firefox4-demo']
        state=self.setup.set_runtime_enabled(self.project,self.uid,False)
        self.assertFalse(state['active']);self.assertFalse(state['enabled'])
        state=self.setup.set_runtime_enabled(self.project,self.uid,True)
        self.assertTrue(state['active']);self.assertTrue(state['enabled'])
        self.api.assert_called_once()

    def test_pending_update_blocks_enable_and_is_inspectable_before_reload(self):
        self.prepare();self.loaded=b'previous loaded generation'
        state=self.state()
        self.assertTrue(state['daemon_reload_needed']);self.assertEqual(state['pending']['phase'],'prepared')
        with self.assertRaisesRegex(ValueError,'Recover the prepared controller update first'):
            self.setup.set_runtime_enabled(self.project,self.uid,True)

    def test_abort_quiesces_active_new_generation_before_user_source_restore(self):
        old=self.bootstrap.build_record(self.project,self.uid,self.setup.cache_repair_pins()[0],self.digest)
        old_unit=self.bootstrap.render_unit(old,self.code,self.setup.BOOTSTRAP_PIN)
        old_digest=self.bootstrap.sha(old_unit)
        journal=dict(schema=1,record=old,authorization_sha256=old_digest,active=True,enabled=True,phase='switching')
        self.write(self.cache/'lifecycle.json',self.bootstrap.canonical(journal))
        self.assertNotEqual(self.unit.read_bytes(),old_unit)
        self.assertTrue(self.state()['active'])
        self.assertEqual(self.state()['pending']['phase'],'switching')

        # The previous generation is represented at the pin-verifier boundary;
        # the lifecycle must not request its bytes until the user restores them.
        path=self.data/'system/controller/daemon.py'
        old_bytes=b'previous reviewed generation fixture'
        original_verify=self.bootstrap.verify_artifacts
        old_artifacts=dict(original_verify(self.record))
        old_artifacts['controller/daemon.py']=(old_bytes,0o644)
        def verify(record):
            if record==old:
                self.assertEqual(path.read_bytes(),old_bytes,'Old bytes were requested before frontend restoration')
                return old_artifacts
            return original_verify(record)
        with patch.object(self.bootstrap,'verify_artifacts',side_effect=verify) as verifier:
            # A profile opened after the crash must remain managed while the
            # frontend asks the user to close it; no source writes are permitted.
            self.busy=True
            with self.assertRaisesRegex(ValueError,'Managed services remain'):
                self.setup.abort_runtime_upgrade(self.project,self.uid,old_digest)
            self.assertEqual(self.active,'active');self.assertEqual(self.events,[])
            self.busy=False
            state=self.setup.abort_runtime_upgrade(self.project,self.uid,old_digest)
            verifier.assert_not_called()
            self.assertFalse(state['active']);self.assertFalse(state['enabled'])
            self.assertEqual(state['pending']['phase'],'restore-required')
            self.assertEqual(self.unit.read_bytes(),old_unit)
            self.write(path,old_bytes)
            state=self.setup.recover_runtime_upgrade(self.project,self.uid,old_digest)
        self.assertTrue(state['active']);self.assertTrue(state['enabled']);self.assertIsNone(state['pending'])
        self.assertEqual(state['sources'],old['sources'])


if __name__=='__main__':unittest.main()
