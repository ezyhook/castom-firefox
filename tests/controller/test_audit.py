import contextlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

HERE=Path(__file__).resolve().parent

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

d=load('cf519_daemon',HERE/'system/daemon.py')
i=load('cf519_installer',HERE/'install-system.py')

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.enterContext(patch.object(d,'RUNS',self.root))
        self.b=object.__new__(d.Broker);self.b.uid=1000;self.b.last_verified={};self.b.audit_counts={};self.b.last_reap=float('-inf')
        self.b.reap=MagicMock();self.b.stop_network=MagicMock()
        self.clock=self.enterContext(patch.object(d.time,'monotonic',return_value=100.0))
        self.state=self.enterContext(patch.object(d,'state',return_value={'ActiveState':'active'}))
        self.pins=self.enterContext(patch.object(d,'pin_programs',return_value=(None,{})))
        self.verify=self.enterContext(patch.object(d,'verify',return_value='verified'))
        self.proc=self.enterContext(patch.object(d,'verify_process',return_value=63054))
    def session(self,name='us'):
        path=self.root/name;path.mkdir();(path/'session.json').write_text(json.dumps({'upstream_ip':'127.0.0.1','upstream':1096}));return path
    def test_idle_maintenance_no_bpf(self):
        self.b.maintenance();self.b.maintenance();self.b.reap.assert_called_once();self.pins.assert_not_called()
        self.clock.return_value=102;self.b.maintenance();self.assertEqual(self.b.reap.call_count,2)
    def test_periodic_without_rpc(self):
        self.session();self.b.maintenance();self.assertEqual(self.b.last_verified['us'],100);self.pins.assert_called_once()
        self.clock.return_value=103.99;self.b.maintenance();self.pins.assert_called_once()
        self.clock.return_value=104;self.b.maintenance();self.assertEqual(self.pins.call_count,2);self.assertEqual(self.proc.call_count,2)
    def test_status_always_fresh(self):
        self.session();self.b.maintenance()
        with patch.object(d,'status_states',return_value=dict.fromkeys(d.PARTS,'active')),patch.object(d,'browser_present',return_value=True),patch.object(d,'pids',return_value=[123]):
            for _ in range(2):self.assertEqual(self.b.dispatch({'op':'status','name':'us'})['gateway_uid'],63054)
        self.assertEqual(self.pins.call_count,3)
        self.assertEqual(self.b.dispatch({'op':'ping'})['periodic_audit_counts'],{'us':1})
    def test_each_profile_separate_deadline(self):
        self.session();self.session('us-copy');self.b.last_verified['us']=99
        self.b.maintenance();self.pins.assert_called_once_with('us-copy','127.0.0.1',1096,load=False)
    def test_failed_hook_stops_only_affected(self):
        self.session();self.session('us-copy')
        def check(name,ids):
            if name=='us':raise ValueError('missing hook')
            return 'verified'
        self.verify.side_effect=check;self.b.maintenance()
        self.b.stop_network.assert_called_once_with('us');self.assertNotIn('us',self.b.last_verified);self.assertIn('us-copy',self.b.last_verified)
    def test_missing_session_fails_closed(self):
        (self.root/'us').mkdir();self.b.maintenance();self.b.stop_network.assert_called_once_with('us');self.pins.assert_not_called()
    def test_state_failure_fails_closed(self):
        self.session();self.state.side_effect=ValueError('unknown');self.b.maintenance();self.b.stop_network.assert_called_once_with('us')
    def test_inactive_no_bpf(self):
        self.session();self.state.return_value={'ActiveState':'inactive'};self.b.maintenance();self.pins.assert_not_called();self.b.stop_network.assert_not_called()
    def test_stop_failure_retries(self):
        self.session();self.verify.side_effect=ValueError('bad hook');self.b.stop_network.side_effect=RuntimeError('stop failed');self.b.maintenance();self.b.maintenance();self.assertEqual(self.b.stop_network.call_count,2);self.assertNotIn('us',self.b.last_verified)
    def test_skip_invalid_dirs(self):
        (self.root/'test').mkdir();(self.root/'BAD').mkdir();(self.root/'us').symlink_to(self.root/'BAD');self.b.maintenance();self.state.assert_not_called()
    def test_payload_and_api(self):
        self.assertEqual(i.digest((HERE/'system/daemon.py').read_bytes()),i.NEW)
        self.assertEqual(self.b.dispatch({'op':'ping'})['gateway_audit'],'cooperative-v1');self.assertEqual(self.b.dispatch({'op':'ping'})['relay_logging'],'warning-v1')
    def test_migration_and_rollback(self):
        payload=(HERE/'system/daemon.py').read_bytes();old=b'previous'
        target=self.root/'daemon.py';backup=self.root/'backup';target.write_bytes(old);(self.root/'runs').mkdir()
        a=MagicMock();a.lock.side_effect=lambda:contextlib.nullcontext();a.atomic.side_effect=lambda p,data,*args:p.write_bytes(data)
        a.run.side_effect=lambda *args: str(target) if args[-2:]==('ExecStart','--value') else 'yes' if args[-2:]==('RuntimeDirectoryPreserve','--value') else 'active'
        with patch.multiple(i,TARGET=target,BACKUP=backup,RUN=self.root,OLD=i.digest(old)),patch.object(i,'protected',side_effect=lambda p,*args:p),patch.object(i,'ping'):
            i.migrate(a,1000,'install',payload);self.assertEqual(target.read_bytes(),payload);self.assertEqual(backup.read_bytes(),old)
            i.migrate(a,1000,'install',payload);i.migrate(a,1000,'rollback',payload);self.assertEqual(target.read_bytes(),old)
    def test_failed_ping_rollback(self):
        target=self.root/'daemon.py';target.write_bytes(b'old');a=MagicMock();a.atomic.side_effect=lambda p,data,*args:p.write_bytes(data)
        with patch.multiple(i,TARGET=target,RUN=self.root),patch.object(i,'ping',side_effect=[ValueError('bad ping'),None]):
            with self.assertRaisesRegex(ValueError,'bad ping'):i.switch(a,1000,b'old',b'new',True)
            self.assertEqual(target.read_bytes(),b'old')

if __name__=='__main__':unittest.main()
