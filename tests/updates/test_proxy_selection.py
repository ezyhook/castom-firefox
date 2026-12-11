"""Proxy selection happens as the user, before a single privileged RPC."""
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch

import updates as u
import update_ui_backend as ui
import endpoint
import proxies
import rpc


class ProxySelection(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.catalogue=proxies.Catalogue(Path(tmp.name))
        self.entries={ident*32:dict(name=name,kind='SOCKS5',host=ip,
            port=1080,auth=False,secret_id=None)
            for ident,name,ip in [('a','Old','192.0.2.1'),('b','Working','192.0.2.2')]}
        self.catalogue.write(self.entries)
        mock=patch.object(proxies,'Catalogue',return_value=self.catalogue)
        mock.start();self.addCleanup(mock.stop)

    def test_dead_first_remote_is_skipped_before_rpc(self):
        with patch.object(u,'proxy_available',side_effect=[False,True]) as probe, \
             patch.object(rpc,'call',return_value='PASS') as call:
            self.assertEqual(u.automatic_trial(),'PASS')
        self.assertEqual([x.args[0]['ip'] for x in probe.call_args_list],
                         ['192.0.2.1','192.0.2.2'])
        self.assertEqual(call.call_args.kwargs['endpoint']['ip'],'192.0.2.2')
        call.assert_called_once()

    def test_unavailable_catalogue_never_calls_controller(self):
        with patch.object(u,'proxy_available',return_value=False) as probe, \
             patch.object(rpc,'call') as call:
            with self.assertRaisesRegex(ValueError,'No usable configured proxy'):
                u.automatic_trial()
        self.assertEqual(probe.call_count,2)
        call.assert_not_called()

    def test_empty_catalogue_stops_before_download_or_authorization(self):
        self.catalogue.write({})
        with patch.object(ui,'ActivePaths',return_value=SimpleNamespace(version=2)), \
             patch.object(u,'prepare') as download,patch.object(ui,'admin') as admin:
            with self.assertRaises(ValueError):ui.singbox_update(None,'1.14.8')
            allowed,_,reason=ui.allowed('singbox',dict(ready=True,checked=True,
                update=True,proxy_configured=False))
        self.assertFalse(allowed);self.assertTrue(reason)
        download.assert_not_called();admin.assert_not_called()

    def test_uncertain_privileged_result_is_not_retried(self):
        with patch.object(u,'proxy_available',return_value=True) as probe, \
             patch.object(rpc,'call',side_effect=ValueError('reply lost')) as call:
            with self.assertRaisesRegex(ValueError,'reply lost'):
                u.automatic_trial()
        probe.assert_called_once();call.assert_called_once()

    def test_dns_and_proxy_share_deadline(self):
        # A failed first check consumes nearly the whole network budget.
        with patch.object(u.time,'monotonic',side_effect=[0,0,0,39.75,40.1]), \
             patch.object(endpoint,'prepare',return_value={}) as prepare, \
             patch.object(u,'proxy_available',return_value=False) as probe, \
             patch.object(rpc,'call') as call:
            with self.assertRaisesRegex(ValueError,'No usable configured proxy'):
                u.automatic_trial()
        self.assertEqual(prepare.call_args.kwargs['timeout'],15)
        probe.assert_called_once_with({},timeout=0.25)
        call.assert_not_called()

    def test_preflight_pins_proxy_address_and_hides_credentials(self):
        for kind,scheme in [('SOCKS5','socks5h'),('HTTP','http'),('HTTPS','https')]:
            ep=dict(kind=kind,host='proxy.example.com',ip='192.0.2.9',port=443,
                    credentials={'user':'private-user','password':'private-password'})
            with self.subTest(kind=kind), \
                 patch.object(u.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'302','')) as run:
                self.assertTrue(u.proxy_available(ep,timeout=0.5))
            args,kwargs=run.call_args
            self.assertEqual(args[0],['/usr/bin/curl','-q','--config','-'])
            config=kwargs['input']
            host=ep['host'] if kind=='HTTPS' else ep['ip']
            self.assertIn(f'proxy = "{scheme}://{host}:443"',config)
            self.assertIn('noproxy = ""',config)
            self.assertIn('private-user:private-password',config)
            self.assertIn('https://github.com/SagerNet/sing-box/releases/latest',config)
            self.assertNotIn('insecure',config)
            self.assertNotIn('location',config)
            self.assertEqual(kwargs['env'],{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
            self.assertEqual(kwargs['timeout'],0.5)
            self.assertEqual(kwargs['stderr'],subprocess.DEVNULL)
            if kind=='HTTPS':self.assertIn('resolve = "proxy.example.com:443:192.0.2.9"',config)

    def test_preflight_rejects_timeout_or_failed_http(self):
        ep=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1080,credentials=None)
        for outcome in [subprocess.TimeoutExpired('curl',0.1),
                        subprocess.CompletedProcess([],0,'503',''),
                        subprocess.CompletedProcess([],7,'000','')]:
            with self.subTest(outcome=outcome),patch.object(u.subprocess,'run') as run:
                if isinstance(outcome,Exception):run.side_effect=outcome
                else:run.return_value=outcome
                self.assertFalse(u.proxy_available(ep))


if __name__=='__main__':unittest.main()
