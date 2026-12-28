"""Offline config parity with the protected controller; no service operations."""
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
import runtime_stage
import trusted_runtime

HERE=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HERE/'payload/app/core'))
import gateway_model

class Model(unittest.TestCase):
    def test_parity(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            for name in trusted_runtime.SOURCE_FILES:
                shutil.copyfile(runtime_stage.source(name),folder/name)
            spec=importlib.util.spec_from_file_location('cf_controller_model',folder/'daemon.py')
            daemon=importlib.util.module_from_spec(spec);spec.loader.exec_module(daemon)
            for kind in ('SOCKS5','HTTP','HTTPS'):
                for credentials in (None,{'user':'test-user','password':'test-password'}):
                    for mode in ('dual','ipv4'):
                        endpoint=dict(kind=kind,host='proxy.example.org',ip='192.0.2.1',port=1080,credentials=credentials)
                        for dns in daemon._dns.PRESETS.values():
                            self.assertEqual(gateway_model.gateway_config(endpoint,1101,dns,mode),daemon.gateway_config(endpoint,1101,dns,mode))
            invalid=dict(kind='SOCKS5',host='127.0.0.1',ip='0.0.0.0',port=1080,credentials=None)
            with self.assertRaises(ValueError):gateway_model.gateway_config(invalid,1101)

if __name__=='__main__':unittest.main(verbosity=2)
