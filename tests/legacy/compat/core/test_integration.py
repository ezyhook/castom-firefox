"""Offline integration tests; no root service, real user files or network required."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import manage as m
import endpoint
import backend
from proxies import Catalogue
from test_proxies import MemoryKeys

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.model=m.model()
        self.model.ROOT=self.root/'profiles-v4'
        self.model.LEGACY=self.root/'profiles'
        self.cat=Catalogue(self.root/'proxy-catalog',MemoryKeys())
        self.ident,_=self.cat.save(None,dict(name='Fixture',kind='SOCKS5',
                                           host='127.0.0.1',port=1090,auth=False))
        self.settings=dict(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',browser_language='en-US',gateway_port=1104,upstream_port=1096)
        self.path=self.model.ROOT/'demo';(self.path/'home/firefox').mkdir(parents=True)
        (self.path/'home/Downloads').mkdir()
        self.model.write_json(self.path/'config.json',self.settings)
        self.model.write_json(self.path/'sing-box-dns.json',self.model.gateway(self.settings))
        (self.path/'home/firefox/user.js').write_text(self.model.preferences(self.settings,self.path/'home'))
        self.cookies=self.path/'home/firefox/cookies.sqlite';self.cookies.write_bytes(b'preserve me')
        self.download=self.path/'home/Downloads/file';self.download.write_bytes(b'download')
        for k,v in {'ROOT':self.model.ROOT,'ARCHIVE':self.root/'archives-v4','BACKUPS':self.root/'backups'}.items():
            x=patch.object(m,k,v);x.start();self.addCleanup(x.stop)
        for x in [patch.object(m,'Catalogue',return_value=self.cat),patch.object(m,'command',side_effect=lambda args:'en_US.utf8\n' if args[0]=='locale' else ''),patch.object(m,'call',return_value={'version':'5.5'})]:
            x.start();self.addCleanup(x.stop)
    def migrate(self):
        args=argparse.Namespace(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',language='en-US',port=1104,proxy=self.ident)
        with self.cat.locked(): m.edit(self.model,args)
    def test_migrate_and_legacy(self):
        self.migrate()
        c,home=self.model.load('demo')
        self.assertEqual(c['proxy_id'],self.ident)
        self.assertNotIn('upstream_port',c)
        self.assertEqual(self.cookies.read_bytes(),b'preserve me')
        self.assertEqual(self.download.read_bytes(),b'download')
        # Old backend must refuse a migrated profile rather than selecting a default proxy.
        spec=importlib.util.spec_from_file_location('legacy_model',Path(__file__).parent/'test-fixtures/legacy_profile.py')
        old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
        with self.assertRaises(ValueError): old.validate(c,'demo')
        with self.cat.locked():m.maintenance(self.model,argparse.Namespace(action='legacy',upstream=1096),'demo')
        c,_=self.model.load('demo');self.assertEqual(c,self.settings)
        self.assertEqual(self.cookies.read_bytes(),b'preserve me')
        self.assertEqual(len(list(m.BACKUPS.iterdir())),2)
    def test_delete_assigned_and_edit_active(self):
        self.migrate()
        with self.assertRaisesRegex(ValueError,'назначен'):self.cat.delete(self.ident)
        item=self.cat.list()[self.ident]
        fields={k:item[k] for k in ('name','kind','host','port','auth')}
        with patch('rpc.call',side_effect=ValueError('active')):
            with self.assertRaisesRegex(ValueError,'active'):self.cat.save(self.ident,dict(fields,port=1999))
        self.assertEqual(self.cat.list()[self.ident]['port'],1090)
        with patch('rpc.call',return_value='PASS: idle'):
            self.cat.save(self.ident,dict(fields,port=1999))
        self.assertEqual(self.cat.list()[self.ident]['port'],1999)
    def test_archive_keeps_proxy_reference(self):
        self.migrate()
        with self.cat.locked():m.archive(self.model,'demo')
        token=next(m.ARCHIVE.iterdir()).name
        self.assertFalse(self.path.exists())
        with self.assertRaises(ValueError):self.cat.delete(self.ident)
        with self.cat.locked():m.restore(self.model,token)
        self.assertEqual(self.cookies.read_bytes(),b'preserve me')
    def test_transaction_rollback(self):
        old=self.path.joinpath('config.json').read_bytes()
        real=m.atomic
        failed=False
        def fail_once(path,content,*args):
            nonlocal failed
            if path==self.path/'sing-box-dns.json' and not failed:
                failed=True;raise OSError('simulated write failure')
            return real(path,content,*args)
        with patch.object(m,'atomic',side_effect=fail_once):
            with self.assertRaises(OSError):self.migrate()
        self.assertEqual(old,self.path.joinpath('config.json').read_bytes())
        self.assertFalse((self.path/m.MARKER).exists())
        self.model.load('demo')
    def test_create_and_conflict(self):
        args=argparse.Namespace(name='new',timezone='Europe/London',locale='en_US.UTF-8',language='en-GB',port=1105,proxy=self.ident)
        with patch.object(self.model.subprocess,'check_output',return_value='en_US.utf8\n'):
            self.model.create(args)
            c,_=self.model.load('new');self.assertEqual(c['proxy_id'],self.ident)
            with self.assertRaises(ValueError):self.model.create(argparse.Namespace(**(vars(args)|{'name':'other'})))
    def test_bootstrap_no_system_dns(self):
        with patch.object(endpoint.subprocess,'run') as run:
            self.assertEqual(endpoint.resolve('127.0.0.1'),'127.0.0.1');run.assert_not_called()
            run.return_value=subprocess.CompletedProcess([],0,json.dumps({'Status':0,'Answer':[{'type':1,'data':'192.0.2.123'}]}),'')
            self.assertEqual(endpoint.resolve('proxy.example.com'),'192.0.2.123')
            self.assertIn('cloudflare-dns.com:443:1.1.1.1',run.call_args.args[0]);self.assertNotIn('HOME',run.call_args.kwargs['env'])
            run.return_value=subprocess.CompletedProcess([],0,'{"Status":3}','')
            with self.assertRaisesRegex(ValueError,'Bootstrap DoH failed'):endpoint.resolve('proxy.example.com')
    def test_prepare_secret_not_persisted(self):
        item=dict(name='example',kind='HTTPS',host='proxy.example.com',port=443,auth=True)
        with patch.object(endpoint,'resolve',return_value='192.0.2.123'):
            request=endpoint.prepare(item,{'user':'u','password':'p'})
        self.assertEqual(request['ip'],'192.0.2.123');self.assertEqual(request['host'],'proxy.example.com')
        self.assertEqual(request['credentials'],{'user':'u','password':'p'})
        self.assertNotIn('credentials',item)
    def test_bootstrap_respects_remaining_deadline(self):
        response=subprocess.CompletedProcess([],0,'{"Status":0,"Answer":[{"type":1,"data":"192.0.2.123"}]}','')
        with patch.object(endpoint.subprocess,'run',return_value=response) as run:
            self.assertEqual(endpoint.resolve('proxy.example.com',timeout=0.5),'192.0.2.123')
        argv=run.call_args.args[0]
        self.assertEqual(run.call_args.kwargs['timeout'],0.5)
        for flag in ('--connect-timeout','--max-time'):
            self.assertLessEqual(float(argv[argv.index(flag)+1]),0.5)
        self.assertIn('cloudflare-dns.com:443:1.1.1.1',argv)
    def test_gui_command_arguments(self):
        args=backend.create_args('demo','Europe/Warsaw','en_US.UTF-8','en-US',1104,self.ident)
        self.assertEqual(args[2:4],['create','demo']);self.assertEqual(args[-2:],['--proxy',self.ident])
        self.assertEqual(backend.maintenance_args('edit','demo',*args[4:])[-2:],['--proxy',self.ident])

if __name__=='__main__':unittest.main()
