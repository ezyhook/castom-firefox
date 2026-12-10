import argparse
import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from dns_settings import PRESETS, settings, validate_dns, apply_dns
from dns_catalog import Catalogue
from dns_probe import dns_query,validate_reply,socks_connect,probe
from test_controller import d,ep,good
import manage as m


class DNSPolicyTests(unittest.TestCase):
    def test_presets_and_defaults(self):
        self.assertEqual(settings({}),(PRESETS['Cloudflare'],'dual'))
        for dns in PRESETS.values():self.assertEqual(dns,validate_dns(dns))
        self.assertEqual(Path(d.__file__).with_name('dns_settings.py').read_bytes(),Path(__file__).with_name('dns_settings.py').read_bytes())
    def test_invalid_dns(self):
        base=PRESETS['Google']
        for v in [None,dict(base,ip='127.0.0.1'),dict(base,ip='224.1.1.1'),dict(base,ip='::1'),dict(base,host='https://dns.google'),dict(base,host='8.8.8.8'),dict(base,port=True),dict(base,path='/q?token=secret'),dict(base,insecure=True),dict(base,path='//evil')]:
            with self.subTest(v=v),self.assertRaises(ValueError):validate_dns(v)
        with self.assertRaises(ValueError):settings({'ip_mode':'auto'})
    def test_gateway_policy(self):
        for dns in PRESETS.values():
            c=d.gateway_config(ep(),1104,dns,'ipv4')
            self.assertEqual(c['dns']['strategy'],'ipv4_only')
            self.assertEqual(c['dns']['servers'][0],{'type':'https','tag':'remote-dns','server':dns['ip'],'server_port':dns['port'],'path':dns['path'],'tls':{'enabled':True,'server_name':dns['host'],'insecure':False},'detour':'upstream'})
            self.assertEqual(len(c['outbounds']),1)
            r=c['route']['rules'];self.assertEqual(r[0]['network'],'udp');self.assertEqual(r[1]['ip_version'],6);self.assertEqual(r[2]['strategy'],'ipv4_only');self.assertEqual(r[3]['ip_cidr'],['::/0']);self.assertEqual(r[4]['ip_cidr'],['0.0.0.0/0']);self.assertEqual(r[-1]['action'],'reject')
        c=d.gateway_config(ep(),1104,PRESETS['Quad9'],'dual')
        self.assertEqual(c['dns']['strategy'],'prefer_ipv4');self.assertEqual(len(c['route']['rules']),2)
    def test_root_rpc_rejects_bad_policy(self):
        self.assertEqual(d.validate(good(dns=PRESETS['Quad9'],ip_mode='ipv4')),('start','us'))
        for req in [good(dns=None),good(dns=dict(PRESETS['Google'],detour='direct')),good(ip_mode='bad')]:
            with self.assertRaises(ValueError):d.validate(req)
        req=good();del req['dns']
        with self.assertRaises(ValueError):d.validate(req)
    def test_catalogue(self):
        with tempfile.TemporaryDirectory() as td:
            c=Catalogue(Path(td)/'dns-catalog')
            self.assertEqual(c.list(),PRESETS)
            c.save(None,'My DNS',PRESETS['Quad9'])
            snapshot=c.list()['My DNS']
            c.save('My DNS','New DNS',PRESETS['Google'])
            self.assertEqual(snapshot,PRESETS['Quad9'])
            with self.assertRaises(ValueError):c.save(None,'cloudflare',PRESETS['Quad9'])
            c.delete('New DNS');self.assertEqual(c.list(),PRESETS)
            with self.assertRaises(ValueError):c.delete('Quad9')
            self.assertEqual((c.root/'catalog.json').stat().st_mode&0o777,0o600)
    def test_profile_backward_compatibility_and_policy_marker(self):
        model=m.model()
        old={'name':'demo','timezone':'Europe/Warsaw','locale':'en_US.UTF-8','browser_language':'en-US','gateway_port':1104,'proxy_id':'a'*32}
        model.validate(old,'demo')
        self.assertEqual(model.gateway(old),{'managed':'v5.4 runtime gateway','proxy_id':'a'*32})
        new=dict(old,dns=PRESETS['Quad9'],ip_mode='ipv4');model.validate(new,'demo')
        self.assertEqual(model.gateway(new)['dns'],PRESETS['Quad9'])
        self.assertEqual(model.preferences(old,Path('/test')),model.preferences(new,Path('/test')))
        with self.assertRaises(ValueError):model.validate(dict(old,dns=PRESETS['Google']),'demo')
    def test_doh_probe_message_and_fail_closed(self):
        q=dns_query()
        answer=q[:2]+struct.pack('!5H',0x8180,1,1,0,0)+q[12:]+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04'
        self.assertEqual(validate_reply(q,answer),1)
        with self.assertRaises(ValueError):validate_reply(q,b'bad')
        with patch('dns_probe.call',return_value={'managed':False}),patch('dns_probe.socket.create_connection') as connect:
            with self.assertRaises(ValueError):probe('demo',PRESETS['Google'])
            connect.assert_not_called()
    def test_socks_probe_numeric_address(self):
        from unittest.mock import MagicMock
        s=MagicMock();s.recv.side_effect=[b'\x05\x00',b'\x05\x00\x00\x01',b'\x00'*6]
        socks_connect(s,'9.9.9.9',443)
        self.assertEqual(s.sendall.call_args.args[0],b'\x05\x01\x00\x01\x09\x09\x09\x09\x01\xbb')
        s=MagicMock();s.recv.side_effect=[b'\x05\x00',b'\x05\x02\x00\x01']
        with self.assertRaises(ValueError):socks_connect(s,'9.9.9.9',443)

    def test_edit_preserves_dns_and_downgrade(self):
        from test_integration import IntegrationTests
        t=IntegrationTests('test_migrate_and_legacy');t.setUp()
        try:
            args=argparse.Namespace(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',language='en-US',port=1104,proxy=t.ident,dns=json.dumps(PRESETS['Quad9']),ip_mode='ipv4')
            with t.cat.locked():m.edit(t.model,args)
            c,_=t.model.load('demo');self.assertEqual(settings(c),(PRESETS['Quad9'],'ipv4'))
            del args.dns;del args.ip_mode;args.timezone='Europe/London'
            with t.cat.locked():m.edit(t.model,args)
            c,_=t.model.load('demo');self.assertEqual(settings(c),(PRESETS['Quad9'],'ipv4'))
            self.assertEqual(t.cookies.read_bytes(),b'preserve me')
            with t.cat.locked():m.maintenance(t.model,argparse.Namespace(action='v54'),'demo')
            c,_=t.model.load('demo');self.assertNotIn('dns',c);self.assertNotIn('ip_mode',c)
            self.assertEqual(c['proxy_id'],t.ident);self.assertEqual(t.cookies.read_bytes(),b'preserve me')
        finally:t.doCleanups()
