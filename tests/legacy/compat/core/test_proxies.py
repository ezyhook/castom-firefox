import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from proxies import Catalogue, validate, credentials, curl_config, check_proxy

class MemoryKeys:
    def __init__(self): self.values={}
    def put(self,k,v): self.values[k]=v
    def get(self,k): return self.values[k]
    def clear(self,k): self.values.pop(k,None)

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.keys=MemoryKeys(); self.cat=Catalogue(Path(self.temp.name)/'catalog',self.keys)
        self.fields=dict(name='Example',kind='SOCKS5',host='127.0.0.1',port=1096,auth=True)
    def test_empty_catalogue_preserves_user_entries(self):
        self.assertEqual(self.cat.list(), {})
        self.cat.seed(); self.assertEqual(self.cat.list(), {})
        ident, _ = self.cat.save(None, self.fields, 'u', 'p')
        before = self.cat.list()
        self.cat.seed()
        self.assertEqual(self.cat.list(), before)
        self.assertEqual(set(before), {ident})
    def test_save(self):
        ident,_=self.cat.save(None,self.fields,'login-secret','password-secret')
        item=self.cat.list()[ident]
        raw=(self.cat.root/'catalog.json').read_text()
        self.assertNotIn('login-secret',raw); self.assertNotIn('password-secret',raw)
        self.assertEqual(self.keys.get(item['secret_id'])['user'],'login-secret')
        self.assertEqual((self.cat.root/'catalog.json').stat().st_mode & 0o777,0o600)
    def test_duplicate(self):
        self.cat.save(None,self.fields,'u','p')
        with self.assertRaises(ValueError): self.cat.save(None,dict(self.fields,name='EXAMPLE'),'u','p')
    def test_edit_keep(self):
        ident,_=self.cat.save(None,self.fields,'u','p'); old=self.cat.list()[ident]['secret_id']
        self.cat.save(ident,dict(self.fields,name='New'))
        self.assertEqual(old,self.cat.list()[ident]['secret_id'])
    def test_edit_endpoint(self):
        ident,_=self.cat.save(None,self.fields,'u','p')
        with self.assertRaises(ValueError): self.cat.save(ident,dict(self.fields,port=1099))
        old=self.cat.list()[ident]['secret_id']; self.cat.save(ident,dict(self.fields,port=1099),'u2','p2')
        self.assertNotIn(old,self.keys.values)
    def test_delete(self):
        ident,_=self.cat.save(None,self.fields,'u','p'); self.cat.delete(ident)
        self.assertFalse(self.cat.list()); self.assertFalse(self.keys.values)
    def test_rollback(self):
        ident,_=self.cat.save(None,self.fields,'u','p'); before=self.cat.list(); keys=dict(self.keys.values)
        with patch.object(self.cat,'write',side_effect=OSError('simulated')):
            with self.assertRaises(OSError): self.cat.save(ident,self.fields,'new','password')
        self.assertEqual(self.cat.list(),before); self.assertEqual(self.keys.values,keys)
    def test_bad_endpoint(self):
        for host in ('https://example.com','user@host','1.2.3.999','127.0.0.1:12','example.com\nproxy','::1',''):
            with self.subTest(host=host), self.assertRaises(ValueError): validate(**dict(self.fields,host=host))
        self.assertEqual(validate(**dict(self.fields,host='Proxy.Example.COM'))['host'],'proxy.example.com')
    def test_credentials(self):
        for u,p in [('a:b','p'),('u','p\n'),('u',''),('u','x'*256)]:
            with self.assertRaises(ValueError): credentials(u,p,'SOCKS5')
    def test_curl_config(self):
        for kind,scheme in [('SOCKS5','socks5h'),('HTTP','http'),('HTTPS','https')]:
            config=curl_config(dict(self.fields,kind=kind),{'user':'u','password':'p"\\q'},'https://api.ipify.org')
            self.assertIn(f'proxy = "{scheme}://127.0.0.1:1096"',config)
            self.assertIn('noproxy = ""',config); self.assertIn('proxy-user = "u:p\\"\\\\q"',config)
            self.assertNotIn('insecure',config)
    def test_curl_args_and_outputs(self):
        with patch('proxies.subprocess.run',side_effect=[subprocess.CompletedProcess([],0,'1.2.3.4',''),subprocess.CompletedProcess([],0,'2001:db8::1','')]) as run:
            value=check_proxy(self.fields,{'user':'user-secret','password':'pass-secret'})
        self.assertIn('1.2.3.4',value); self.assertIn('2001:db8::1',value)
        for args,kwargs in run.call_args_list:
            self.assertEqual(args[0],['/usr/bin/curl','-q','--config','-'])
            self.assertIn('user-secret:pass-secret',kwargs['input']); self.assertNotIn('HOME',kwargs['env'])
    def test_http_connect_real_curl(self):
        if not Path('/usr/bin/curl').exists(): self.skipTest('curl missing')
        received=[]
        with socket.socket() as server:
            server.bind(('127.0.0.1',0)); server.listen(1); server.settimeout(4)
            port=server.getsockname()[1]
            def serve():
                try:
                    with server.accept()[0] as c:
                        c.settimeout(3); data=b''
                        while b'\r\n\r\n' not in data and len(data)<8192:
                            chunk=c.recv(4096)
                            if not chunk: break
                            data+=chunk
                        received.append(data); c.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n')
                except OSError: pass
            thread=threading.Thread(target=serve); thread.start()
            config=curl_config(dict(self.fields,kind='HTTP',port=port),{'user':'test','password':'secret'},'https://api.ipify.org')
            result=subprocess.run(['/usr/bin/curl','-q','--config','-'],input=config,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,env={'PATH':'/usr/bin:/bin','LANG':'C'})
            thread.join(5)
        self.assertNotEqual(result.returncode,0); self.assertTrue(received)
        self.assertIn(b'CONNECT api.ipify.org:443 HTTP/',received[0]); self.assertIn(b'Proxy-Authorization: Basic dGVzdDpzZWNyZXQ=',received[0])

    def test_socks5_real_curl(self):
        if not Path('/usr/bin/curl').exists(): self.skipTest('curl missing')
        received=[]
        with socket.socket() as server:
            server.bind(('127.0.0.1',0)); server.listen(1); server.settimeout(4)
            port=server.getsockname()[1]
            def serve():
                try:
                    with server.accept()[0] as c:
                        c.settimeout(3)
                        def read(n):
                            data=b''
                            while len(data)<n:
                                part=c.recv(n-len(data))
                                if not part: raise EOFError()
                                data+=part
                            return data
                        version,count=read(2); methods=read(count)
                        if version!=5 or 2 not in methods: return
                        c.sendall(bytes([5,2]))
                        ver,n=read(2); user=read(n); password=read(read(1)[0])
                        received.append((ver,user,password)); c.sendall(bytes([1,0]))
                        head=read(4)
                        if head==bytes([5,1,0,3]):
                            domain=read(read(1)[0]); dstport=int.from_bytes(read(2),'big'); received.append((domain,dstport))
                        c.sendall(bytes([5,1,0,1,0,0,0,0,0,0]))
                except (OSError,EOFError): pass
            thread=threading.Thread(target=serve); thread.start()
            config=curl_config(dict(self.fields,port=port),{'user':'test','password':'secret'},'https://api.ipify.org')
            result=subprocess.run(['/usr/bin/curl','-q','--config','-'],input=config,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,env={'PATH':'/usr/bin:/bin','LANG':'C'})
            thread.join(5)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(received,[(1,b'test',b'secret'),(b'api.ipify.org',443)])

if __name__=='__main__': unittest.main()
