"""Nonprivileged regressions for the fixed-endpoint external UDP experiment."""
import errno
import ipaddress
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiments/udp'))
import live_external_uot_lab as E
import external_packet as P
import host_relay_guard as G


class ExternalUdp(unittest.TestCase):
    def test_exact_route_and_no_direct_fallback(self):
        for role in E.ROLES:
            config=E.config(role,'8.8.8.8')
            self.assertEqual(config['route']['rules'],[
                {'inbound':'lab-in','network':'udp','ip_cidr':['8.8.8.8/32'],
                 'port':3478,'action':'route','outbound':'protected'},
                {'action':'reject'}])
            self.assertEqual(config['outbounds'],[E.policy.uot_outbound()])
        for role,target in (('receiver','8.8.8.8'),('client','127.0.0.1'),
                            ('gateway','2606:4700:4700::1111')):
            with self.assertRaises(ValueError):E.config(role,target)

    def test_protected_dns_exact_question_and_public_a(self):
        answer={'Status':0,'TC':False,'Question':[{'name':E.STUN_HOST+'.','type':1}],
                'Answer':[{'name':E.STUN_HOST+'.','type':1,'data':'8.8.8.8'}]}
        self.assertEqual(E.stun_target(answer),'8.8.8.8')
        for change in (dict(Status=2),dict(TC=True),dict(Question=[]),
                       dict(Answer=[{'name':E.STUN_HOST+'.','type':1,'data':'127.0.0.1'}]),
                       dict(Answer=[{'name':'other.','type':1,'data':'8.8.8.8'}])):
            with self.assertRaises(ValueError):E.stun_target(dict(answer,**change))
        with patch.object(E,'output',return_value='8.8.8.8') as out:
            E.socks_get(1099,'https://api.ipify.org/')
            argv=out.call_args.args
            self.assertIn('--socks5-hostname',argv)
            self.assertIn('127.0.0.1:1099',argv)
            self.assertIn('--noproxy',argv)
            self.assertNotIn('--insecure',argv)

    def test_doh_question_and_owner_root_dot_case_and_extra_fields(self):
        for question,owner in (('stun.cloudflare.com','stun.cloudflare.com.'),
                               ('STUN.CLOUDFLARE.COM.','STUN.Cloudflare.COM'),
                               ('stun.cloudflare.com.','stun.cloudflare.com')):
            data={'Status':0,'TC':False,'Question':[{'name':question,'type':1,'class':1}],
                  'Answer':[{'name':owner,'type':1,'data':'8.8.8.8','TTL':60}]}
            self.assertEqual(E.stun_target(data),'8.8.8.8')
        for q in ({'name':'other.example','type':1},
                  {'name':'stun.cloudflare.com..','type':1},
                  {'name':'stun.cloudflare.com','type':28},
                  {'name':'stun.cloudflare.com','type':True}):
            with self.assertRaises(ValueError):
                E.stun_target(dict(data,Question=[q]))

    def test_doh_cname_only_reachable_public_a(self):
        q={'Status':0,'TC':False,'Question':[{'name':E.STUN_HOST,'type':1}]}
        alias={'name':E.STUN_HOST+'.','type':5,'data':'stun.example.net.'}
        other={'name':'other.example.net.','type':1,'data':'1.1.1.1'}
        dest={'name':'STUN.EXAMPLE.NET','type':1,'data':'8.8.8.8'}
        self.assertEqual(E.stun_target(dict(q,Answer=[other,alias,dest])),'8.8.8.8')
        for rr in ([other,alias], [alias,dict(alias,data='other.example.net'),dest,other],
                   [alias,dict(dest,type=5,data=E.STUN_HOST)], [alias,dict(dest,data='127.0.0.1')],
                   [alias,dest,dict(dest,data='192.168.1.1')], [alias,dict(dest,name=E.STUN_HOST)]):
            with self.assertRaises(ValueError):E.stun_target(dict(q,Answer=rr))

    def test_bpf_exact_hooks_and_systemd_filters(self):
        ids={p:100+i for i,p in enumerate(E.HOOKS)}
        rows=[f'{ids[p]} {hook} {p}' for p,(_,hook) in E.HOOKS.items()]
        rows+=['20 cgroup_inet_ingress sd_fw_ingress','21 cgroup_inet_egress sd_fw_egress']
        E.verify_hooks('\n'.join(rows),ids)
        for i in range(len(rows)):
            with self.assertRaises(ValueError):
                E.verify_hooks('\n'.join(rows[:i]+rows[i+1:]),ids)
        with self.assertRaises(ValueError):
            E.verify_hooks('\n'.join(rows),dict(ids,cf_connect4=999))

    def test_host_gate_checks_only_selected_tcp_and_requires_eperm(self):
        def connect(family,kind,address,send=False):
            if (family,kind,address,send)==(socket.AF_INET,socket.SOCK_STREAM,('127.0.0.1',1099),False):
                return
            raise OSError(errno.EPERM,'denied')
        with patch.object(G,'connect',side_effect=connect) as mock:
            G.checks(1099)
            self.assertEqual(mock.call_count,9)
            self.assertEqual(mock.call_args.args,(socket.AF_INET,socket.SOCK_STREAM,('127.0.0.1',1099)))
        with patch.object(G,'connect',return_value=None):
            with self.assertRaisesRegex(ValueError,'Forbidden'):G.checks(1099)
        with patch.object(G,'connect',side_effect=OSError(errno.ECONNREFUSED,'wrong')):
            with self.assertRaisesRegex(ValueError,'Expected kernel EPERM'):G.checks(1099)

    def test_gate_is_created_only_after_identity_and_bpf_proof(self):
        l=E.ExternalLab(1099)
        l.ids={p:123 for p in E.HOOKS}
        events=[]
        with patch.object(E.lab,'unit_state',return_value='inactive'), \
             patch.object(E.Path,'exists',return_value=False), \
             patch.object(E,'wait'), \
             patch.object(E,'run',side_effect=lambda *a,**k:events.append(a)), \
             patch.object(l,'verify_host',side_effect=lambda n:events.append(('verify',n)) or '123'):
            name=l.host_relay('host')
        self.assertEqual(events[0][0],'/usr/bin/systemd-run')
        for prog,(hook,_) in E.HOOKS.items():
            self.assertIn('--property=BPFProgram='+hook+':'+str(l.pin/'progs'/prog),events[0])
        self.assertIn('--property=IPAddressDeny=any',events[0])
        self.assertEqual(events[1],('verify',name))
        self.assertEqual(events[2][0],'/usr/bin/install')
        self.assertEqual(events[3],('verify',name))
        with patch.object(E.lab,'unit_state',return_value='inactive'), \
             patch.object(E.Path,'exists',return_value=False),patch.object(E,'wait'), \
             patch.object(E,'run') as run,patch.object(l,'verify_host',side_effect=ValueError('bad')):
            with self.assertRaises(ValueError):l.host_relay('host-retry')
            self.assertEqual(run.call_count,1)

    def test_positive_requires_two_distinct_valid_stun_replies(self):
        factory=MagicMock()
        sock=factory.return_value.__enter__.return_value
        sock.recv.return_value=b'reply'
        with patch.object(P.socket,'socket',factory), \
             patch.object(P.secrets,'token_bytes',side_effect=[b'a'*12,b'b'*12]), \
             patch.object(P,'mapped_address',return_value=ipaddress.ip_address('8.8.8.8')) as mapped:
            self.assertEqual(P.exchange('1.1.1.1','8.8.8.8','reply'),0)
            self.assertEqual([c.args[1] for c in mapped.call_args_list],[b'a'*12,b'b'*12])
        with patch.object(P.socket,'socket',factory), \
             patch.object(P,'mapped_address',return_value=ipaddress.ip_address('1.1.1.1')):
            with self.assertRaisesRegex(ValueError,'differs'):
                P.exchange('1.1.1.1','8.8.8.8','reply')

    def test_fail_closed_and_no_route_is_stricter_than_timeout(self):
        factory=MagicMock()
        sock=factory.return_value.__enter__.return_value
        with patch.object(P.socket,'socket',factory):
            sock.recv.return_value=b'any reply'
            with self.assertRaisesRegex(ValueError,'Unexpected UDP'):
                P.exchange('1.1.1.1','8.8.8.8','blocked')
            with self.assertRaisesRegex(ValueError,'accepted without TUN'):
                P.exchange('1.1.1.1','8.8.8.8','no-route')
            sock.recv.side_effect=TimeoutError()
            self.assertEqual(P.exchange('1.1.1.1','8.8.8.8','blocked'),0)
            self.assertEqual(P.exchange('1.1.1.1','8.8.8.8','reply'),2)
            sock.connect.side_effect=OSError(errno.ENETUNREACH,'unreachable')
            self.assertEqual(P.exchange('1.1.1.1','8.8.8.8','no-route'),0)

    def test_pins_remain_if_service_cleanup_not_proven(self):
        l=E.ExternalLab(1099)
        l.pin_created=True
        with patch.object(E.lab.Lab,'cleanup',side_effect=ValueError('cleanup failed')),patch.object(E,'run') as run:
            with self.assertRaisesRegex(ValueError,'cleanup failed'):l.cleanup()
            run.assert_not_called()


if __name__=='__main__':
    unittest.main(verbosity=2)
