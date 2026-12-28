"""Managed UDP capability, route policy and startup proof without host changes."""
import errno
import ipaddress
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests.runtime.test_mount_aliases import D

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'payload/app/core'))
import network_mode as N


class ManagedUdp(unittest.TestCase):
    def setUp(self):
        self.dns=D._dns.PRESETS['Cloudflare']
        template=patch.object(D,'LIB',Path(__file__).resolve().parents[2]/'payload/system/controller')
        template.start();self.addCleanup(template.stop)
        self.endpoint=dict(kind='SOCKS5',host='127.0.0.1',ip='127.0.0.1',port=1099,credentials=None)
        self.req=dict(op='start',name='demo',gateway=1104,wayland='wayland-0',
                      dns=self.dns,ip_mode='dual',endpoint=self.endpoint)
        self.ping=dict(network_contract=1,network_modes=['socks','tun'],
                       udp_contract=1,udp_modes=['off','uot-v2'])

    def test_exact_rpc_extension_and_legacy_default(self):
        self.assertEqual(D.validate(self.req),('start','demo'))
        request=dict(self.req,network_mode='tun',udp_mode='uot-v2')
        self.assertEqual(D.validate(request),('start','demo'))
        for bad in (dict(request,udp_mode='off'),dict(request,udp_mode=True),
                    dict(request,network_mode='socks'),dict(request,op='probe-update'),
                    dict(request,endpoint=dict(self.endpoint,kind='HTTP')),
                    dict(request,endpoint=dict(self.endpoint,kind='HTTPS'))):
            with self.assertRaises(ValueError):D.validate(bad)
        bad=dict(request);bad.pop('network_mode')
        with self.assertRaises(ValueError):D.validate(bad)

    def test_only_disposable_probe_accepts_explicit_uot_and_invalidates_failed_proof(self):
        req=dict(op='probe-auto',endpoint=self.endpoint,udp_mode='uot-v2')
        self.assertEqual(D.validate(req),('probe-auto',None))
        for bad in (dict(req,udp_mode='off'),dict(req,udp_mode=True),dict(req,name='demo'),
                    dict(req,endpoint=dict(self.endpoint,kind='HTTP'))):
            with self.assertRaises(ValueError):
                D.validate(bad)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            proof=root/'proof'
            broker=D.Broker(dict(uid=os.getuid(),project=td))
            def start(name, request, *, trial, disposable):
                self.assertTrue(trial and disposable)
                self.assertFalse(proof.exists())
                self.assertEqual(request['udp_mode'],'uot-v2')
                self.assertEqual(request['endpoint'],self.endpoint)
                self.assertEqual(request['ip_mode'],'ipv4')
                proof.write_text('fixture')
                return 'tested'
            with patch.multiple(D,RUNS=root/'runs',PINROOT=root/'pins',PROOF=proof), \
                    patch.object(D,'all_idle'),patch.object(D,'listener',return_value=False), \
                    patch.object(D,'ns_exists',return_value=False),patch.object(D,'pids',return_value=[]) as pids, \
                    patch.object(broker,'start',side_effect=start) as launch:
                proof.write_text('stale')
                self.assertEqual(broker.automatic_probe(req),'tested')
                self.assertEqual(proof.read_text(),'fixture')
                pids.return_value=[123]
                with self.assertRaisesRegex(ValueError,'cleanup'):
                    broker.automatic_probe(req)
                self.assertFalse(proof.exists())
                launch.side_effect=ValueError('STUN mismatch')
                with self.assertRaisesRegex(ValueError,'STUN mismatch'):
                    broker.automatic_probe(req)
                self.assertFalse(proof.exists())
                self.assertEqual(launch.call_count,3)
                # The start failure may have been followed by creation of
                # an unrelated namespace with the same name. The probe
                # wrapper must never delete it without the session marker.
                with patch.object(D,'ns_exists',side_effect=[False,True]) as exists, \
                     patch.object(D,'cmd') as command:
                    with self.assertRaisesRegex(ValueError,'STUN mismatch'):
                        broker.automatic_probe(req)
                    self.assertFalse(proof.exists())
                    exists.assert_called_once()
                    command.assert_not_called()

    def test_capability_is_separate_and_exact(self):
        self.assertEqual(N.start_fields({},{}),{})
        self.assertEqual(N.start_fields({'network_mode':'tun'},self.ping),{'network_mode':'tun'})
        profile={'network_mode':'tun','udp_mode':'uot-v2'}
        self.assertEqual(N.start_fields(profile,self.ping),profile)
        for ping in ({},dict(self.ping,udp_contract=True),dict(self.ping,udp_modes=['uot-v2']),
                     dict(self.ping,udp_contract=2)):
            with self.assertRaises(ValueError):N.start_fields(profile,ping)
        with self.assertRaises(ValueError):N.start_fields({'udp_mode':'uot-v2'},self.ping)
        with self.assertRaises(ValueError):N.edit_mode(profile,'socks',verify_idle=lambda:None)

    def test_udp_status_is_not_inferred_from_tun(self):
        profile={'network_mode':'tun','udp_mode':'uot-v2'}
        status=dict(profile,managed=True,browser_present=True,udp_verified_at_start=True,
                    services={name:'active' for name in N.start_order('tun')})
        N.check_active_status(profile,status)
        for changes in (dict(udp_verified_at_start=False),dict(udp_verified_at_start=1),
                        dict(udp_mode='off'),dict(network_mode='socks')):
            with self.assertRaises(ValueError):N.check_active_status(profile,dict(status,**changes))

    def test_live_check_uses_fresh_per_profile_results_and_rechecks_sessions(self):
        from experiments.udp import check_managed as live
        udp=('udp', 'net:[101]', 1, 2)
        control=('tcp', 'net:[102]', 3, 4)
        pair=dict(socks='192.0.2.1',tun='192.0.2.1')
        other=dict(socks='192.0.2.2',tun='192.0.2.2')
        replies={'stun':[pair['tun']]*2}
        def run(results, after=control):
            with patch.object(live.os,'getuid',return_value=1000), patch.object(live.os,'geteuid',return_value=1000), \
                 patch.object(live,'snapshot',side_effect=[udp,control,udp,after]), \
                 patch.object(live,'probe',side_effect=results) as probe, patch('builtins.print'):
                live.check('fixture','udp','tcp')
                return [call.args for call in probe.call_args_list]
        self.assertEqual(run([pair,replies,other]),[
            (udp,'--tun-readiness'),(udp,'--tun-udp-readiness'),(control,'--tun-readiness')])
        for bad in ([dict(pair,tun=other['tun'])], [pair,{'stun':[pair['tun']]}],
                    [pair,{'stun':[pair['tun'],other['tun']]}], [pair,replies,{}]):
            with self.assertRaises(RuntimeError):run(bad)
        with self.assertRaises(RuntimeError):run([pair,replies,other],after=udp)

    def test_live_guard_distinguishes_profiles_without_sending_udp(self):
        from experiments.udp import check_managed as live
        controller = dict(verify_probe_identity=Mock(), check_link_local_rule=Mock(),
                          verify_link_local_denial=Mock())
        rule = [{'priority': 1}]
        route = [{'dev': 'tun0'}]
        with patch.object(live.runpy, 'run_path', return_value=controller), \
                patch.object(live, 'read_json', side_effect=[rule, route, [{'priority': 0}], route,
                                                             rule, [{'priority': 0}], [{'dev': 'lo'}]]), \
                patch.object(live.socket, 'socket') as create:
            for mode in ('uot-v2', 'off'):
                self.assertEqual(live.guard_child(mode, 'net:[101]'), dict(mode=mode, net='net:[101]'))
            with self.assertRaisesRegex(RuntimeError, 'TCP-only'):
                live.guard_child('off', 'net:[102]')
            with self.assertRaisesRegex(RuntimeError, 'TCP route'):
                live.guard_child('off', 'net:[102]')
        create.assert_not_called()
        controller['check_link_local_rule'].assert_called_once_with(rule)
        controller['verify_link_local_denial'].assert_called_once_with()

    def test_guard_waits_for_both_audits_and_rejects_stale_results(self):
        from experiments.udp import check_managed as live
        profiles = [('udp', 'uot-v2'), ('control', 'off')]
        sessions = [('ns-a', 'net:[11]', 1, 2), ('ns-b', 'net:[12]', 3, 4)]
        replies = [dict(mode=mode, net=s[1]) for (_, mode), s in zip(profiles, sessions)]
        def verify(counters, responses=replies):
            with patch.object(Path, 'read_bytes', return_value=b'fixture'), \
                    patch.object(live, 'run_in_namespace', side_effect=responses), \
                    patch.object(live, 'audit_counts', side_effect=counters) as counts, \
                    patch.object(live.time, 'monotonic', side_effect=[0, 1, 2, 21]), \
                    patch.object(live.time, 'sleep'), patch('builtins.print'):
                live.check_guard('fixture', profiles, sessions)
                return counts.call_count
        self.assertEqual(verify([(2, 3), (3, 3), (3, 4)]), 3)
        with self.assertRaisesRegex(RuntimeError, 'No fresh'):
            verify([(2, 3), (3, 3), (4, 3)])
        with self.assertRaisesRegex(RuntimeError, 'reset'):
            verify([(2, 3), (1, 4)])
        with self.assertRaisesRegex(RuntimeError, 'mismatch'):
            verify([(2, 3)], replies[::-1])
        with patch.object(Path, 'read_bytes', side_effect=[b'old', b'new']), \
                self.assertRaisesRegex(RuntimeError, 'differs'):
            live.check_guard('fixture', profiles, sessions)

    def test_live_audit_counters_require_integers_and_ping(self):
        from experiments.udp import check_managed as live
        with patch.object(live, 'read_json', side_effect=[
                dict(periodic_audit_counts=dict(udp=3)), {},
                dict(periodic_audit_counts=dict(udp=True))]) as read:
            self.assertEqual(live.audit_counts('fixture', ['udp', 'control']), (3, 0))
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    live.audit_counts('fixture', ['udp', 'control'])
            self.assertTrue(all(c.args[-1] == 'ping' for c in read.call_args_list))

    def test_live_snapshot_reads_namespace_inaccessible_to_desktop_user(self):
        from experiments.udp import check_managed as live
        ns='castom-firefox4-demo'
        status=dict(managed=True,browser_present=True,network_mode='tun',
                    udp_mode='uot-v2',udp_verified_at_start=True,namespace=ns,
                    services={name:'active' for name in N.start_order('tun')},
                    bpf=' '.join(live.HOOKS),gateway_uid=62001,tun_uid=62002)
        def snapshot(raw):
            replies=[SimpleNamespace(stdout=json.dumps(status)),SimpleNamespace(stdout=raw)]
            with patch.object(live.os,'stat',side_effect=PermissionError(13,'Permission denied','/run/netns/'+ns)), \
                 patch.object(live.os,'readlink',return_value='net:[100]'), \
                 patch.object(live.subprocess,'run',side_effect=replies) as run:
                result=live.snapshot('fixture','demo','uot-v2')
                self.assertEqual(run.call_args.args[0],('/usr/bin/sudo','-n','/usr/bin/stat',
                                 '--dereference','--format=%i','--','/run/netns/'+ns))
                return result
        self.assertEqual(snapshot(b'101\n'),(ns,'net:[101]',62001,62002))
        for raw in (b'true',b'0',b'-1',b'1.5',b'"101"',b'[]'):
            with self.subTest(raw=raw),self.assertRaisesRegex(RuntimeError,'invalid namespace inode'):
                snapshot(raw)
        with self.assertRaisesRegex(RuntimeError,'uses caller namespace'):snapshot(b'100\n')
        with self.assertRaisesRegex(RuntimeError,'namespace identity failed'):snapshot(b'not an inode')

    def test_udp_off_sampling_distinguishes_denial_silence_and_delivery(self):
        import errno
        from experiments.udp import check_managed as live
        with patch.object(live.socket, 'socket') as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.side_effect = [ConnectionRefusedError(errno.ECONNREFUSED, 'rejected'),
                                     TimeoutError(), b'']
            result = live.stun_sample(vars(D), '1.1.1.1', False)
            self.assertEqual(result['results'], ['ECONNREFUSED', 'timeout'])
            self.assertEqual(factory.call_count, 2)
            self.assertIn('error', live.stun_sample(vars(D), '1.1.1.1', False))
            sock.recv.side_effect = OSError(errno.ENETUNREACH, 'no route')
            with self.assertRaises(OSError):
                live.stun_sample(vars(D), '1.1.1.1', False)

    def test_udp_off_requires_same_target_positive_controls_and_working_https(self):
        from experiments.udp import check_managed as live
        udp=('udp','net:[101]',1,2)
        tcp=('tcp','net:[102]',3,4)
        target='1.1.1.1'
        address='192.0.2.1'
        good=dict(target=target,results=[address]*2)
        rejected=dict(target=target,results=['ECONNREFUSED']*2)
        def run(negative, last=good, https=None):
            with patch.object(live.os,'getuid',return_value=1000), patch.object(live.os,'geteuid',return_value=1000), \
                 patch.object(live,'snapshot',side_effect=[udp,tcp,udp,tcp]), \
                 patch.object(live,'check_https',side_effect=https or [address]*3), \
                 patch.object(live,'run_in_namespace',side_effect=[good,negative,last]) as sample, patch('builtins.print'):
                live.check('fixture','udp','tcp',check_off=True)
                return [(c.args[0],*c.args[-2:]) for c in sample.call_args_list]
        self.assertEqual(run(rejected), [(udp,'on','resolve'),(tcp,'off',target),(udp,'on',target)])
        with self.assertRaisesRegex(SystemExit,'INCONCLUSIVE'):
            run(dict(target=target,results=['timeout','ECONNREFUSED']))
        with self.assertRaisesRegex(RuntimeError,'Unexpected UDP'):
            run({'error':'reply'})
        with self.assertRaisesRegex(RuntimeError,'Invalid STUN'):
            run(rejected,dict(good,target='8.8.8.8'))
        with self.assertRaisesRegex(RuntimeError,'mismatch'):
            run(rejected,dict(good,results=[address,'192.0.2.2']))
        with self.assertRaisesRegex(RuntimeError,'HTTPS lost'):
            run(rejected,https=[address,address,RuntimeError('HTTPS lost')])

    def test_only_uot_outbounds_and_exact_udp_policy(self):
        for mode in ('dual','ipv4'):
            legacy=D.gateway_config(self.endpoint,1104,self.dns,mode)
            self.assertEqual(legacy['outbounds'][0]['network'],'tcp')
            self.assertNotIn('udp_over_tcp',legacy['outbounds'][0])
            self.assertEqual(legacy['route']['rules'][0],
                             {'inbound':'firefox-in','network':'udp','action':'reject'})
            for config,inbound,outbound in (
                (D.gateway_config(self.endpoint,1104,self.dns,mode,'uot-v2'),'firefox-in','upstream'),
                (D.tun_config(self.dns,mode,'uot-v2'),'tun-in','protected')):
                self.assertEqual(len(config['outbounds']),1)
                out=config['outbounds'][0]
                self.assertEqual(out['type'],'socks')
                self.assertNotIn('network',out)
                self.assertEqual(out['udp_over_tcp'],{'enabled':True,'version':2})
                self.assertEqual(config['dns']['servers'][0]['detour'],outbound)
                rules=[r for r in config['route']['rules'] if r.get('network')=='udp']
                self.assertEqual(rules,D.udp_rules(inbound,outbound))
                self.assertEqual(rules[0]['port'],[53,853,5353,5355])
                self.assertEqual(rules[1]['ip_version'],6)
                self.assertEqual(rules[3]['ip_cidr'],['0.0.0.0/0'])
                self.assertEqual(rules[-1]['action'],'reject')
                for address in ('0.1.2.3','10.2.3.4','100.64.1.1','127.0.0.1',
                                '169.254.1.1','172.29.150.1','192.0.2.1','192.168.1.1',
                                '198.18.0.1','198.51.100.1','203.0.113.1','224.1.1.1','255.255.255.255'):
                    self.assertFalse(D.public_ipv4(ipaddress.ip_address(address)),address)
                    self.assertTrue(any(ipaddress.ip_address(address) in ipaddress.ip_network(cidr)
                                        for cidr in rules[2]['ip_cidr']),address)
                self.assertTrue(D.public_ipv4(ipaddress.ip_address('8.8.8.8')))
                if inbound=='tun-in':
                    self.assertLess(config['route']['rules'].index({'inbound':'tun-in','port':53,'action':'hijack-dns'}),
                                    config['route']['rules'].index(rules[0]))
        with self.assertRaises(ValueError):
            D.gateway_config(dict(self.endpoint,kind='HTTP'),1104,self.dns,'dual','uot-v2')

    @staticmethod
    def answer(transaction, address='8.8.8.8'):
        payload=struct.pack('!HHBBHI',0x0020,8,0,1,12345^(D.STUN_COOKIE>>16),
                            int(ipaddress.IPv4Address(address))^D.STUN_COOKIE)
        return struct.pack('!HHI12s',0x0101,len(payload),D.STUN_COOKIE,transaction)+payload

    def test_stun_fresh_transaction_public_ipv4_and_strict_length(self):
        tx=b'a'*12
        self.assertEqual(D.stun_mapped_ipv4(self.answer(tx),tx),'8.8.8.8')
        for packet in (self.answer(b'b'*12), self.answer(tx,'127.0.0.1'),self.answer(tx,'224.0.0.1'),
                       self.answer(tx)[:-1],self.answer(tx)+b'\0\0\0\0'):
            with self.assertRaises(ValueError):D.stun_mapped_ipv4(packet,tx)

    def test_stun_probe_uses_two_datagrams_and_only_numeric_destination(self):
        sock=Mock();sock.__enter__=Mock(return_value=sock);sock.__exit__=Mock()
        sock.connect_ex.return_value=errno.EACCES
        sock.recv.side_effect=lambda n:self.answer(sock.sendall.call_args.args[0][8:20])
        with patch.object(D,'verify_probe_identity') as verify,              patch.object(D,'tun_dns_address',return_value='8.8.4.4') as dns,              patch.object(D.socket,'socket',return_value=sock),              patch('secrets.token_bytes',side_effect=[b'a'*12,b'b'*12]):
            self.assertEqual(D.tun_udp_readiness_probe('net:[789]'),{'stun':['8.8.8.8']*2})
        verify.assert_called_once_with('net:[789]')
        dns.assert_called_once_with(host=D.TUN_STUN_HOST)
        sock.connect_ex.assert_called_once_with(('169.254.1.42',19042))
        sock.connect.assert_called_once_with(('8.8.4.4',3478))
        self.assertEqual(sock.sendall.call_count,2)
        self.assertNotEqual(sock.sendall.call_args_list[0],sock.sendall.call_args_list[1])

    def test_link_local_guard_fails_before_network_probes(self):
        for code in (0, errno.ENETUNREACH, errno.ECONNREFUSED):
            with patch.object(D,'verify_probe_identity'), patch.object(D.socket,'socket') as make, \
                    patch.object(D,'tun_dns_address') as dns:
                sock = make.return_value.__enter__.return_value
                sock.connect_ex.return_value = code
                with self.assertRaisesRegex(ValueError, 'kernel refusal'):
                    D.tun_udp_readiness_probe('net:[789]')
                dns.assert_not_called()
                sock.sendall.assert_not_called()

    def test_dns_chain_only_accepts_reachable_a(self):
        sock=Mock();sock.__enter__=Mock(return_value=sock);sock.__exit__=Mock()
        def wire(name):
            return b''.join(bytes([len(label)])+label.encode() for label in name.split('.'))+b'\0'
        def record(owner,kind,data):
            return owner+struct.pack('!HHIH',kind,1,60,len(data))+data
        alias=wire('stun.example.com')
        records=[record(wire('unrelated.example.com'),1,b'\x08\x08\x04\x04'),
                 record(b'\xc0\x0c',5,alias),
                 record(alias,1,b'\x08\x08\x08\x08')]
        def response(items):
            return struct.pack('!6H',123,0x8180,1,len(items),0,0)+sock.sendall.call_args.args[0][12:]+b''.join(items)
        with patch.object(D.socket,'socket',return_value=sock),patch('secrets.randbelow',return_value=123):
            sock.recv.side_effect=lambda _:response(records)
            self.assertEqual(D.tun_dns_address(host=D.TUN_STUN_HOST),'8.8.8.8')
            sock.recv.side_effect=lambda _:response(records[:2])
            with self.assertRaises(ValueError):D.tun_dns_address(host=D.TUN_STUN_HOST)

    def test_parent_requires_two_matching_replies_and_audits(self):
        verify=Mock()
        good=SimpleNamespace(stdout=json.dumps({'stun':['8.8.8.8']*2}))
        with patch.object(D.os,'readlink',return_value='net:[1]'),patch.object(D,'cmd',side_effect=[RuntimeError('offline'),good]) as cmd:
            D.wait_tun_udp_readiness('demo',1000,1000,'net:[789]','8.8.8.8',verify)
            self.assertEqual(cmd.call_count,2)
            self.assertIn('--tun-udp-readiness',cmd.call_args.args)
            self.assertIn('--no-new-privs',cmd.call_args.args)
            self.assertEqual(verify.call_count,3)
        verify.reset_mock()
        bad=SimpleNamespace(stdout=json.dumps({'stun':['8.8.8.8','8.8.4.4']}))
        with patch.object(D.os,'readlink',return_value='net:[1]'),patch.object(D,'cmd',return_value=bad) as cmd:
            with self.assertRaisesRegex(ValueError,'differs'):
                D.wait_tun_udp_readiness('demo',1000,1000,'net:[789]','8.8.8.8',verify)
            self.assertEqual(cmd.call_count,1)
        with patch.object(D.os,'readlink',return_value='net:[1]'),patch.object(D,'cmd',side_effect=RuntimeError('offline')) as cmd:
            with self.assertRaisesRegex(ValueError,'readiness failed'):
                D.wait_tun_udp_readiness('demo',1000,1000,'net:[789]','8.8.8.8',verify)
            self.assertEqual(cmd.call_count,2)


if __name__=='__main__':
    unittest.main(verbosity=2)
