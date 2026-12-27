"""Non-privileged tests of the candidate qualification evidence boundaries."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from experiments.release import qualify_librewolf as q


class Qualification(unittest.TestCase):
    def test_status_requires_engine_identity_and_startup_proof(self):
        result = {'managed':True,'browser_present':True,'browser':'librewolf',
                  'browser_verified_at_start':True,'bpf':' '.join(q.live.HOOKS),
                  'services':dict.fromkeys(
                      ('dns','relay-host','relay-netns','browser'),'active')}
        with patch.object(q.live,'read_json',return_value=result):
            self.assertEqual(q.status('cli','wolf',{},'librewolf'),result)
            with self.assertRaisesRegex(RuntimeError,'startup proof'):
                q.status('cli','wolf',{},'firefox')
            result['browser_verified_at_start']=False
            with self.assertRaisesRegex(RuntimeError,'startup proof'):
                q.status('cli','wolf',{},'librewolf')

    def test_portal_proof_files_require_private_runtime_and_exact_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            expected=dict(store='/private',app='a'*64,runtime='b'*64,
                          version='26.08',netns='net:[12]')
            for name in ('bus','guard-proof','decoder-glycin-svg','context.json'):
                p=directory/name
                p.write_text(json.dumps(expected) if name=='context.json' else '')
                p.chmod(0o600)
            # This environment does not permit binding AF_UNIX sockets.
            with patch.object(Path,'is_socket',return_value=True):
                self.assertEqual(q.verify_portal_files(directory,expected),['glycin-svg'])
                with self.assertRaisesRegex(RuntimeError,'context'):
                    q.verify_portal_files(directory,dict(expected,app='c'*64))
                (directory/'decoder-glycin-svg').unlink()
                with self.assertRaisesRegex(RuntimeError,'No guarded Glycin'):
                    q.verify_portal_files(directory,expected)
                (directory/'decoder-glycin-svg').symlink_to(directory/'guard-proof')
                with self.assertRaisesRegex(RuntimeError,'Unsafe portal proof'):
                    q.verify_portal_files(directory,expected)

    def test_portal_generation_cannot_select_an_arbitrary_runtime_path(self):
        self.assertEqual(q.portal_directory('a'*24),Path('/run/castom-firefox-lw-'+'a'*24))
        for bad in ('../etc','a'*23,'a'*25):
            with self.assertRaisesRegex(RuntimeError,'Invalid LibreWolf generation'):
                q.portal_directory(bad)

    def test_resume_portal_only_does_not_upgrade_or_build(self):
        import release_lifecycle
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'instance'
            for name in ('release-test','lw-rc-test'):
                p=root/'data/profiles'/name
                p.mkdir(parents=True)
                (p/'config.json').write_text('{}')
            argv=['qualify_librewolf.py',str(root),'--artifact-dir',str(Path(tmp)/'artifacts'),
                  '--resume-installed','--portal-only']
            with patch.object(q.sys,'argv',argv), patch.object(q.sys.stdin,'isatty',return_value=True), \
                 patch.object(q.sys.stdout,'isatty',return_value=True), \
                 patch.dict(os.environ,XDG_SESSION_TYPE='wayland'), \
                 patch.object(release_lifecycle,'inspect',return_value={'version':q.VERSION}) as inspect, \
                 patch.object(q,'sha',return_value='same'),patch.object(q,'pair',return_value=('a','b')), \
                 patch.object(q,'run',return_value=q.VERSION) as run, \
                 patch.object(q,'config',return_value=({},root)),patch.object(q,'status'), \
                 patch.object(q,'portal_proof',return_value='a'*24) as proof, \
                 patch('build_release.build') as build:
                q.main()
            inspect.assert_called_once_with(root,current=True)
            build.assert_not_called()
            proof.assert_called_once()
            self.assertFalse(any('--upgrade' in c.args or '--install-librewolf' in c.args
                                 for c in run.call_args_list))

    def test_socks_cleanup_retains_only_empty_loopback_namespace(self):
        name='wolf'
        netns='/run/netns/castom-firefox4-'+name
        def test(*args):
            return args!=('!','-e',netns)
        with patch.object(q.subprocess,'run',return_value=Mock(returncode=0)), \
             patch.object(q,'privileged_test',side_effect=test), \
             patch.object(q,'run',side_effect=['','[{"ifname":"lo"}]']), \
             patch.object(q.os.path,'lexists',return_value=False), \
             patch.object(q.fault,'state',return_value='inactive'):
            self.assertEqual(q.cleanup_pending('cli',name,'socks','a'*24),([],True))
            pending,retained=q.cleanup_pending('cli',name,'tun','a'*24)
            self.assertFalse(retained)
            self.assertIn(netns,pending[0])

    def test_socks_cleanup_refuses_processes_non_loopback_and_portal(self):
        with patch.object(q.subprocess,'run',return_value=Mock(returncode=0)), \
             patch.object(q,'privileged_test',side_effect=lambda *a: a[0]=='-e'), \
             patch.object(q.os.path,'lexists',return_value=True), \
             patch.object(q.fault,'state',return_value='active'):
            for pids,links in [('42','[{"ifname":"lo"}]'),
                               ('','[{"ifname":"lo"},{"ifname":"tun0"}]')]:
                with patch.object(q,'run',side_effect=[pids,links]):
                    pending,retained=q.cleanup_pending('cli','wolf','socks','a'*24)
                self.assertFalse(retained)
                self.assertTrue(any('/run/netns/' in p for p in pending))
                self.assertTrue(any('/run/castom-firefoxd/runs/' in p for p in pending))
                self.assertTrue(any('/sys/fs/bpf/' in p for p in pending))
                self.assertTrue(any('/run/castom-firefox-lw-' in p for p in pending))
                self.assertTrue(any('browser-wolf-' in p for p in pending))

    def test_cleanup_timeout_reports_pending_resources(self):
        with patch.object(q,'cleanup_pending',return_value=(['retained resource'],False)):
            with self.assertRaisesRegex(RuntimeError,'retained resource'):
                q.removed('cli','wolf',seconds=0,mode='socks')

    def test_previous_portal_generation_uses_exact_verified_unit(self):
        msg='PASS: private LibreWolf portal and denied arbitrary spawn verified'
        entries=[('wolf-other','a'*24,msg),('wolf','b'*24,'wrong proof'),
                 ('wolf','c'*24,msg),('wolf','d'*24,msg)]
        rows='\n'.join(json.dumps({'MESSAGE':m,'_SYSTEMD_UNIT':
                           f'castom-firefox4-browser-{n}-{g}.service'}) for n,g,m in entries)
        with patch.object(q,'run',return_value=rows), \
             patch.object(q.subprocess,'run',return_value=Mock(returncode=1)):
            self.assertEqual(q.previous_portal_generation('wolf'),'c'*24)
        with patch.object(q,'run',return_value=rows), \
             patch.object(q.subprocess,'run',return_value=Mock(returncode=0)), \
             patch.object(q.fault,'generation',return_value='d'*24):
            with self.assertRaisesRegex(RuntimeError,'generation mismatch'):
                q.previous_portal_generation('wolf')
        with patch.object(q,'run',return_value=''):
            with self.assertRaisesRegex(RuntimeError,'generation not found'):
                q.previous_portal_generation('wolf')

    def test_resume_after_socks_skips_relaunch_and_checks_retired_generation(self):
        import release_lifecycle
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'instance'
            for name in ('release-test','lw-rc-test'):
                p=root/'data/profiles'/name
                p.mkdir(parents=True)
                (p/'config.json').write_text('{}')
            artifact=Path(tmp)/'artifacts'/'candidate.tar.gz'
            artifact.parent.mkdir()
            artifact.with_suffix('.json').write_text(json.dumps({
                'source_commit':'c'*40,'artifact_sha256':'a'*64}))
            argv=['qualify_librewolf.py',str(root),'--artifact-dir',str(artifact.parent),
                  '--resume-installed','--resume-after-socks']
            with patch.object(q.sys,'argv',argv), patch.object(q.sys.stdin,'isatty',return_value=True), \
                 patch.object(q.sys.stdout,'isatty',return_value=True), \
                 patch.dict(os.environ,XDG_SESSION_TYPE='wayland'), \
                 patch.object(release_lifecycle,'inspect',return_value={'version':q.VERSION}), \
                 patch.object(q,'sha',return_value='same'),patch.object(q,'pair',return_value=('a','b')), \
                 patch.object(q,'run',return_value=q.VERSION) as run, \
                 patch.object(q,'config',return_value=({},root)),patch.object(q,'status') as status, \
                 patch.object(q,'portal_proof') as proof, \
                 patch.object(q,'previous_portal_generation',return_value='a'*24) as previous, \
                 patch.object(q,'removed') as removed, \
                 patch.object(q,'confirm',side_effect=RuntimeError('next step')) as confirm, \
                 patch('build_release.build',return_value=artifact):
                with self.assertRaisesRegex(RuntimeError,'next step'):
                    q.main()
            previous.assert_called_once_with('lw-rc-test')
            removed.assert_called_once_with(root/'castom-firefox','lw-rc-test',mode='socks',
                                            portal_generation='a'*24)
            self.assertIn('TUN + UoT v2',confirm.call_args.args[0])
            self.assertEqual(status.call_count,2)
            proof.assert_not_called()
            self.assertFalse(any('--upgrade' in c.args or '--install-librewolf' in c.args
                                 for c in run.call_args_list))

    def test_resume_network_requires_exact_generation_before_cleanup(self):
        root=Path('/instance')
        configs=[({'http3':True,'ip_mode':'ipv4'},root/'wolf'),({},root/'fox')]
        with patch.object(q,'config',side_effect=configs), \
             patch.object(q,'run'), \
             patch.object(q,'previous_portal_generation',return_value='b'*24), \
             patch.object(q,'removed') as removed:
            with self.assertRaisesRegex(RuntimeError,'generation does not match'):
                q.resume_network_cleanup(root,'cli','wolf','fox','a'*24)
            removed.assert_not_called()

    def test_resume_network_never_proceeds_after_incomplete_cleanup(self):
        root=Path('/instance')
        configs=[({'http3':True,'ip_mode':'ipv4'},root/'wolf'),({},root/'fox')]
        with patch.object(q,'config',side_effect=configs), \
             patch.object(q,'run'), \
             patch.object(q,'previous_portal_generation',return_value='a'*24), \
             patch.object(q,'removed',side_effect=RuntimeError('cleanup incomplete')) as removed, \
             patch.object(q,'cleanup_diagnostics') as diag,patch.object(q,'idle_all') as idle:
            with self.assertRaisesRegex(RuntimeError,'cleanup incomplete'):
                q.resume_network_cleanup(root,'cli','wolf','fox','a'*24)
            removed.assert_called_once_with('cli','wolf',seconds=90,portal_generation='a'*24)
            diag.assert_called_once_with('wolf','a'*24)
            idle.assert_not_called()

    def test_resume_network_main_skips_previous_network_checks_and_keeps_h3_result(self):
        import release_lifecycle
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'instance'
            for name in ('release-test','lw-rc-test'):
                p=root/'data/profiles'/name
                p.mkdir(parents=True)
                (p/'config.json').write_text('{}')
            artifact=Path(tmp)/'artifacts'/'candidate.tar.gz'
            artifact.parent.mkdir()
            artifact.with_suffix('.json').write_text(json.dumps({
                'source_commit':'c'*40,'artifact_sha256':'a'*64}))
            argv=['qualify_librewolf.py',str(root),'--artifact-dir',str(artifact.parent),
                  '--resume-installed','--resume-after-network','--recovered-generation','d'*24,
                  '--previous-http3','OTHER']
            def run(*args,**kwargs):
                return 'e'*64 if 'remote-info' in args else q.VERSION
            with patch.object(q.sys,'argv',argv), patch.object(q.sys.stdin,'isatty',return_value=True), \
                 patch.object(q.sys.stdout,'isatty',return_value=True), \
                 patch.dict(os.environ,XDG_SESSION_TYPE='wayland'), \
                 patch.object(release_lifecycle,'inspect',return_value={'version':q.VERSION}), \
                 patch.object(q,'sha',return_value='same'),patch.object(q,'pair',return_value=('a','b')), \
                 patch.object(q,'run',side_effect=run), \
                 patch.object(q,'resume_network_cleanup',return_value={}) as resume, \
                 patch.object(q,'storage_check') as storage, \
                 patch.object(q,'component_commit',return_value='e'*64), \
                 patch.object(q,'portal_proof') as proof,patch.object(q.live,'check') as live, \
                 patch.object(q.fault,'check_fault') as fault,patch.object(q,'confirm') as confirm, \
                 patch('build_release.build',return_value=artifact),patch('builtins.print') as output:
                q.main()
            resume.assert_called_once_with(root,root/'castom-firefox','lw-rc-test','release-test','d'*24)
            storage.assert_called_once_with(root,'lw-rc-test','lw-rc-copy')
            for method in (proof,live,fault,confirm): method.assert_not_called()
            evidence=json.loads(next(c.args[1] for c in output.call_args_list if c.args[0]=='EVIDENCE:'))
            self.assertEqual(evidence['browser_http3'],'not-confirmed')
            self.assertEqual(evidence['network_acceptance'],'operator-confirmed-before-resume')
            self.assertEqual(evidence['final_cleanup'],'verified-after-resume')
            self.assertEqual(evidence['librewolf_update_rollback'],'not-exercised: no different remote commit')

    def test_inventory_preserves_implicit_firefox_and_explicit_librewolf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ('profiles','archives','proxies','dns','config'):
                (root/'data'/name).mkdir(parents=True)
            for name,engine in [('fox','firefox'),('wolf','librewolf')]:
                base=root/'data/profiles'/name
                home=base/'home'/engine;home.mkdir(parents=True)
                (base/'config.json').write_text(json.dumps({} if engine=='firefox'
                                                            else {'browser':engine}))
                (base/'sing-box-dns.json').write_text('{}')
                (home/'user.js').write_text('prefs')
            before=q.inventory(root)
            self.assertEqual(len(before),6)
            (root/'data/profiles/wolf/home/librewolf/user.js').write_text('changed')
            self.assertNotEqual(before,q.inventory(root))

    def test_storage_helper_runs_as_desktop_user_and_is_syntactically_valid(self):
        with patch.object(q,'run') as run:
            q.storage_check(Path('/project'),'wolf','copy')
        args=run.call_args.args
        self.assertIn('-I',args)
        self.assertEqual(args[-2:],('wolf','copy'))
        compile(args[args.index('-c')+1],'<qualification-storage>','exec')

    def test_authorization_pair_rejects_unverified_digest(self):
        with patch.object(q.live,'read_json',return_value={'active_sha256':'invalid'}):
            with self.assertRaisesRegex(RuntimeError,'Invalid authorized'):
                q.pair('cli')


if __name__=='__main__':
    unittest.main(verbosity=2)
