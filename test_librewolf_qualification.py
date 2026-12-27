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
