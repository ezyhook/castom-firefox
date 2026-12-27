"""Non-privileged tests of the candidate qualification evidence boundaries."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from experiments.release import qualify_librewolf as q


class Qualification(unittest.TestCase):
    def test_status_requires_engine_identity_and_startup_proof(self):
        result = {'managed':True,'browser_present':True,'browser':'librewolf',
                  'browser_verified_at_start':True,'bpf':' '.join(q.live.HOOKS),
                  'network_mode':'socks','services':dict.fromkeys(
                      ('dns','relay-host','relay-netns','browser'),'active')}
        with patch.object(q.live,'read_json',return_value=result):
            self.assertEqual(q.status('cli','wolf',{},'librewolf'),result)
            with self.assertRaisesRegex(RuntimeError,'startup proof'):
                q.status('cli','wolf',{},'firefox')
            result['browser_verified_at_start']=False
            with self.assertRaisesRegex(RuntimeError,'startup proof'):
                q.status('cli','wolf',{},'librewolf')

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
