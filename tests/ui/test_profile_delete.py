import contextlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import profile_delete as d

# Use the shipped backend for real lock and profile validation logic; mock
# only the RPC to the real system daemon and the catalogue lock.
BACKEND = Path(__file__).resolve().parent/'standalone/v5.5'
sys.path.insert(0,str(BACKEND))
import manage as m

class DeleteTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.project=Path(tmp.name).resolve();self.root=self.project/'profiles-v4';self.root.mkdir()
        self.archive=self.project/'archives-v4';self.archive.mkdir()
        self.runtime=self.project/'runtime';self.runtime.mkdir()
        self.model=m.model()
        for key,value in dict(PROJECT=self.project,ROOT=self.root,ARCHIVE=self.archive).items():
            p=patch.object(m,key,value);p.start();self.addCleanup(p.stop)
        p=patch.dict('os.environ',{'XDG_RUNTIME_DIR':str(self.runtime)});p.start();self.addCleanup(p.stop)
        p=patch.object(m,'idle');self.idle=p.start();self.addCleanup(p.stop)
        p=patch.object(m,'Catalogue');catalogue=p.start();catalogue.return_value.locked.side_effect=contextlib.nullcontext;self.addCleanup(p.stop)
        p=patch.object(m,'model',return_value=self.model);p.start();self.addCleanup(p.stop)
        self.path=self.make('demo')
    def make(self,name):
        p=self.root/name;home=p/'home';(home/'firefox').mkdir(parents=True);(home/'Downloads').mkdir()
        c=dict(name=name,timezone='Europe/Warsaw',locale='en_US.UTF-8',browser_language='en-US',gateway_port=1104,proxy_id='a'*32)
        (p/'config.json').write_bytes(m.encoded(c));(p/'sing-box-dns.json').write_bytes(m.encoded(self.model.gateway(c)))
        (home/'firefox/user.js').write_text(self.model.preferences(c,home));(home/'Downloads/file').write_text('data')
        return p
    def test_delete_and_preserve_neighbor(self):
        other=self.make('other');outside=self.project/'outside';outside.write_text('preserve')
        (self.path/'home/link').symlink_to(outside)
        d.delete(m,'delete','demo','demo')
        self.assertFalse(self.path.exists());self.assertTrue(other.exists());self.assertEqual(outside.read_text(),'preserve')
        self.assertEqual(list((self.project/'deleted-v4').iterdir()),[]);self.idle.assert_called_once_with('demo')
    def test_confirmation_and_names(self):
        for token,confirmation in [('demo','wrong'),('../demo','../demo'),('test','test')]:
            with self.assertRaises(ValueError):d.delete(m,'delete',token,confirmation)
        self.assertTrue(self.path.exists());self.idle.assert_not_called()
    def test_active(self):
        self.idle.side_effect=ValueError('active')
        with self.assertRaisesRegex(ValueError,'active'):d.delete(m,'delete','demo','demo')
        self.assertTrue(self.path.exists())
    def test_session_lock(self):
        runtime=self.runtime/'castom-firefox4-demo';runtime.mkdir()
        with m.lock(runtime/'session.lock'):
            with self.assertRaisesRegex(ValueError,'Busy lock'):d.delete(m,'delete','demo','demo')
        self.assertTrue(self.path.exists());self.idle.assert_not_called()
    def test_mount_refusal(self):
        with patch.object(d,'mountpoints',return_value=[self.path/'home/Downloads']):
            with self.assertRaisesRegex(ValueError,'Mounted filesystem'):d.delete(m,'delete','demo','demo')
        self.assertTrue(self.path.exists())
    def test_profile_symlink(self):
        outside=self.project/'outside';self.path.rename(outside);self.path.symlink_to(outside,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'Unsafe'):d.delete(m,'delete','demo','demo')
        self.assertTrue(outside.exists())
    def test_archive_delete(self):
        token=m.identifier('demo');target=self.archive/token;self.path.rename(target)
        d.delete(m,'delete-archive',token,token)
        self.assertFalse(target.exists());self.idle.assert_called_once_with('demo')
    def test_interrupted_deletion_reports_staging(self):
        with patch.object(shutil,'rmtree',side_effect=OSError('failure')):
            with self.assertRaisesRegex(RuntimeError,'deleted-v4'):d.delete(m,'delete','demo','demo')
        remaining=list((self.project/'deleted-v4').iterdir());self.assertEqual(len(remaining),1)
        self.assertTrue((remaining[0]/'home/Downloads/file').exists());self.assertFalse(self.path.exists())

if __name__=='__main__':unittest.main()
