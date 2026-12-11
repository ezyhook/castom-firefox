#!/usr/bin/env python3
import json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import migrate as m

class Migration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.project=self.root/'project';shutil.copytree(m.HERE/'fixtures/rc1',self.project)
        self.old={r:(self.project/r).read_bytes() for r in m.M['old']}
    def state(self):return m.inspect(self.project)[0]
    def test_package(self):m.verify_package();self.assertEqual(len(m.M['old']),61)
    def test_upgrade_rollback_repeat(self):
        self.assertEqual(self.state(),'rc1');m.change(self.project,'upgrade');self.assertEqual(self.state(),'rc2');m.change(self.project,'upgrade')
        m.change(self.project,'rollback');self.assertEqual(self.state(),'rc1');m.change(self.project,'rollback');m.change(self.project,'upgrade');self.assertEqual(self.state(),'rc2')
    def test_original_code_preserved(self):
        m.change(self.project,'upgrade')
        for r,old in self.old.items():
            if r not in m.SWITCH:self.assertEqual((self.project/r).read_bytes(),old)
        m.change(self.project,'rollback')
        for r,old in self.old.items():self.assertEqual((self.project/r).read_bytes(),old)
    def test_data_untouched(self):
        for rel in ('profiles-v4/us/home/firefox/cookies.sqlite','archives-v4/x/config.json','proxy-catalog/catalog.json','dns-catalog/catalog.json','v5.7/stage/manifest.json','backups/old.cfbackup'):
            p=self.project/rel;p.parent.mkdir(parents=True,mode=0o700,exist_ok=True);p.write_bytes(b'preserve')
        m.change(self.project,'upgrade');m.change(self.project,'rollback')
        for rel in ('profiles-v4/us/home/firefox/cookies.sqlite','archives-v4/x/config.json','proxy-catalog/catalog.json','dns-catalog/catalog.json','v5.7/stage/manifest.json','backups/old.cfbackup'):self.assertEqual((self.project/rel).read_bytes(),b'preserve')
    def test_conflict(self):
        p=self.project/'app';p.mkdir();(p/'foreign').write_text('keep')
        with self.assertRaises(ValueError):m.change(self.project,'upgrade')
        self.assertEqual((p/'foreign').read_text(),'keep');self.assertEqual((self.project/'VERSION').read_bytes(),self.old['VERSION'])
    def test_unknown_edit_refused(self):
        p=self.project/'v5.6/appearance.py';p.write_text('local edit')
        with self.assertRaises(ValueError):m.change(self.project,'upgrade')
        self.assertEqual(p.read_text(),'local edit');self.assertFalse((self.project/'app').exists())
    def test_symlink_refused(self):
        (self.project/'app').symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):m.change(self.project,'upgrade')
        self.assertTrue((self.project/'app').is_symlink())
    def test_write_failure(self):
        original=m.h.write
        def fail(p,x):
            if p==self.project/'castom-firefox' and x[0]==(m.HERE/'payload/castom-firefox').read_bytes():raise OSError('simulated failure')
            original(p,x)
        with patch.object(m.h,'write',side_effect=fail),self.assertRaises(OSError):m.change(self.project,'upgrade')
        self.assertEqual(self.state(),'rc1');m.change(self.project,'upgrade');self.assertEqual(self.state(),'rc2')
    def test_partial_rollback(self):
        m.stage_tree(self.project,'app');rel=m.SWITCH[0];(self.project/rel).write_bytes((m.HERE/'payload'/rel).read_bytes())
        self.assertEqual(self.state(),'partial');m.change(self.project,'rollback');self.assertEqual(self.state(),'rc1')
    def test_modified_tree_rollback(self):
        m.change(self.project,'upgrade');p=self.project/'app/core/backend.py';p.write_text('local damaged code')
        with self.assertRaises(ValueError):m.inspect(self.project)
        m.change(self.project,'rollback');self.assertEqual((self.project/'VERSION').read_bytes(),self.old['VERSION']);self.assertEqual(p.read_text(),'local damaged code')
    def test_idle_guards(self):
        with patch.object(m.h,'active_units',return_value='busy'),self.assertRaises(ValueError):m.idle(self.project)
        with patch.object(m.h,'active_units',return_value=''),patch.object(m,'manager_pids',return_value=['123']),self.assertRaises(ValueError):m.idle(self.project)
    def test_modes_all_umasks(self):
        for mask in (0,2,0o22,0o77):
            previous=os.umask(mask)
            try:
                m.change(self.project,'upgrade');self.assertEqual((self.project/'app').stat().st_mode&0o777,0o700);m.change(self.project,'rollback')
            finally:os.umask(previous)
        for p in (self.project/'backups').rglob('*'):
            if p.is_dir():self.assertEqual(p.stat().st_mode&0o777,0o700)
    def test_real_cli_and_paths(self):
        m.change(self.project,'upgrade');p=self.project
        self.assertEqual(subprocess.check_output([p/'castom-firefox','version'],text=True).strip(),'6.0-rc2')
        script='''import sys,pathlib,os
p=pathlib.Path(sys.argv[1]);sys.path[:0]=[str(p/'app'/g) for g in ('ui','core','updates','storage','transfer')]
import backend,manage,proxies,dns_catalog,manager_shell,appearance,desktop_action,desktop_entries,updates,backup,transfer
assert backend.PROJECT==manage.PROJECT==updates.PROJECT==backup.PROJECT==transfer.PROJECT==p
assert proxies.ROOT==p/'proxy-catalog' and dns_catalog.ROOT==p/'dns-catalog'
assert manage.model().ROOT==p/'profiles-v4'
assert manager_shell.APP_VERSION=='6.0-rc2'
assert appearance.ICONS['transfer']=='object-flip-horizontal-symbolic'
assert desktop_action.route('manager')[1]==str(p/'app/ui/manager.py')
assert desktop_action.route('start','us')[1]==str(p/'app/core/client.py')
assert str(p/'app/ui/desktop_action.py') in desktop_entries.command(p,'manager')
assert updates.stage_dir()==p/'v5.7/stage'
assert updates.PRIVATE_FLATPAK==p/'app/core/private-flatpak.py'
assert 'app' in backup.SOURCE and 'system' in backup.SOURCE
assert all((p/x).is_file() for x in manager_shell.TOOLS.values())
assert all((p/v/(module+'.py')).is_file() for v,module in manager_shell.PANEL_MODULES.values())
'''
        subprocess.run([sys.executable,'-B','-c',script,str(p)],check=True)
    def test_bridge_routes(self):
        m.change(self.project,'upgrade');p=self.project
        target=p/'app/core/launch-netns.sh';target.write_text('#!/bin/bash\nprintf "%s" "$1"\n');self.assertEqual(subprocess.check_output(['/usr/bin/bash',p/'v5.5/launch-netns.sh','us'],text=True),'us')
        target=p/'app/ui/desktop_action.py';target.write_text('import sys;print(" ".join(sys.argv[1:]))\n');self.assertEqual(subprocess.check_output([sys.executable,'-B',p/'v5.6/desktop_action.py','start','us'],text=True).strip(),'start us')
    def test_launcher_security_unchanged(self):
        p=m.HERE/'payload/app/core/launch-netns.sh';old=(m.HERE/'original/v5.5/launch-netns.sh').read_text();self.assertEqual(p.read_text().replace('CORE_DIR','V4_DIR').replace('export PYTHONDONTWRITEBYTECODE=1\n','').replace('PRIVATE_STORE="$(/usr/bin/python3 -I "$V4_DIR/private-flatpak.py" store-path)"','PRIVATE_STORE="$HOME/.local/share/castom-firefox/flatpak"'),old)

if __name__=='__main__':unittest.main(verbosity=2)
