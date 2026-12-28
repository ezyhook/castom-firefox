import configparser
import os
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch
import desktop_entries as d
import desktop_action as a

# Legacy maintenance must not install the new layout-2 engine icons.
LEGACY_ICONS=(d.APP,d.PROFILE_ICON)

class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.project=self.root/'castom_firefox'; self.project.mkdir()
        self.data=self.root/'data'; self.apps=self.data/'applications'
        self.icon_dir=d.HERE/'icons'
    def profile(self,name):
        p=self.project/'profiles-v4'/name;p.mkdir(parents=True,exist_ok=True);(p/'config.json').write_text('{}');return p
    def sync(self): return d.sync(self.project,self.data,self.icon_dir)
    def path(self,name): return self.apps/(d.PREFIX+name+'.desktop')
    def test_create_and_actions(self):
        self.profile('us');self.assertEqual(self.sync(),1)
        self.assertTrue(d.installed(self.project,self.data))
        p=configparser.ConfigParser(interpolation=None);p.optionxform=str;p.read(self.path('us'))
        self.assertEqual(p['Desktop Entry']['Terminal'],'false')
        self.assertEqual(p['Desktop Entry']['Exec'],d.command(self.project,'start','us'))
        self.assertEqual(p['Desktop Entry']['Icon'],str(d.icon_path(self.data,d.PROFILE_ICON,self.project)))
        for action,verb in [('Downloads','downloads'),('Settings','edit'),('Diagnostics','status'),('StopNetwork','stop')]:
            self.assertEqual(p['Desktop Action '+action]['Exec'],d.command(self.project,verb,'us'))
    def test_archive_restore_and_foreign(self):
        profile=self.profile('us');self.profile('demo');self.sync()
        foreign=self.apps/(d.PREFIX+'other.desktop');foreign.write_text('[Desktop Entry]\nName=Other\n')
        archived=self.project/'archived';profile.rename(archived);self.assertEqual(self.sync(),1)
        self.assertFalse(self.path('us').exists());self.assertTrue(foreign.exists())
        archived.rename(profile);self.assertEqual(self.sync(),2);self.assertTrue(self.path('us').exists())
    def test_refuse_overwrite(self):
        self.profile('us');self.apps.mkdir(parents=True);foreign=self.path('us');foreign.write_text('other')
        with self.assertRaisesRegex(ValueError,'unrelated'):self.sync()
        self.assertEqual(foreign.read_text(),'other');self.assertFalse((self.apps/(d.APP+'.desktop')).exists())
    def test_refuse_symlink(self):
        self.profile('us');self.apps.mkdir(parents=True);target=self.root/'target';target.write_text('unchanged');self.path('us').symlink_to(target)
        with self.assertRaisesRegex(ValueError,'unsafe'):self.sync()
        self.assertEqual(target.read_text(),'unchanged')
    def test_uninstall(self):
        self.profile('us');self.sync();other=self.apps/'other.desktop';other.write_text('leave me')
        d.uninstall(self.project,self.data,self.icon_dir)
        self.assertFalse(self.path('us').exists());self.assertFalse(d.installed(self.project,self.data));self.assertTrue(other.exists())
        self.assertFalse((self.data/'icons/hicolor/scalable/apps'/(d.APP+'.svg')).exists())
    def test_icon_assets(self):
        self.sync()
        self.assertEqual(d.icons_for(self.project),LEGACY_ICONS)
        for icon in LEGACY_ICONS:
            path=self.data/'icons/hicolor/scalable/apps'/(icon+'.svg');root=ET.parse(path).getroot()
            self.assertTrue(root.tag.endswith('svg'));self.assertEqual(root.get('viewBox'),'0 0 128 128')
            self.assertEqual(path.stat().st_mode & 0o777,0o644)
        for icon in set(d.ICONS)-set(LEGACY_ICONS):
            self.assertFalse((self.data/'icons/hicolor/scalable/apps'/(icon+'.svg')).exists())
            self.assertFalse(d.legacy_png_path(self.data,icon).exists())
            self.assertFalse(d.icon_path(self.data,icon,self.project).exists())
    def test_absolute_png_icons(self):
        self.profile('us');self.sync()
        for filename,icon in [(d.APP+'.desktop',d.APP),(d.PREFIX+'us.desktop',d.ICONS[1])]:
            conf=configparser.ConfigParser(interpolation=None);conf.optionxform=str;conf.read(self.apps/filename)
            path=Path(conf['Desktop Entry']['Icon'])
            self.assertTrue(path.is_absolute());self.assertEqual(path,d.icon_path(self.data,icon))
            self.assertTrue(path.read_bytes().startswith(b'\x89PNG\r\n\x1a\n'))
        d.uninstall(self.project,self.data,self.icon_dir)
        self.assertFalse(d.icon_path(self.data,d.APP).exists())
    def test_png_conflict(self):
        p=d.icon_path(self.data,d.APP);p.parent.mkdir(parents=True);p.write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'unrelated icon'):self.sync()
        self.assertEqual(p.read_bytes(),b'foreign')
        self.assertFalse((self.apps/(d.APP+'.desktop')).exists())
    def test_force_refresh(self):
        self.profile('us'); self.sync()
        p=self.path('us'); old=p.stat().st_ino
        self.sync(); self.assertEqual(p.stat().st_ino,old)
        d.sync(self.project,self.data,self.icon_dir,force_refresh=True)
        self.assertNotEqual(p.stat().st_ino,old)
    def test_new_path_and_legacy_icons(self):
        self.sync()
        for icon in LEGACY_ICONS:
            self.assertEqual(d.icon_path(self.data,icon).parent,self.data/'castom-firefox/desktop-icons')
            self.assertEqual(d.icon_path(self.data,icon).read_bytes(),d.legacy_png_path(self.data,icon).read_bytes())
        d.uninstall(self.project,self.data,self.icon_dir)
        for icon in LEGACY_ICONS: self.assertFalse(d.legacy_png_path(self.data,icon).exists())
    def test_bad_profile_and_path(self):
        for name in ['test','../x','foo;id','UPPER']:
            with self.assertRaises(ValueError):d.entry(self.project,name)
        with self.assertRaises(ValueError):d.command(self.root/'a b','manager')
        with self.assertRaises(ValueError):a.route('start','../x')
    def test_wayland_env(self):
        env={'XDG_RUNTIME_DIR':'/run/user/1000','WAYLAND_DISPLAY':'wayland-1','XDG_SESSION_TYPE':'','XDG_CURRENT_DESKTOP':'Hyprland'}
        with patch.object(Path,'is_socket',return_value=True):
            self.assertEqual(a.wayland_environment(env,1000)['XDG_SESSION_TYPE'],'wayland')
        with patch.object(Path,'is_socket',return_value=False):
            with self.assertRaises(ValueError):a.wayland_environment(env,1000)
        with self.assertRaises(ValueError):a.wayland_environment(dict(env,WAYLAND_DISPLAY='../bus'),1000)
    def test_routing(self):
        self.assertEqual(a.route('start','us')[-2:],['start','us'])
        self.assertEqual(a.route('status','us')[-2:],['us','status'])
        self.assertIsNone(a.route('downloads','us'))
        with self.assertRaises(ValueError):a.route('shell','us')
    def test_manager_child_does_not_write_bytecode(self):
        with patch.object(a.os,'getuid',return_value=1000), \
             patch.object(a,'wayland_environment',return_value={}), \
             patch.object(a.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as run:
            self.assertEqual(a.main(['manager']),0)
        self.assertEqual(run.call_args.kwargs['env']['PYTHONDONTWRITEBYTECODE'],'1')

if __name__=='__main__':unittest.main()
