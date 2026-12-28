"""Network Tunnel artwork and local launcher synchronization regressions."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import fresh_layout
import installer

HERE=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(HERE/'payload/app/ui'))
sys.path.insert(0,str(HERE/'payload/app/core'))
import desktop_entries as desktop
import ui_resources as resources
from desktop_identity import legacy_profile_app_id, profile_app_id


class NetworkTunnelIcons(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='cf-icons-')
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        self.project=self.root/'instance'
        self.xdg=self.root/'xdg'
        fresh_layout.stage_project(self.project)
        self.data=self.project/'data'
        for name,cfg in (('firefox',{}),('wolf',{'browser':'librewolf'}),
                         ('unknown',{'browser':'unsupported'})):
            path=self.data/'profiles'/name
            path.mkdir(mode=0o700)
            (path/'config.json').write_text(json.dumps(cfg))
        self.enterContext(patch.dict(os.environ,{'XDG_DATA_HOME':str(self.xdg)}))

    def previous_manager(self):
        rel='app/ui/icons/'+desktop.APP+'.png'
        with tarfile.open(HERE/'tests/fixtures/release-6.1-icon-predecessor.tar.xz','r:xz') as archive:
            old=archive.extractfile(rel).read()
        self.assertEqual(hashlib.sha256(old).hexdigest(),desktop.PREVIOUS_MANAGER_PNG)
        return old

    def test_distinct_engine_icons_and_flatpak_qualified_entry_ids(self):
        self.assertEqual(desktop.sync(self.project,self.xdg),3)
        apps=self.xdg/'applications'
        for name,icon,ident in (
                ('firefox',resources.BROWSER_ICONS['firefox'],
                 'org.mozilla.firefox.io.github.castomfirefox.Profile-firefox'),
                ('wolf',resources.BROWSER_ICONS['librewolf'],
                 'io.gitlab.librewolf-community.io.github.castomfirefox.Profile-wolf'),
                ('unknown',resources.PROFILE_ICON,'io.github.castomfirefox.Profile-unknown')):
            text=(apps/(ident+'.desktop')).read_text()
            self.assertIn('Icon='+str(self.data/'icons'/(icon+'.png')),text)
            self.assertIn('Exec='+desktop.command(self.project,'start',name),text)
            self.assertIn('Actions=Downloads;Settings;Diagnostics;StopNetwork;',text)
            self.assertIn('StartupWMClass='+ident+'\n',text)
            self.assertEqual(desktop.entry_id(self.project,name),ident)
            if name != 'unknown':
                self.assertFalse((apps/(desktop.PREFIX+name+'.desktop')).exists())
            self.assertEqual(desktop.entry_icon(self.project,name),icon)
        for icon in resources.ICONS:
            self.assertEqual((self.data/'icons'/(icon+'.png')).read_bytes(),
                             resources.icon_file(icon).read_bytes())
        self.assertEqual(installer.verify_desktop(self.project),3)
        desktop.sync(self.project,self.xdg)
        desktop.uninstall(self.project,self.xdg)
        self.assertFalse((apps/(desktop.APP+'.desktop')).exists())
        self.assertEqual(list(desktop.profile_entry_paths(apps)),[])
        self.assertTrue((self.data/'icons'/(desktop.APP+'.png')).exists())
        self.assertEqual(json.loads((self.data/'profiles/wolf/config.json').read_text()),{'browser':'librewolf'})

    def test_migrate_only_owned_old_launchers_and_verify_cleanup(self):
        apps=self.xdg/'applications'
        apps.mkdir(parents=True)
        old=[]
        for name in ('firefox','wolf'):
            path=apps/(legacy_profile_app_id(name)+'.desktop')
            path.write_text(desktop.entry(self.project,name,self.xdg).replace(
                desktop.entry_id(self.project,name),legacy_profile_app_id(name)))
            old.append(path)
        # A foreign file under either naming family must survive cleanup.
        foreign=[apps/(legacy_profile_app_id('other')+'.desktop'),
                 apps/(profile_app_id('other','librewolf')+'.desktop')]
        for path in foreign:
            path.write_text('[Desktop Entry]\nName=Other\n')
        configurations={p:p.read_bytes() for p in (self.data/'profiles').glob('*/config.json')}
        self.assertEqual(desktop.sync(self.project,self.xdg),3)
        self.assertTrue(all(not p.exists() for p in old))
        self.assertTrue(all(p.exists() for p in foreign))
        self.assertEqual(installer.verify_desktop(self.project),3)
        # A stale owned entry, even under a different engine prefix, is invalid.
        stale=apps/(profile_app_id('firefox','librewolf')+'.desktop')
        stale.write_text(desktop.entry(self.project,'firefox',self.xdg))
        with self.assertRaisesRegex(ValueError,'Owned desktop entry remains'):
            installer.verify_desktop(self.project)
        desktop.sync(self.project,self.xdg)
        self.assertFalse(stale.exists())
        desktop.uninstall(self.project,self.xdg)
        installer.verify_no_desktop(self.project)
        self.assertTrue(all(p.read_text()=='[Desktop Entry]\nName=Other\n' for p in foreign))
        self.assertEqual({p:p.read_bytes() for p in configurations},configurations)

    def test_foreign_canonical_entry_blocks_migration_before_removal(self):
        apps=self.xdg/'applications'
        apps.mkdir(parents=True)
        old=apps/(legacy_profile_app_id('firefox')+'.desktop')
        old.write_text(desktop.entry(self.project,'firefox',self.xdg))
        conflict=apps/(profile_app_id('firefox','firefox')+'.desktop')
        conflict.write_text('foreign')
        with self.assertRaisesRegex(ValueError,'Refusing unrelated file'):
            desktop.sync(self.project,self.xdg)
        self.assertTrue(old.exists())
        self.assertEqual(conflict.read_text(),'foreign')
        self.assertFalse((apps/(desktop.APP+'.desktop')).exists())
        import fresh_activate
        with self.assertRaises(subprocess.CalledProcessError):
            fresh_activate.desktop_preflight(self.project)

    def test_exact_old_manager_is_replaced_but_unknown_icon_is_not(self):
        path=self.data/'icons'/(desktop.APP+'.png')
        old=self.previous_manager()
        path.write_bytes(old)
        desktop.sync(self.project,self.xdg)
        self.assertEqual(path.read_bytes(),resources.icon_file(desktop.APP).read_bytes())
        path.write_bytes(b'custom icon')
        with self.assertRaisesRegex(ValueError,'Refusing unrelated icon'):
            desktop.sync(self.project,self.xdg)
        self.assertEqual(path.read_bytes(),b'custom icon')

    def test_preflight_refuses_foreign_engine_icon_before_updating_manager(self):
        manager=self.data/'icons'/(desktop.APP+'.png')
        old=self.previous_manager()
        manager.write_bytes(old)
        destination=self.data/'icons'/(resources.BROWSER_ICONS['librewolf']+'.png')
        outside=self.root/'foreign'
        outside.write_bytes(b'foreign')
        destination.symlink_to(outside)
        with self.assertRaisesRegex(ValueError,'Refusing unrelated icon'):
            desktop.sync(self.project,self.xdg)
        self.assertEqual(manager.read_bytes(),old)
        self.assertEqual(outside.read_bytes(),b'foreign')
        self.assertTrue(destination.is_symlink())
        self.assertFalse((self.xdg/'applications'/(desktop.APP+'.desktop')).exists())

    def test_image_selection_does_not_depend_on_network_state(self):
        for config in ({}, {'browser':'firefox','managed':False},{'browser':'firefox','bpf':'verified'}):
            self.assertEqual(resources.browser_icon(config),resources.BROWSER_ICONS['firefox'])
        self.assertEqual(resources.browser_icon({'browser':'librewolf'}),resources.BROWSER_ICONS['librewolf'])
        self.assertEqual(resources.browser_icon({'browser':'../../bad'}),resources.PROFILE_ICON)
        with self.assertRaises(ValueError):
            resources.icon_file('../../bad')

    def test_packaged_artwork_has_png_and_symbolic_svg(self):
        for key in (resources.MANAGER_ICON,*resources.BROWSER_ICONS.values()):
            png=resources.icon_file(key).read_bytes()
            self.assertEqual(png[:8],b'\x89PNG\r\n\x1a\n')
            self.assertEqual(struct.unpack('>II',png[16:24]),(128,128))
            self.assertEqual(png[25],6)  # RGBA color type
            for suffix in ('.svg','-symbolic.svg'):
                svg=(resources.ICON_DIR/(key+suffix)).read_text()
                self.assertTrue(ET.fromstring(svg).tag.endswith('svg'))
                self.assertNotIn('<image',svg)
                self.assertNotIn('<script',svg)

    def test_image_widget_uses_requested_size_not_theme_icon_size(self):
        from unittest.mock import Mock, call, patch, sentinel
        gtk=Mock()
        widget=gtk.Picture.return_value
        with patch.object(resources,'scaled_texture',return_value=sentinel.texture) as decode:
            picture=resources.image(gtk,resources.MANAGER_ICON,resources.ROW_ICON_SIZE)
            self.assertIs(picture,widget)
            gtk.Picture.assert_called_once_with(halign=gtk.Align.CENTER,valign=gtk.Align.CENTER)
            gtk.Image.assert_not_called()
            widget.set_can_shrink.assert_called_once_with(False)
            resources.set_image(widget,resources.MANAGER_ICON,40)
            decode.assert_called_once_with(str(resources.icon_file(resources.MANAGER_ICON)),40)
            widget.set_paintable.assert_called_once_with(sentinel.texture)
            widget.set_size_request.assert_called_once_with(40,40)
            resources.set_image(widget,resources.BROWSER_ICONS['librewolf'],40)
            resources.set_image(widget,resources.BROWSER_ICONS['librewolf'],48)
            self.assertEqual(widget.set_size_request.call_args_list,
                             [call(40,40),call(40,40),call(48,48)])
            self.assertEqual(decode.call_count,3)
        self.assertEqual(resources.SELECTOR_ICON_SIZE,32)
        self.assertEqual(resources.ABOUT_ICON_SIZE,80)
        self.assertEqual(resources.COMPONENT_ICON_SIZE,32)

    def test_desktop_window_identity_matches_validated_launcher(self):
        helper=HERE/'payload/app/core/desktop_identity.py'
        for browser,prefix in (('firefox','org.mozilla.firefox.'),
                               ('librewolf','io.gitlab.librewolf-community.')):
            for name in ('firefox','wolf','qa-764ca6cd-udp','a'+'0'*19):
                result=subprocess.run([sys.executable,'-I','-B',str(helper),name,browser],
                                      capture_output=True,text=True,check=True)
                self.assertEqual(result.stdout.strip(),prefix+legacy_profile_app_id(name))
                self.assertEqual(result.stdout.strip(),profile_app_id(name,browser))
        for name,browser in [*( (n,'firefox') for n in
                               ('test','../bad','x;id','bad\nName=Injected','UPPER','a'*21)),
                             ('demo','unsupported'),('demo','../bad')]:
            with self.assertRaises(ValueError):
                profile_app_id(name,browser)
            result=subprocess.run([sys.executable,'-I','-B',str(helper),name,browser],
                                  capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(result.stdout,'')
        launcher=(HERE/'payload/app/core/launch-netns.sh').read_text()
        self.assertIn('desktop_identity.py" "$PROFILE_NAME" "$BROWSER")"',launcher)
        self.assertIn('--env=PROBE_WINDOW_APP_ID="$WINDOW_APP_ID"',launcher)
        self.assertIn('export MOZ_APP_REMOTINGNAME="$PROBE_WINDOW_APP_ID"',launcher)
        self.assertIn('--name="$PROBE_WINDOW_APP_ID"',launcher)
        self.assertIn('--no-remote',launcher)
        self.assertIn('--new-instance',launcher)
        self.assertIn('--profile "$BROWSER_PROFILE"',launcher)
        self.assertIn('--nosocket=session-bus',launcher)
        self.assertNotEqual(profile_app_id('same','firefox'),profile_app_id('same','librewolf'))
        self.assertIn('echo "WINDOW_APP_ID=$WINDOW_APP_ID"',launcher)


if __name__=='__main__':
    unittest.main(verbosity=2)
