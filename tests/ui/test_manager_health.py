"""Exercise local profile reads and action gating without a graphical session."""
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

import manager_shell as shell
import profile_dashboard as dashboard
import backend
import proxies
import rpc
import ui_state
from project_paths import DIRECTORIES, LAYOUT_BYTES, LAYOUT_MARKER


def gtk_modules():
    # Only import/application construction is simulated; no widget/render claim.
    class Application:
        def __init__(self, **kwargs):pass
        def run(self, args):return 0
    gi=types.ModuleType('gi')
    gi.require_version=lambda *args:None
    repo=types.ModuleType('gi.repository')
    repo.Gtk=types.SimpleNamespace(Application=Application)
    repo.Gio=types.SimpleNamespace(ApplicationFlags=types.SimpleNamespace(HANDLES_COMMAND_LINE=1))
    repo.GLib=types.SimpleNamespace(SOURCE_REMOVE=False,SOURCE_CONTINUE=True)
    gi.repository=repo
    return {'gi':gi,'gi.repository':repo}


class ManagerHealth(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project=Path(tmp.name).resolve()
        runtime=self.project/'runtime';runtime.mkdir(mode=0o700)
        self.core=self.project/'app/core'
        shutil.copytree(backend.HERE,self.core,ignore=shutil.ignore_patterns('__pycache__','test*'))
        data=self.project/'data'
        for rel in DIRECTORIES.values():(data/rel).mkdir(parents=True,mode=0o700,exist_ok=True)
        for path in (data,*data.rglob('*')):
            if path.is_dir():path.chmod(0o700)
        marker=data/LAYOUT_MARKER
        marker.write_bytes(LAYOUT_BYTES);marker.chmod(0o600)
        self.catalogue=proxies.Catalogue(data/'proxies')
        self.catalogue.write({'a'*32:dict(name='Fixture',kind='SOCKS5',
            host='127.0.0.1',port=1080,auth=False,secret_id=None)})
        self.files=[]
        for name,port in [('alpha',1105),('beta',1106)]:
            folder=data/'profiles'/name
            (folder/'home/firefox').mkdir(parents=True,mode=0o700)
            config=dict(name=name,timezone='UTC',locale='en_US.UTF-8',
                        browser_language='en-US',gateway_port=port,proxy_id='a'*32)
            for file,value in [('config.json',config),('sing-box-dns.json',
                               {'managed':'v5.4 runtime gateway','proxy_id':'a'*32})]:
                path=folder/file
                path.write_text(json.dumps(value));path.chmod(0o600)
                self.files.append(path)
        self.before={path:path.read_bytes() for path in self.files}
        original_run=backend.run
        def profile_run(args,timeout=12):
            if Path(args[1])==self.core/'profile.py':
                # The CI host has no systemd user runtime. Retain the real guard
                # and CLI, changing only the location of their temporary lock.
                code='''import sys,runpy
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[2]).parent))
import update_guard
runtime=Path(sys.argv[1])
update_guard.runtime_directory=lambda:runtime
sys.argv=sys.argv[2:]
runpy.run_path(sys.argv[0],run_name='__main__')
'''
                args=[args[0],'-B','-c',code,str(runtime),*args[1:]]
            return original_run(args,timeout=timeout)
        for mock in [patch.object(backend,'PROJECT',self.project),
                     patch.object(backend,'HERE',self.core),
                     patch.object(backend,'ROOT',data/'profiles'),
                     patch.object(backend,'run',side_effect=profile_run),
                     patch.object(proxies,'Catalogue',return_value=self.catalogue),
                     patch.dict(os.environ,{'XDG_RUNTIME_DIR':str(self.project/'runtime'),
                                            'PYTHONDONTWRITEBYTECODE':'1'})]:
            mock.start();self.addCleanup(mock.stop)

    def test_outage_keeps_real_local_profiles_and_recovers(self):
        with patch.object(shell,'read_json',side_effect=ValueError('fixture connection refused')) as call:
            error,profiles,errors=dashboard.manager_snapshot(backend)
        self.assertIn('connection refused',error)
        self.assertEqual(errors,[])
        self.assertEqual([p['name'] for p in profiles],['alpha','beta'])
        self.assertTrue(all(p['network']=='unknown' and p['session']=='unknown' for p in profiles))
        call.assert_called_once_with(backend,'ping')
        idle=dict(services={k:'inactive' for k in dashboard.PARTS},
                  browser_present=False,managed=False,pids=[])
        with patch.object(shell,'read_json',side_effect=[{'version':'5.5'},idle,idle]):
            error,profiles,errors=dashboard.manager_snapshot(backend)
        self.assertEqual((error,errors),('',[]))
        self.assertTrue(all(dashboard.state(p)=='closed' for p in profiles))
        self.assertEqual({path:path.read_bytes() for path in self.files},self.before)

    def test_diagnostics_remain_local_during_outage(self):
        with patch.object(shell,'read_json',side_effect=ValueError('fixture outage')) as call:
            text=shell.report(backend)
        self.assertIn('=== alpha ===',text);self.assertIn('=== beta ===',text)
        self.assertIn('fixture outage',text)
        call.assert_called_once_with(backend,'ping')
        self.assertEqual({path:path.read_bytes() for path in self.files},self.before)

    def test_bad_catalogue_is_reported_without_refresh_exception(self):
        path=self.catalogue.root/'catalog.json'
        path.write_text('broken JSON')
        with patch.object(shell,'read_json',return_value={'version':'5.5'}):
            error,profiles,errors=dashboard.manager_snapshot(backend)
            self.assertEqual((error,profiles),('',[]));self.assertTrue(errors)
            self.catalogue.write({})
            error,profiles,errors=dashboard.manager_snapshot(backend)
        self.assertEqual((error,errors),('',[]))
        self.assertEqual(len(profiles),2)

    def test_startup_has_no_controller_or_catalogue_mutation(self):
        manager=Path(shell.__file__).with_name('manager.py')
        with patch.dict(sys.modules,gtk_modules()), \
             patch.object(ui_state,'load',return_value=None), \
             patch.object(os,'getuid',return_value=1000),patch.object(os,'umask'), \
             patch.object(rpc,'call',side_effect=AssertionError('startup RPC')) as call, \
             patch.object(self.catalogue,'seed',side_effect=AssertionError('startup seed')) as seed:
            with self.assertRaises(SystemExit) as result:
                runpy.run_path(str(manager),run_name='__main__')
        self.assertEqual(result.exception.code,0)
        call.assert_not_called();seed.assert_not_called()

    def test_controller_actions_are_blocked_and_retry_ui_recovers(self):
        spec=importlib.util.spec_from_file_location('health_manager',Path(shell.__file__).with_name('manager.py'))
        manager=importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules,gtk_modules()),patch.object(ui_state,'load',return_value=None):
            spec.loader.exec_module(manager)
            app=manager.Manager()
        app.controller_error='fixture outage'
        app.message=Mock();app.work=Mock();app.modal=Mock()
        for operation,args in [(app.launch,('start','alpha')),(app.launch,('stop','alpha')),
                               (app.maintenance,('archive','alpha')),(app.clone_dialog,('alpha',)),
                               (app.confirm_delete,('alpha',)),(app.profile_dialog,(None,))]:
            operation(*args)
        app.work.assert_not_called();app.modal.assert_not_called()
        app.controller_banner=Mock();app.controller_message=Mock();app.controller_retry=Mock()
        app.panel_hosts={key:Mock() for key in ('updates','backups')}
        shell.controller_notice(app)
        app.controller_retry.set_sensitive.assert_called_with(True)
        for panel in app.panel_hosts.values():panel.set_sensitive.assert_called_with(False)
        app.controller_error=''
        shell.controller_notice(app)
        self.assertTrue(app.require_controller())
        app.controller_banner.set_visible.assert_called_with(False)
        for panel in app.panel_hosts.values():panel.set_sensitive.assert_called_with(True)

    def test_create_without_proxy_opens_empty_catalogue(self):
        spec=importlib.util.spec_from_file_location('health_manager',Path(shell.__file__).with_name('manager.py'))
        manager=importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules,gtk_modules()),patch.object(ui_state,'load',return_value=None):
            spec.loader.exec_module(manager)
            app=manager.Manager()
        app.controller_error='';app.stack=Mock();app.message=Mock();app.modal=Mock()
        self.catalogue.write({})
        app.profile_dialog(None)
        app.stack.set_visible_child_name.assert_called_once_with('proxies')
        app.modal.assert_not_called()
        self.assertEqual(self.catalogue.read(),{})


if __name__=='__main__':unittest.main()
