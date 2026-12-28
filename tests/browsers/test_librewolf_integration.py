"""Focused 6.1 source integration; never installs or launches a live browser."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid()==0,'Desktop user required')
class LibreWolfIntegration(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='cf-librewolf-')
        self.addCleanup(tmp.cleanup)
        self.project=Path(tmp.name).resolve()/'project'
        fresh_layout.stage_project(self.project)
        self.core=self.project/'app/core'
        runtime=self.project/'test-runtime';runtime.mkdir(mode=0o700)
        # Same isolated guard fixture used by the existing profile suite.
        with (self.core/'update_guard.py').open('a') as stream:
            stream.write('\ndef runtime_directory(): return Path(os.environ["XDG_RUNTIME_DIR"])\n')
        self.env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',XDG_RUNTIME_DIR=str(runtime))

    def python(self,script):
        preamble="""
from pathlib import Path
from argparse import Namespace
import contextlib, json, os, sys
from unittest.mock import patch, Mock
project=Path.cwd().parents[1]
sys.path[:0]=[str(project/'app'/g) for g in ('core','ui','updates','storage','transfer')]
import backend, profile, manage
from browser_model import browser_from_config, start_fields, supports_browsers
from dns_settings import PRESETS
def args(name='wolf', **values):
    return Namespace(**dict(dict(name=name,timezone='UTC',locale='en_US.UTF-8',
        language='en-US',port=1105 if name=='wolf' else 1106,proxy='a'*32,
        dns=PRESETS['Cloudflare'],ip_mode='ipv4',browser='librewolf'),**values))
def create(**values):
    with patch.object(profile,'verify_browser_package'),patch.object(profile.subprocess,'check_output',return_value='en_US.utf8\\n'):
        profile.create(args(**values))
def rejects(fn, expected):
    try: fn()
    except ValueError as exc: assert expected in str(exc), exc
    else: raise AssertionError('Expected refusal: '+expected)
"""
        result=subprocess.run([sys.executable,'-B','-c',preamble+script],
            cwd=self.core,env=self.env,text=True,capture_output=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_profile_rejects_symlinked_xdg_ancestors_and_downloads(self):
        self.python("""
import shutil
create()
_,home=profile.load('wolf')
external=project/'external';external.mkdir()
for rel in ('.config','.cache','.local','Downloads'):
    path=home/rel
    shutil.rmtree(path)
    path.symlink_to(external,target_is_directory=True)
    rejects(lambda: profile.load('wolf'),'Unsafe profile directory')
    path.unlink();path.mkdir()
assert not list(external.iterdir())
""")

    def test_create_distinct_profiles_and_preserve_firefox_default(self):
        self.python("""
create()
create(name='fox',browser='firefox')
wolf,home=profile.load('wolf');fox,foxhome=profile.load('fox')
assert wolf['browser']=='librewolf' and 'browser' not in fox
assert (home/'librewolf/user.js').is_file() and not (home/'firefox').exists()
assert (foxhome/'firefox/user.js').is_file() and not (foxhome/'librewolf').exists()
assert backend.read_profile('wolf')['browser']=='librewolf'
assert backend.read_profile('fox')['browser']=='firefox'
assert 'privacy.resistFingerprinting' not in (home/'librewolf/user.js').read_text()
assert 'user_pref("privacy.resistFingerprinting", false);' in (foxhome/'firefox/user.js').read_text()
""")

    def test_launch_contract_policy_and_failure_before_publication(self):
        self.python("""
with patch.object(profile,'verify_browser_package',side_effect=ValueError('missing package')):
    rejects(lambda: profile.create(args()),'missing package')
assert not (profile.ROOT/'wolf').exists()
create(network_mode='tun',udp_mode='uot-v2',http3=True)
wolf,home=profile.load('wolf')
assert start_fields(wolf,{'browser_contract':1,'browsers':['firefox','librewolf']})=={'browser':'librewolf'}
rejects(lambda:start_fields(wolf,{}),'does not support')
assert start_fields({}, {})=={}
cmd=['/usr/bin/python3',profile.HERE/'profile.py','read','wolf']
with patch.dict(os.environ,CASTOM_NETWORK_MODE='tun',CASTOM_UDP_MODE='uot-v2',CASTOM_BROWSER='firefox'):
    result=backend.run(cmd)
    assert result.returncode!=0 and 'browser mismatch' in result.stderr
with patch.dict(os.environ,CASTOM_NETWORK_MODE='tun',CASTOM_UDP_MODE='uot-v2',CASTOM_BROWSER='librewolf'):
    assert backend.run(cmd).returncode==0
text=(home/'librewolf/user.js').read_text()
for expected in ('"network.trr.mode", 3','"network.proxy.type", 0',
                 '"media.peerconnection.enabled", false','"network.http.http3.enable", true'):
    assert expected in text
""")

    def test_edit_recovery_and_archive_keep_engine(self):
        self.python("""
create()
before,home=profile.load('wolf')
assert '"network.trr.mode", 5' in (home/'librewolf/user.js').read_text()
rejects(lambda:profile.browser_args(args(browser='firefox'),before),'immutable')
rejects(lambda:manage.replace_config(profile,home.parent,before,dict(before,browser='firefox')),'Cross-browser')
with patch.object(manage,'validate_target'),patch.object(manage,'idle'):
    manage.edit(profile,args(language='en-GB',browser=None))
    after,_=profile.load('wolf')
    assert after['browser']=='librewolf' and after['browser_language']=='en-GB'
    original=manage.atomic
    failed=[False]
    def fail_once(path,content,*a,**kw):
        if path==home/'librewolf/user.js' and not failed[0]:
            failed[0]=True
            raise OSError('injected')
        return original(path,content,*a,**kw)
    with patch.object(manage,'atomic',side_effect=fail_once):
        try: manage.replace_config(profile,home.parent,after,before)
        except OSError: pass
        else: raise AssertionError('expected edit failure')
    assert profile.load('wolf')[0]==after and failed[0]
    manage.archive(profile,'wolf')
    token=next(manage.ARCHIVE.iterdir()).name
    manage.restore(profile,token)
assert profile.load('wolf')[0]==after
assert not (home/'firefox').exists()
""")

    def test_clone_transfer_snapshot_and_desktop_identity(self):
        self.python("""
import backup, transfer, clone_profile, desktop_entries
create()
c,home=profile.load('wolf')
(home/'librewolf/cookies.sqlite').write_bytes(b'fixture')
assert backup.omit(backup.WIRE_PROFILES+'/wolf/home/librewolf/.parentlock',False,True)
assert backup.omit(backup.WIRE_PROFILES+'/wolf/home/librewolf/cache2/item',True,True)
assert not backup.omit(backup.WIRE_PROFILES+'/wolf/home/librewolf/cookies.sqlite',True,True)
assert 'Name=LibreWolf - wolf' in desktop_entries.entry(project,'wolf')
cat=Mock();cat.read.return_value={'a'*32:{'auth':False}}
with patch.object(backup,'offline',side_effect=lambda **kw:contextlib.nullcontext(backup.names(project))),patch.object(transfer,'Catalogue',return_value=cat),patch.object(transfer,'choose_port',side_effect=lambda m,c:c.update(gateway_port=1107)),patch.object(manage,'validate_target'):
    clone_profile.clone('wolf','copy')
assert (profile.ROOT/'copy/home/librewolf/cookies.sqlite').read_bytes()==b'fixture'
assert profile.load('copy')[0]['browser']=='librewolf'
entries={backup.WIRE_PROFILES+'/wolf/'+rel:{'type':'file'} for rel in manage.files_for(c)}
assert transfer.profiles({'entries':entries})==['wolf']
assert not (profile.ROOT/'copy/home/firefox').exists()
""")

    @unittest.skipUnless(Path('/usr/bin/gpg').is_file() and Path('/usr/bin/zstd').is_file(),
                         'Encrypted snapshot dependencies required')
    def test_encrypted_transfer_and_cross_browser_restore(self):
        self.python("""
import backup, transfer
from browser_model import browser_spec
create()
c,home=profile.load('wolf')
(home/'librewolf/cookies.sqlite').write_bytes(b'original')
archive=project.parent/'wolf.cfbackup'
password='test-password-only'
cat=Mock();cat.read.return_value={'a'*32:{'auth':False}}
with patch.object(backup,'offline',side_effect=lambda **kw:contextlib.nullcontext(backup.names(project))),patch.object(transfer,'Catalogue',return_value=cat),patch.object(transfer,'choose_port',side_effect=lambda m,c,p=None:c.update(gateway_port=1107)),patch.object(manage,'validate_target'):
    result=backup.create(archive,password,selected=['wolf'],archives=False,
        catalogues=False,settings=False,code=False,
        components={'librewolf':{'ref':browser_spec('librewolf').ref,'commit':'a'*64}})
    assert backup.read_snapshot(archive,password)==result
    transfer.import_profile(archive,password,'wolf','imported','a'*32)
    assert profile.load('imported')[0]['browser']=='librewolf'
    assert (profile.ROOT/'imported/home/librewolf/cookies.sqlite').read_bytes()==b'original'
    manage.archive(profile,'wolf')
    create(browser='firefox')
    rejects(lambda:backup.restore_profile(archive,password,'wolf','wolf'),'Cross-browser')
    assert browser_from_config(profile.load('wolf')[0]).key=='firefox'
""")

    def test_runtime_update_rejects_missing_mandatory_or_optional_browser(self):
        self.python("""
import updates as u
from browser_model import browser_spec
with patch.object(u,'command',return_value=browser_spec('librewolf').ref):
    rejects(u.installed_browsers,'Mandatory private Firefox ref')
with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=project),patch.object(u,'installed_browsers',side_effect=[['firefox','librewolf'],['firefox']]),patch.object(u,'browser_info',return_value={'runtime':'org.freedesktop.Platform/x86_64/26.08'}),patch.object(u,'command',return_value='updated'):
    rejects(lambda:u.flatpak_update('runtime'),'browser set changed')
with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=project),patch.object(u,'installed_browsers',side_effect=[['firefox','librewolf'],['firefox']]),patch.object(u,'browser_info'),patch.object(u.sys.stdin,'isatty',return_value=True),patch.object(u.sys.stdout,'isatty',return_value=True),patch.object(u.subprocess,'run',return_value=Mock(returncode=0)):
    rejects(lambda:u.flatpak_update('cleanup'),'browser set changed')
""")

    def test_update_and_rollback_are_scoped_to_selected_engine(self):
        self.python("""
import updates as u
from browser_model import browser_spec
def state(key,digest):
    return dict(ref=browser_spec(key).ref,commit=digest,runtime='org.freedesktop.Platform/x86_64/26.08',origin='flathub',installation='castom-firefox-private')
before=state('librewolf','a'*64);after=state('librewolf','b'*64)
stage=project/'state';stage.mkdir()
fox=stage/u.rollback_record('firefox');fox.write_bytes(b'unchanged')
with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=stage),patch.object(u,'browser_info',side_effect=[before,after]) as info,patch.object(u,'command',side_effect=['b'*64,'updated']) as command:
    assert u.flatpak_update('librewolf')=='updated'
    assert [x.args for x in info.call_args_list]==[('librewolf',),('librewolf',)]
    assert command.call_args.args[-1]==browser_spec('librewolf').ref
assert fox.read_bytes()==b'unchanged'
record=stage/u.rollback_record('librewolf')
assert json.loads(record.read_text())==before
with patch.object(u,'all_idle'),patch.object(u,'stage_dir',return_value=stage),patch.object(u,'browser_info',side_effect=[after,before]),patch.object(u,'command',return_value='rolled back') as command:
    assert u.flatpak_update('rollback',browser='librewolf')=='rolled back'
    assert command.call_args.args[-1]==before['ref']
    assert '--commit='+before['commit'] in command.call_args.args
with patch.object(u,'stage_dir',return_value=stage):
    rejects(lambda:u.read_browser_rollback('librewolf',state('firefox','b'*64)),'Invalid browser rollback')
with patch.object(u,'installed_browsers',return_value=['firefox','librewolf']),patch.object(u,'browser_info',side_effect=[state('firefox','a'*64),before]):
    assert u.runtime_refs()==['runtime/org.freedesktop.Platform/x86_64/26.08']
""")


if __name__=='__main__':
    unittest.main(verbosity=2)
