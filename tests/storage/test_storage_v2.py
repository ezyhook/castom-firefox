#!/usr/bin/env python3
"""Exercise actual layout-2 userspace in disposable projects; never enable a service."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import project_paths as p
import installer

HERE=Path(__file__).resolve().parents[2]


def marker(project):
    root=project/'data'
    for path in (root,root/'state',root/'state/install'):
        path.mkdir(mode=0o700,exist_ok=True)
    f=root/p.LAYOUT_MARKER
    f.write_bytes(p.LAYOUT_BYTES);f.chmod(0o600)
    return f


class Storage(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory(prefix='cf-layout2-');self.addCleanup(td.cleanup)
        self.root=Path(td.name);self.project=self.root/'chosen-project'
        self.project.mkdir(mode=0o700)

    def test_contract_copy_identical(self):
        self.assertEqual((HERE/'project_paths.py').read_bytes(),(HERE/'payload/app/core/project_paths.py').read_bytes())

    def test_uncommitted_data_does_not_switch(self):
        (self.project/'data').mkdir(mode=0o700)
        self.assertEqual(p.ActivePaths(self.project).directory('profiles'),self.project/'profiles-v4')

    def test_explicit_marker_and_all_paths(self):
        marker(self.project)
        paths=p.ActivePaths(self.project)
        self.assertEqual(paths.version,2)
        for name,relative in p.DIRECTORIES.items():
            self.assertEqual(paths.directory(name),self.project/'data'/relative)
        self.assertEqual(paths.setting('manager-state.json'),self.project/'data/config/manager-state.json')
        self.assertEqual(paths.creation_lock_name,'.create.lock')
        self.assertEqual(paths.edit_marker_name,'.edit-pending')
        self.assertEqual(paths.profile_config_backups,self.project/'data/backups/profile-configs')
        with self.assertRaisesRegex(ValueError,'trusted runtime'):paths.require_legacy_admin()

    def test_bad_marker_never_falls_back(self):
        f=marker(self.project);f.write_text('{}')
        with self.assertRaisesRegex(ValueError,'Invalid data layout marker'):p.ActivePaths(self.project)
        f.write_bytes(p.LAYOUT_BYTES);f.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'Invalid data layout marker'):p.ActivePaths(self.project)

    def test_mixed_roots_rejected(self):
        marker(self.project);(self.project/'profiles-v4').mkdir()
        with self.assertRaisesRegex(ValueError,'Mixed data layouts'):p.ActivePaths(self.project)

    def test_symlink_and_insecure_target_rejected(self):
        marker(self.project)
        other=self.root/'other';other.mkdir(mode=0o700)
        target=self.project/'data/profiles';target.symlink_to(other,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'Unsafe private data'):p.ActivePaths(self.project).directory('profiles')
        target.unlink();target.mkdir(mode=0o700);target.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'Unsafe private data'):p.ActivePaths(self.project).directory('profiles')

    def test_layout_marker_alone_cannot_authorize_rc4_installation(self):
        shutil.rmtree(self.project);installer.fresh(self.project)
        # A legacy source tree plus an invented layout marker is not a fresh RC4.
        self.assertEqual(p.layout_version(self.project),1)
        for old in p.LEGACY_DIRECTORIES.values():
            target=self.project/old
            if target.is_dir():target.rmdir()
        marker(self.project)
        with self.assertRaisesRegex(ValueError,'Invalid RC4 installation marker'):installer.inspect(self.project)

    def test_legacy_payload_is_matched_as_a_whole(self):
        shutil.rmtree(self.project);installer.fresh(self.project)
        old=dict(installer.rc2.M['payload']);old.pop('app/core/project_paths.py')
        file=self.project/'app/core/backend.py';previous=file.read_bytes();file.write_bytes(b'legacy fixture')
        old['app/core/backend.py']=installer.h.digest(b'legacy fixture')
        (self.project/'app/core/project_paths.py').unlink()
        with patch.dict(installer.rc2.M,legacy_payload=old):
            installer.inspect(self.project)
            file.write_bytes(previous)
            with self.assertRaisesRegex(ValueError,'mixed payload'):installer.inspect(self.project)

    def test_real_userspace_and_encrypted_snapshot(self):
        shutil.copytree(HERE/'payload',self.project,dirs_exist_ok=True)
        # The new userspace must work without any legacy executable bridges.
        for name in ('v5.5','v5.6'):
            shutil.rmtree(self.project/name)
        marker(self.project)
        for key in ('profiles','archives','proxies','dns','config','backups','flatpak','deletion-stage','update-stage','icons'):
            path=p.ProjectPaths(self.project).directory(key)
            path.mkdir(mode=0o700,parents=True,exist_ok=True)
        script=r'''
import argparse,contextlib,importlib.util,json,os,sys
from pathlib import Path
from unittest.mock import patch
project=Path(sys.argv[1]);data=project/'data';xdg=project.parent/'desktop-integration'
sys.path[:0]=[str(project/'app'/g) for g in ('ui','core','updates','storage','transfer')]
import backend,manage,profile,proxies,dns_catalog,desktop_entries as d,ui_state,cf_i18n,updates as u,update_ui_backend as ub,backup as b,transfer as t
assert backend.ROOT==manage.ROOT==profile.ROOT==data/'profiles'
assert manage.ARCHIVE==data/'archives' and manage.BACKUPS==data/'backups/profile-configs'
assert manage.CREATE_LOCK==profile.PATHS.creation_lock_name=='.create.lock'
assert manage.MARKER==profile.PATHS.edit_marker_name=='.edit-pending'
assert profile.PATHS.restore_prefix('restore')=='restore-'
assert proxies.ROOT==data/'proxies' and dns_catalog.ROOT==data/'dns'
assert ui_state.state_path()==data/'config/manager-state.json' and cf_i18n.state_path()==data/'config/language.json'
assert u.preferences_path()==data/'config/update-preferences.json' and u.stage_dir()==data/'state/updates'
assert b.backup_root()==data/'backups' and ub.backup_path().parent==data/'backups'
ui_state.save('demo');cf_i18n.save_choice('en');u.set_auto(False)
assert ui_state.load()=='demo' and cf_i18n.load_choice()=='en' and not u.auto_enabled()
ident='a'*32;catalogue=proxies.Catalogue();catalogue.write({ident:dict(name='Demo',kind='SOCKS5',host='127.0.0.1',port=1096,auth=False,secret_id=None)})
args=argparse.Namespace(name='demo',timezone='Europe/Warsaw',locale='en_US.UTF-8',language='en-US',port=1105,proxy=ident)
with patch.object(profile.subprocess,'check_output',return_value='en_US.utf8\n'):profile.create(args)
c,home=profile.load('demo');assert home==data/'profiles/demo/home'
assert (data/'profiles/.create.lock').is_file()
assert not (data/'profiles/.v4-create.lock').exists()
assert str(home/'Downloads') in (home/'firefox/user.js').read_text()
assert catalogue.assigned(ident)==[('profiles-v4','demo')]
assert backend.archives()==[] and d.profile_names(project)==['demo'] and ub.profiles()==['demo']
assert d.sync(project,xdg)==1
assert (data/'icons'/ (d.APP+'.png')).is_file() and (data/'icons'/(d.ICONS[1]+'.png')).is_file()
assert not (xdg/'castom-firefox').exists()
manager=(xdg/'applications'/(d.APP+'.desktop')).read_text();entry=(xdg/'applications'/(d.entry_id(project,'demo')+'.desktop')).read_text()
assert 'Icon='+str(data/'icons'/(d.APP+'.png')) in manager
assert 'Icon='+str(data/'icons'/(d.entry_icon(project,'demo')+'.png')) in entry
assert d.entry_icon(project,'demo')=='io.github.castomfirefox.Profile.Firefox'
assert 'Exec=/usr/bin/python3 '+str(project/'app/ui/desktop_action.py')+' start demo' in entry
assert all(str(project/'app/ui/desktop_action.py')+' '+verb+' demo' in entry for verb in ('downloads','edit','status','stop'))
assert 'v5.6/' not in manager+entry and 'v562' not in manager+entry
import installer as staged_installer
with patch.dict(os.environ,{'XDG_DATA_HOME':str(xdg)}):
    assert staged_installer.verify_desktop(project)==1
# Test private-store environment without running Flatpak or touching the host store.
spec=importlib.util.spec_from_file_location('cf_fp',project/'app/core/private-flatpak.py');fp=importlib.util.module_from_spec(spec);spec.loader.exec_module(fp)
store,env=fp.store_env();assert store==data/'flatpak' and env['FLATPAK_USER_DIR']==str(store)
import subprocess
assert subprocess.check_output(['/usr/bin/python3','-I','-B',str(project/'app/core/private-flatpak.py'),'store-path'],text=True).strip()==str(store)
# Real encrypted snapshot; same wire roots, distinct on-disk layout metadata.
(home/'firefox/cookies.sqlite').write_bytes(b'preserved browser data')
(home/'Downloads/document.txt').write_text('download')
backup=data/'backups/profile.cfbackup';password='synthetic-layout-password-123'
with patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(project))):
    result=b.create(backup,password,components=None,code=False)
assert result['format']==b.FORMAT_V2 and result['layout']==2
assert b.read_snapshot(backup,password)==result and 'profiles-v4/demo/home/firefox/cookies.sqlite' in result['entries']
extracted=project.parent/'extracted';b.extract(backup,password,extracted)
assert t.source_config(profile,extracted/'profiles-v4/demo','demo',result)==c
# Read a legacy-layout snapshot configuration, then restore managed preferences to data/.
legacy=project.parent/'legacy-extract'
import shutil
shutil.copytree(extracted/'profiles-v4/demo',legacy)
oldmeta={'format':b.FORMAT,'project':str(project)}
(legacy/'home/firefox/user.js').write_text(profile.preferences(c,project/'profiles-v4/demo/home'))
assert t.source_config(profile,legacy,'demo',oldmeta)==c
assert b.restore_managed(profile,legacy,'demo',oldmeta)==c
assert (legacy/'home/firefox/user.js').read_text()==profile.preferences(c,home)
assert (legacy/'home/firefox/cookies.sqlite').read_bytes()==b'preserved browser data'
assert (legacy/'home/Downloads/document.txt').read_text()=='download'
# Archive stays discoverable and keeps proxy references; restoration retains browser data.
manage.archive(profile,'demo');token=next(manage.ARCHIVE.iterdir()).name
assert backend.archives()==[token] and d.profile_names(project)==[]
assert catalogue.assigned(ident)==[('archives-v4','demo')]
with patch.object(manage,'validate_target'):manage.restore(profile,token)
assert (home/'firefox/cookies.sqlite').read_bytes()==b'preserved browser data'
# Actual edit and simulated failed edit use a neutral journal and recover the same files.
profile_dir=home.parent;changed={**c,'browser_language':'en-GB'}
with patch.object(manage,'validate_target'):
    manage.replace_config(profile,profile_dir,c,changed)
assert profile.load('demo')[0]==changed
assert list((data/'backups/profile-configs').iterdir())
real_atomic=manage.atomic; failed=[False]
def fail_once(path,content,*args,**kwargs):
    if path==profile_dir/'sing-box-dns.json' and not failed[0]:
        failed[0]=True
        assert (profile_dir/'.edit-pending').is_file()
        raise OSError('simulated edit failure')
    return real_atomic(path,content,*args,**kwargs)
with patch.object(manage,'validate_target'),patch.object(manage,'atomic',side_effect=fail_once):
    try:manage.replace_config(profile,profile_dir,changed,c)
    except OSError as exc:assert 'simulated edit failure' in str(exc)
    else:raise AssertionError('failure swallowed')
assert failed[0] and profile.load('demo')[0]==changed
assert not (profile_dir/'.edit-pending').exists()
assert not (profile_dir/'.v51-edit-pending').exists()
# Restore and rollback an actual encrypted snapshot; preserve current browser bytes.
(home/'firefox/cookies.sqlite').write_bytes(b'current browser data')
with patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(project))),patch.object(manage,'validate_target'):
    restored=b.restore_profile(backup,password,'demo','demo')
    previous=Path(restored.split('PREVIOUS PROFILE: ')[1])
    assert previous.parent.name=='profiles' and previous.parent.parent.name.startswith('restore-')
    assert (previous/'home/firefox/cookies.sqlite').read_bytes()==b'current browser data'
    assert (home/'firefox/cookies.sqlite').read_bytes()==b'preserved browser data'
    b.rollback_profile(previous.parent.parent.name,'demo','demo')
assert (home/'firefox/cookies.sqlite').read_bytes()==b'current browser data'
assert profile.load('demo')[0]==changed
# Catalogue restoration uses semantic directory names, not old snapshot roots.
with patch.object(b,'offline',side_effect=lambda **kw:contextlib.nullcontext(b.names(project))):
    b.restore_catalogues(backup,password,'MERGE')
merged=next((data/'backups').glob('catalog-*'))
assert (merged/'proxies/catalog.json').is_file() and not (merged/'proxy-catalog').exists()
# No old root is recreated, including the legacy update stage.
for old in ('profiles-v4','archives-v4','proxy-catalog','dns-catalog','backups','deleted-v4','v5.7/stage'):
    assert not (project/old).exists(),old
with patch.object(u,'controller',return_value={'version':'5.5','updates':'5.7'}):
    try:u.prepare()
    except ValueError as exc:assert 'protected runtime controller' in str(exc)
    else:raise AssertionError('unsafe legacy update allowed')
# A layout-2 candidate is saved under its content hash, never in the old stage.
import hashlib
blob=bytearray(100);blob[:6]=b'\x7fELF\x02\x01';blob[18:20]=b'\x3e\x00';blob=bytes(blob);digest=hashlib.sha256(blob).hexdigest()
controller={'version':'5.5','uid':os.getuid(),'updates':'runtime','storage_layout':2,'active_sha256':'a'*64,'previous_sha256':None}
with patch.object(u,'controller',return_value=controller),patch.object(u,'all_idle'),patch.object(u,'latest',return_value={'version':'1.14.9','url':'https://example.invalid','size':1,'sha256':'b'*64}),patch.object(u,'release_archive',return_value=b'fixture'),patch.object(u,'extract_binary',return_value=blob),patch.object(u,'sb_version',side_effect=['1.14.8','1.14.9']),patch.object(u,'validate_baseline',return_value=12) as baseline,patch.object(u,'validate_configs',return_value=(1,[])):
    log=u.prepare()
    baseline.assert_called_once()
    assert json.loads((u.stage_dir()/'manifest.json').read_text())['checked_baseline']==12
    assert (data/'bin'/digest).read_bytes()==blob and not (u.stage_dir()/'sing-box').exists()
    assert '/var/cache/castom-firefoxd/trusted/controller/admin.py stage '+digest in log
    with patch.object(ub.os,'access',return_value=True),patch.object(ub.subprocess,'run') as command:
        command.return_value.returncode=0
        ub.admin('activate',digest)
        assert command.call_args.args[0]==['/usr/bin/pkexec','--disable-internal-agent','/var/cache/castom-firefoxd/trusted/controller/admin.py','activate',digest]
# Exercise the GUI orchestration and verify the resulting on-disk hashes.
fake=project.parent/'fake-runtime';active=fake/'trusted/bin/sing-box';active.parent.mkdir(parents=True)
old=b'old executable fixture';active.write_bytes(old)
previous=active.with_name('sing-box.previous');candidate=fake/'sing-box.candidate'
assert not previous.exists()
def root_action(action,*args):
    if action=='stage':
        assert args==(digest,);candidate.write_bytes((data/'bin'/digest).read_bytes())
    elif action in ('activate','activate-uot'):
        assert args==(digest,);previous.write_bytes(active.read_bytes());active.write_bytes(candidate.read_bytes());candidate.unlink()
    elif action=='rollback':
        assert not args;current=active.read_bytes();active.write_bytes(previous.read_bytes());previous.write_bytes(current)
    else:raise AssertionError(action)
legacy_trial='PASS: protected candidate gateway; all six BPF filters; EXTERNAL_IP=192.0.2.42'
runtime_trial='PASS: protected candidate SOCKS and TUN; all required BPF filters; EXTERNAL_IP=192.0.2.42'
assert ub.trial_confirmed(legacy_trial,1) and not ub.trial_confirmed(runtime_trial,1)
for invalid in (legacy_trial, 'ERROR: '+runtime_trial, runtime_trial.replace('192.0.2.42','unavailable')):
    assert not ub.trial_confirmed(invalid,2)
with patch.object(u,'RUNTIME',fake),patch.object(u,'controller',return_value=controller),patch.object(u,'all_idle'),patch.object(u,'sb_version',return_value='1.14.8'),patch.object(u,'prepare',return_value=log),patch.object(u,'trial',return_value=runtime_trial+'\nTo activate:\nsudo ...') as trial,patch.object(ub,'guard',return_value=contextlib.nullcontext()),patch.object(ub,'admin',side_effect=root_action) as admin:
    try:ub.singbox_update('demo','1.14.9')
    except ValueError as exc:assert 'Automatic test does not accept a profile' in str(exc)
    else:raise AssertionError('Layout 2 accepted manual profile selection')
    admin.assert_not_called()
    trial.assert_not_called()
    ub.singbox_update(None,'1.14.9')
    trial.assert_called_once_with(None)
    assert active.read_bytes()==blob and previous.read_bytes()==old and not candidate.exists()
    ub.singbox_rollback()
    assert active.read_bytes()==old and previous.read_bytes()==blob
    assert [x.args for x in admin.call_args_list]==[('stage',digest),('activate',digest),('rollback',)]
    with patch.object(u,'udp_trial_proxies',return_value={'a'*32}):
        admin.reset_mock()
        try:ub.singbox_update(None,'1.14.9')
        except ValueError:pass
        else:raise AssertionError('TCP-only proof accepted for UDP activation')
        admin.assert_called_once_with('stage',digest)
        assert active.read_bytes()==old
        admin.reset_mock()
        trial.return_value=u.UOT_TRIAL_PREFIX+'192.0.2.42\nTo activate:\nsudo ...'
        ub.singbox_update(None,'1.14.9')
        assert active.read_bytes()==blob and previous.read_bytes()==old
        ub.singbox_rollback()
        assert active.read_bytes()==old and previous.read_bytes()==blob
        assert [x.args for x in admin.call_args_list]==[('stage',digest),('activate-uot',digest),('rollback',)]
assert u.publish_content(blob,digest)==data/'bin'/digest
(data/'bin'/digest).write_bytes(b'tampered')
try:u.publish_content(blob,digest)
except ValueError:pass
else:raise AssertionError('overwrote content-addressed file')
print('PASS: layout 2 real userspace, launcher paths, encrypted snapshot and legacy preference restoration')
'''
        # No real profiles, systemd, keyring or network are accessed.
        env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','XDG_CONFIG_HOME':str(self.root/'legacy-config'),'XDG_DATA_HOME':str(self.root/'legacy-data')}
        result=subprocess.run([sys.executable,'-B','-c',script,str(self.project)],env=env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode,0,result.stdout+'\n'+result.stderr)
        self.assertIn('PASS: layout 2 real userspace',result.stdout)


if __name__=='__main__':unittest.main(verbosity=2)
