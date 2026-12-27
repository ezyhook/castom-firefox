#!/usr/bin/env python3
"""Offline profile maintenance; never run as root."""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from project_paths import ActivePaths, LEGACY_EDIT_MARKER, LEGACY_RECOVERY_BACKUPS
from rpc import call
from proxies import Catalogue
from browser_model import BROWSERS, browser_from_config, supports_browsers

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
LEGACY_BACKEND = PROJECT / 'v4'
ROOT = ActivePaths(PROJECT).directory('profiles')
ARCHIVE = ActivePaths(PROJECT).directory('archives')
PATHS = ActivePaths(PROJECT)
BACKUPS = PATHS.profile_config_backups
FILES = ('config.json', 'sing-box-dns.json', 'home/firefox/user.js')  # Legacy wire paths.


def files_for(config):
    spec=browser_from_config(config)
    return (*FILES[:2], 'home/'+spec.profile_directory+'/user.js')


def require_same_browser(old, new):
    require(browser_from_config(old)==browser_from_config(new),
            'Cross-browser profile replacement is not supported')

MARKER = PATHS.edit_marker_name
CREATE_LOCK = PATHS.creation_lock_name
ID = re.compile(r'([a-z][a-z0-9-]{0,19})--[0-9]{8}T[0-9]{6}--[0-9a-f]{12}')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patched():
    if not LEGACY_BACKEND.exists() and not (PROJECT / "v5.1").exists():
        return  # Fresh standalone installation: no legacy launcher.
    for name in ('start.sh', 'network.sh', 'profile.py'):
        require(digest(LEGACY_BACKEND / name) == digest(PROJECT / 'v5.1' / 'patch' / name),
                'Install v5.1 backend patch first: ' + name)


def model():
    spec = importlib.util.spec_from_file_location('cf_profile', HERE / 'profile.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.is_dir() and path.resolve() == path, 'Unsafe directory: ' + str(path))
    return path


def regular(path):
    require(path.is_file() and path.resolve() == path, 'Unsafe or missing file: ' + str(path))
    return path


def command(args):
    return subprocess.check_output(args, text=True, timeout=30)


@contextlib.contextmanager
def lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                'Unsafe profile lock: ' + str(path))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Busy lock: ' + str(path)) from None
        yield
    finally:
        os.close(fd)


def idle(name):
    call('idle', name=name)


@contextlib.contextmanager
def exclusive(name):
    runtime = Path(os.environ['XDG_RUNTIME_DIR'])
    require(runtime.is_absolute(), 'Invalid runtime directory')
    path = directory(runtime / ('castom-firefox4-' + name))
    with lock(path / 'session.lock'), lock(path / 'network.lock'):
        idle(name)
        yield


def identifier(name):
    return name + '--' + datetime.now().strftime('%Y%m%dT%H%M%S') + '--' + uuid.uuid4().hex[:12]


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, content, mode=0o600):
    require(path.parent.resolve() == path.parent and not path.is_symlink(), 'Unsafe destination: ' + str(path))
    fd, temp = tempfile.mkstemp(prefix='.profile-edit-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        syncdir(path.parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def encoded(data):
    return (json.dumps(data, indent=4) + '\n').encode()


def verified_files(m, path, name, expected_home=None):
    require(path.is_dir() and path.resolve() == path, 'Unsafe profile directory')
    require(not any(os.path.lexists(path / name) for name in ('.edit-pending', LEGACY_EDIT_MARKER)), 'Interrupted edit: recover first')
    c = m.validate(json.loads(regular(path / FILES[0]).read_text()), name)
    require(json.loads(regular(path / FILES[1]).read_text()) == m.gateway(c), 'Managed DNS config differs')
    require(regular(path / files_for(c)[2]).read_text() == m.preferences(c, ROOT / name / 'home' if expected_home is None else expected_home), 'Managed user.js differs')
    return c


def validate_target(m, c):
    m.validate(c, c['name'])
    m.check_port(c)
    require(not command(['ss', '-H', '-ltn', f"sport = :{c['gateway_port']}"]).strip(), 'Gateway port already listening')
    installed = command(['locale', '-a']).splitlines()
    require(m.normalized_locale(c['locale']) in {m.normalized_locale(x) for x in installed}, 'Requested locale missing on host')
    ping=call('ping')
    require(ping.get('version')=='5.5','Install v5.5 controller first')
    if browser_from_config(c).key!='firefox':
        require(supports_browsers(ping),'Controller does not support LibreWolf browser contract 1')
    if 'proxy_id' in c:
        item=Catalogue().read().get(c['proxy_id'])
        require(item is not None,'Proxy missing from catalogue')
        if m.net.udp_mode(c)!='off':
            require(item['kind']=='SOCKS5' and m.net.supports_udp(ping),
                    'UDP requires a compatible controller and a SOCKS5 UoT v2 proxy')
    # Runtime configuration is validated in the restricted gateway before launch.


def recover(path, name):
    marker = regular(path / MARKER)
    token = marker.read_text().strip()
    require(ID.fullmatch(token) and ID.fullmatch(token)[1] == name, 'Invalid recovery marker')
    backup = BACKUPS / token
    if PATHS.version == 1:
        for old_root in LEGACY_RECOVERY_BACKUPS:
            if backup.is_dir():
                break
            backup = PATHS.directory('backups') / old_root / token
    # The validated backup, not a possibly interrupted target edit, determines
    # the fixed browser-specific path. A different engine is never overwritten.
    saved=model().validate(json.loads(regular(backup / FILES[0]).read_text()),name)
    current=model().validate(json.loads(regular(path / FILES[0]).read_text()),name)
    require_same_browser(saved,current)
    for rel in files_for(saved):
        regular(backup / rel)
        regular(path / rel)
    for rel in files_for(saved):
        atomic(path / rel, regular(backup / rel).read_bytes())
    marker.unlink()
    syncdir(path)
    print('RECOVERED:', path)


def edit(m, args):
    path = ROOT / args.name
    old = verified_files(m, path, args.name)
    policy=m.policy_args(args)
    if not policy and 'dns' in old:
        policy={'dns':old['dns'],'ip_mode':old['ip_mode']}
    c = dict(name=args.name, timezone=args.timezone, locale=args.locale,
             browser_language=args.language, gateway_port=args.port, proxy_id=args.proxy, **policy, **m.audio_args(args, old),
             **m.mode_args(args, old, verify_idle=lambda: idle(args.name)), **m.browser_args(args,old))
    replace_config(m,path,old,c)

def replace_config(m,path,old,c):
    require_same_browser(old,c)
    validate_target(m,c)
    if c == old:
        print('No changes')
        return
    token = identifier(c['name'])
    backup = directory(BACKUPS / token)
    files=files_for(old)
    for rel in files:
        directory((backup / rel).parent)
        atomic(backup / rel, regular(path / rel).read_bytes())
    atomic(path / MARKER, (token + '\n').encode())
    try:
        for rel, content in zip(files, (encoded(c), encoded(m.gateway(c)), m.preferences(c, path / 'home').encode())):
            atomic(path / rel, content)
        (path / MARKER).unlink()
        syncdir(path)
    except BaseException:
        recover(path,c['name'])
        raise
    print('UPDATED:', path, '\nBACKUP:', backup)


def archive(m, name):
    path = ROOT / name
    verified_files(m, path, name)
    destination = directory(ARCHIVE) / identifier(name)
    require(not destination.exists(), 'Archive already exists')
    m.rename_no_replace(path, destination)
    syncdir(ROOT); syncdir(ARCHIVE)
    print('ARCHIVED:', destination)


def restore(m, token):
    match = ID.fullmatch(token)
    require(match, 'Invalid archive ID')
    name = m.name_check(match[1])
    source = ARCHIVE / token
    final = ROOT / name
    require(not final.exists() and not final.is_symlink(), 'Profile name already exists')
    c = verified_files(m, source, name)
    validate_target(m, c)
    m.rename_no_replace(source, final)
    syncdir(ROOT); syncdir(ARCHIVE)
    print('RESTORED:', final)


def main():
    os.umask(0o077)
    require(os.getuid() != 0, 'Run as normal user')
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest='action', required=True)
    for action in ('edit','create'):
        p = subs.add_parser(action)
        p.add_argument('name')
        for key in ('timezone','locale','language','proxy'):
            p.add_argument('--'+key, required=True)
        p.add_argument('--port',required=True,type=int)
        p.add_argument('--dns'); p.add_argument('--ip-mode',choices=('dual','ipv4'))
        p.add_argument('--audio', action=argparse.BooleanOptionalAction, default=None)
        if action=='create': p.add_argument('--browser', choices=tuple(BROWSERS))
        p.add_argument('--network-mode', choices=('socks','tun'))
        p.add_argument('--udp-mode', choices=('off','uot-v2'))
        p.add_argument('--http3', action=argparse.BooleanOptionalAction, default=None)
    legacy=subs.add_parser('legacy')
    legacy.add_argument('name')
    legacy.add_argument('--upstream',type=int,choices=(1096,1099),required=True)
    for action in ('archive', 'restore', 'recover','v54'):
        subs.add_parser(action).add_argument('name')
    args = parser.parse_args()
    patched()
    m = model()
    name = args.name
    if args.action == 'restore':
        match = ID.fullmatch(name)
        require(match, 'Invalid archive ID')
        name = match[1]
    m.name_check(name)
    directory(ROOT)
    with exclusive(name), Catalogue().locked():
        if args.action == 'create':
            c = dict(name=name,timezone=args.timezone,locale=args.locale,browser_language=args.language,gateway_port=args.port,proxy_id=args.proxy, **m.policy_args(args), **m.audio_args(args), **m.mode_args(args), **m.browser_args(args))
            validate_target(m,c)
            m.create(args)
            return
        with lock(ROOT / CREATE_LOCK):
            maintenance(m,args,name)

def maintenance(m,args,name):
    if args.action=='edit':
        edit(m,args)
    elif args.action=='archive':
        archive(m,name)
    elif args.action=='restore':
        restore(m,args.name)
    elif args.action=='v54':
        path=ROOT/name
        old=verified_files(m,path,name)
        require(browser_from_config(old).key=='firefox', 'LibreWolf cannot use a legacy profile')
        require(old.get('network_mode','socks') == 'socks', 'Select SOCKS explicitly before legacy conversion')
        c=dict(old)
        c.pop('dns',None); c.pop('ip_mode',None); c.pop('audio',None); c.pop('network_mode',None); c.pop('udp_mode',None); c.pop('http3',None)
        replace_config(m,path,old,c)
    elif args.action=='legacy':
        path=ROOT/name
        old=verified_files(m,path,name)
        require(browser_from_config(old).key=='firefox', 'LibreWolf cannot use a legacy profile')
        require(old.get('network_mode','socks') == 'socks', 'Select SOCKS explicitly before legacy conversion')
        c=dict(old)
        c.pop('proxy_id',None)
        c.pop('dns',None); c.pop('ip_mode',None); c.pop('audio',None); c.pop('network_mode',None); c.pop('udp_mode',None); c.pop('http3',None)
        c['upstream_port']=args.upstream
        replace_config(m,path,old,c)
    else:
        recover(m.profile_dir(name),name)


if __name__ == '__main__':
    try:
        from update_guard import guard
        with guard(project=PROJECT, expected_layout=PATHS.version):
            main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
