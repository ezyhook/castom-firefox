#!/usr/bin/env python3
import argparse
import ctypes
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from project_paths import ActivePaths, LEGACY_EDIT_MARKER
from zoneinfo import ZoneInfo
from dns_settings import settings
import network_mode as net
from browser_model import BROWSERS, DEFAULT_BROWSER, browser_from_config, browser_spec

HERE = Path(__file__).resolve().parent
PATHS = ActivePaths(HERE.parent.parent)
ROOT = PATHS.directory('profiles')
LEGACY = HERE.parent.parent / 'profiles'
TEMPLATE = HERE / 'dns-template.json'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def name_check(name):
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,19}', name), 'Invalid profile name (a-z, 0-9, hyphen; max 20)')
    require(name != 'test', 'test is reserved for the existing v2 launcher')
    return name


def normalized_locale(value):
    return re.sub(r'[-.]', '', value.lower())


def validate(c, name):
    base={'name','timezone','locale','browser_language','gateway_port'}
    require(type(c) is dict and set(c)-{'audio','network_mode','udp_mode','http3','browser'} in (base|{'upstream_port'},base|{'proxy_id'},base|{'proxy_id','dns','ip_mode'}), 'Unexpected config fields')
    browser_from_config(c)
    if 'browser' in c:
        require(PATHS.version == 2 and 'proxy_id' in c,
                'Explicit browser requires a layout-2 catalogue profile')
    require(type(c.get('audio', False)) is bool, 'Invalid audio permission')
    net.http3_enabled(c)
    if any(key in c for key in ('network_mode','udp_mode','http3')):
        require(PATHS.version == 2 and 'proxy_id' in c,
                'Explicit network mode requires a layout-2 catalogue profile')
    settings(c)
    require(c['name'] == name_check(name), 'Profile name mismatch')
    require(isinstance(c['timezone'], str) and re.fullmatch(r'[A-Za-z0-9_+/-]+', c['timezone']), 'Invalid timezone')
    ZoneInfo(c['timezone'])
    require(isinstance(c['locale'], str) and re.fullmatch(r'[a-z]{2,3}_[A-Z]{2}\.UTF-8', c['locale']), 'Expected locale like en_GB.UTF-8')
    require(isinstance(c['browser_language'], str) and re.fullmatch(r'[a-z]{2,3}(?:-[A-Z]{2})?', c['browser_language']), 'Invalid browser language')
    require(type(c['gateway_port']) is int and 1101 <= c['gateway_port'] <= 1199, 'Gateway port must be 1101..1199 (1100 reserved for v2)')
    if 'proxy_id' in c:
        require(isinstance(c['proxy_id'],str) and re.fullmatch(r'[0-9a-f]{32}', c['proxy_id']), 'Invalid proxy ID')
    else:
        require(type(c['upstream_port']) is int and c['upstream_port'] in (1096,1099), 'Invalid legacy upstream')
    return c


def read_json(p):
    return json.loads(p.read_text(encoding='utf-8'))


def write_json(p, value):
    p.write_text(json.dumps(value, indent=4) + '\n', encoding='utf-8')
    p.chmod(0o600)


def gateway(c):
    if 'proxy_id' in c:
        value={'managed': 'v5.4 runtime gateway', 'proxy_id': c['proxy_id']}
        if 'dns' in c:
            value.update(dns=c['dns'],ip_mode=c['ip_mode'])
        return value
    value = read_json(TEMPLATE)
    value['inbounds'][0]['listen_port'] = c['gateway_port']
    value['outbounds'][0]['server_port'] = c['upstream_port']
    return value


def check_port(c):
    for p in [*ROOT.glob('*/config.json')]:
        if p.parent == ROOT / c['name']:
            continue
        other = read_json(p)
        require(other.get('gateway_port') != c['gateway_port'], f'Gateway port already assigned to {p.parent.name}')


def profile_dir(name):
    p = ROOT / name_check(name)
    require(p.is_dir() and not p.is_symlink(), f'Profile missing or symlink: {name}')
    return p


def load(name):
    p = profile_dir(name)
    require(not any(os.path.lexists(p / name) for name in ('.edit-pending', LEGACY_EDIT_MARKER)),
            'Interrupted edit: run app/core/manage.py recover NAME')
    c = validate(read_json(p / 'config.json'), name)
    check_port(c)
    require(read_json(p / 'sing-box-dns.json') == gateway(c), 'DNS configuration differs from managed template')
    home = p / 'home'
    require(home.is_dir() and home.resolve() == home, 'Profile HOME missing or symlink')
    directory = home / browser_from_config(c).profile_directory
    require(directory.is_dir() and directory.resolve() == directory,
            'Browser profile missing or symlink')
    # Every explicitly bound HOME/XDG directory must stay in this profile.
    # Check ancestors as well: a missing leaf below a symlink is unsafe too.
    # Older profiles may not have all optional directories until first launch.
    for rel in ('.config', '.cache', '.local', '.local/share', '.local/state',
                'Downloads', '.mozilla', '.librewolf'):
        path = home / rel
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and not info.st_mode & 0o022 and path.resolve() == path,
                    'Unsafe profile directory: ' + rel)
    for path in (home, directory):
        info = path.lstat()
        require(info.st_uid == os.getuid() and not info.st_mode & 0o022,
                'Unsafe profile HOME or browser directory')
    return c, home


def preferences(c, home):
    lang = c['browser_language']
    prefs = {
        'intl.accept_languages': lang + (',' + lang.split('-')[0] if '-' in lang else ''),
        'intl.locale.requested': lang,
        'privacy.resistFingerprinting': False,
        'network.proxy.type': 1,
        'network.proxy.socks': '127.0.0.1',
        'network.proxy.socks_port': 1080,
        'network.proxy.socks_version': 5,
        'network.proxy.socks_remote_dns': True,
        'network.proxy.socks5_remote_dns': True,
        'network.proxy.no_proxies_on': '',
        'network.proxy.http': '',
        'network.proxy.ssl': '',
        'network.trr.mode': 5,
        'network.dns.disablePrefetch': True,
        'network.prefetch-next': False,
        'network.http.speculative-parallel-limit': 0,
        'network.http.http3.enable': net.http3_enabled(c),
        'network.offline-mirrors-connectivity': False,
        'network.manage-offline-status': False,
        'media.peerconnection.enabled': False,
        'browser.shell.checkDefaultBrowser': False,
        'browser.startup.page': 0,
        'browser.startup.homepage': 'about:blank',
        'browser.aboutwelcome.enabled': False,
        'browser.download.folderList': 2,
        'browser.download.dir': str(home / 'Downloads'),
        'browser.download.useDownloadDir': True,
        'datareporting.healthreport.uploadEnabled': False,
        'toolkit.telemetry.enabled': False,
    }
    if browser_from_config(c).key != DEFAULT_BROWSER:
        # Keep native LibreWolf defaults for fingerprinting, session/cookie
        # retention, first-run behavior, search and other privacy settings.
        for key in ('privacy.resistFingerprinting', 'intl.accept_languages',
                    'browser.startup.page', 'browser.startup.homepage',
                    'browser.aboutwelcome.enabled'):
            prefs.pop(key)
        prefs['doh-rollout.enabled'] = False
        # Explicit reset even for a newly created SOCKS profile; LibreWolf's
        # packaged DoH defaults must not override the managed resolver.
        prefs.update(net.network_preferences(c))
    # Keep byte-identical user.js for legacy profiles (including old backups).
    # Explicit modes always emit the complete switch-reset overlay.
    if 'network_mode' in c:
        prefs.update(net.network_preferences(c))
    return '// Managed by castom_firefox v4. Do not edit directly.\n' + ''.join(
        f'user_pref({json.dumps(k)}, {json.dumps(v)});\n' for k,v in prefs.items())


def browser_args(args, old=None):
    requested = getattr(args, 'browser', None)
    if old is not None:
        previous = browser_from_config(old)
        require(requested is None or browser_spec(requested) == previous,
                'Browser type is immutable; create a new profile')
        return {'browser': old['browser']} if 'browser' in old else {}
    spec = browser_spec(DEFAULT_BROWSER if requested is None else requested)
    return {'browser': spec.key} if spec.key != DEFAULT_BROWSER else {}


def verify_browser_package(c):
    spec = browser_from_config(c)
    if spec.key != DEFAULT_BROWSER:
        subprocess.run(['/usr/bin/python3', '-I', HERE/'private-flatpak.py',
                        'verify-browser', spec.key], check=True, timeout=30)


def policy_args(args):
    dns=getattr(args,'dns',None)
    mode=getattr(args,'ip_mode',None)
    if dns is None and mode is None: return {}
    if dns is None or mode is None: raise ValueError('Specify both DNS and IP mode')
    value=json.loads(dns) if isinstance(dns,str) else dns
    settings({'dns':value,'ip_mode':mode})
    return {'dns':value,'ip_mode':mode}


def audio_args(args, old=None):
    # Missing means disabled for existing RC4 profiles; CLI edits preserve the choice.
    enabled = getattr(args, 'audio', None)
    if enabled is None:
        enabled = (old or {}).get('audio', False)
    require(type(enabled) is bool, 'Invalid audio permission')
    return {'audio': True} if enabled else {}


def mode_args(args, old=None, *, verify_idle=None):
    requested=getattr(args,'network_mode',None)
    requested_udp=getattr(args,'udp_mode',None)
    requested_http3=getattr(args,'http3',None)
    require(requested_http3 is None or type(requested_http3) is bool, 'Invalid HTTP/3 opt-in')
    if old is None:
        updated={}
        if requested is not None and net.validate_mode(requested)!='socks':
            updated['network_mode']=requested
        if requested_udp is not None and requested_udp!='off':
            updated['udp_mode']=requested_udp
        if requested_http3 is True:
            updated['http3']=True
        net.http3_enabled(updated)
        return updated
    if any(value is not None for value in (requested,requested_udp,requested_http3)) and verify_idle is None:
        raise ValueError('Mode edit requires an idle check')
    updated=dict(old)
    changed=False
    if requested is not None:
        requested=net.validate_mode(requested)
        if requested!=net.network_mode(old):
            updated['network_mode']=requested
            changed=True
    if requested_udp is not None:
        if requested_udp=='off':
            updated.pop('udp_mode',None)
        else:
            updated['udp_mode']=requested_udp
    udp=net.udp_mode(updated)
    if udp!=net.udp_mode(old):
        changed=True
    proxy_changed=getattr(args,'proxy',old.get('proxy_id'))!=old.get('proxy_id')
    if net.udp_mode(old)!='off' and proxy_changed and requested_udp is None:
        raise ValueError('Explicitly select UDP mode when changing the proxy')
    if requested_http3 is True:
        updated['http3']=True
    elif requested_http3 is False or udp=='off':
        updated.pop('http3',None)
    if (net.http3_enabled(old) and proxy_changed and udp!='off'
            and requested_http3 is None):
        raise ValueError('Explicitly select HTTP/3 when changing the proxy')
    if net.http3_enabled(updated)!=net.http3_enabled(old) or old.get('http3')!=updated.get('http3'):
        changed=True
    if changed:
        require(verify_idle is not None, 'Mode edit requires an idle check')
        verify_idle()
    return {key:updated[key] for key in ('network_mode','udp_mode','http3') if key in updated}


def rename_no_replace(source, destination):
    """Publish a directory atomically without replacing even an empty target."""
    libc=ctypes.CDLL(None,use_errno=True)
    rename=libc.renameat2
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(source),-100,os.fsencode(destination),1):
        err=ctypes.get_errno()
        raise OSError(err,os.strerror(err),str(destination))


def create(args):
    c = validate({'name':args.name, 'timezone':args.timezone, 'locale':args.locale,
                  'browser_language':args.language, 'gateway_port':args.port, 'proxy_id':args.proxy, **policy_args(args), **audio_args(args), **mode_args(args), **browser_args(args)}, args.name)
    verify_browser_package(c)
    installed = subprocess.check_output(['locale','-a'], text=True).splitlines()
    require(normalized_locale(c['locale']) in {normalized_locale(x) for x in installed}, 'Requested locale missing on host')
    ROOT.mkdir(mode=0o700, exist_ok=True)
    require(ROOT.resolve() == ROOT, 'profiles directory must not be a symlink')
    final = ROOT / args.name
    with os.fdopen(os.open(ROOT / PATHS.creation_lock_name, os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), 'a') as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                info.st_nlink == 1 and not info.st_mode & 0o022, 'Unsafe profile creation lock')
        fcntl.flock(lock, fcntl.LOCK_EX)
        require(not final.exists() and not final.is_symlink(), 'Profile directory already exists; refusing overwrite')
        check_port(c)
        tmp = Path(tempfile.mkdtemp(prefix='.profile-new-', dir=ROOT))
        try:
            directory = browser_from_config(c).profile_directory
            for sub in (directory, 'Downloads', '.config', '.cache', '.local/share', '.local/state'):
                (tmp / 'home' / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
            write_json(tmp/'config.json', c)
            write_json(tmp/'sing-box-dns.json', gateway(c))
            user = tmp/'home'/directory/'user.js'
            user.write_text(preferences(c, final/'home'), encoding='utf-8')
            user.chmod(0o600)
            rename_no_replace(tmp, final)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)
    print(f'CREATED: {final}')
    print(json.dumps(c, indent=4))


def main():
    os.umask(0o077)
    require(os.getuid() != 0, 'Run as normal user')
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest='command', required=True)
    p = subs.add_parser('create')
    p.add_argument('name'); p.add_argument('--timezone', required=True)
    p.add_argument('--locale', required=True); p.add_argument('--language', required=True)
    p.add_argument('--port', type=int, required=True)
    p.add_argument('--proxy', required=True)
    p.add_argument('--dns'); p.add_argument('--ip-mode',choices=('dual','ipv4'))
    p.add_argument('--audio', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--browser', choices=tuple(BROWSERS))
    p.add_argument('--network-mode', choices=net.NETWORK_MODES)
    p.add_argument('--udp-mode', choices=net.UDP_MODES)
    p.add_argument('--http3', action=argparse.BooleanOptionalAction, default=None)
    for action in ('read','prefs','inspect'):
        subs.add_parser(action).add_argument('name')
    subs.add_parser('list')
    args = parser.parse_args()
    if args.command == 'create':
        create(args)
    elif args.command == 'list':
        for p in sorted(ROOT.glob('*/config.json')):
            c, _ = load(p.parent.name)
            print(f"{c['name']}\t{c['timezone']}\t{c['locale']}\t{c['gateway_port']}\tproxy={c.get('proxy_id',c.get('upstream_port'))}")
    else:
        c, home = load(args.name)
        if args.command == 'inspect':
            print(json.dumps({'home':str(home),'config':c}))
        elif args.command == 'read':
            # The privileged controller selects the expected network mode.
            # Missing mode is legacy SOCKS, never implicit TUN.
            require(browser_from_config(c).key == os.environ.get('CASTOM_BROWSER', DEFAULT_BROWSER),
                    'Profile and controller browser mismatch')
            require(net.network_mode(c)==os.environ.get('CASTOM_NETWORK_MODE','socks'),
                    'Profile and controller network mode mismatch')
            require(net.udp_mode(c)==os.environ.get('CASTOM_UDP_MODE','off'),
                    'Profile and controller UDP mode mismatch')
            require('\n' not in str(home), 'Invalid HOME path')
            print(home, c['gateway_port'], c['timezone'], c['locale'], c['browser_language'], c.get('proxy_id',c.get('upstream_port')), 'yes' if c.get('audio',False) else 'no', sep='\n')
        else:
            spec = browser_from_config(c)
            require('CASTOM_BROWSER' not in os.environ or os.environ['CASTOM_BROWSER']==spec.key,
                    'Profile and controller browser mismatch')
            user = home/spec.profile_directory/'user.js'
            require(not user.is_symlink() and user.read_text(encoding='utf-8') == preferences(c, home), 'Managed user.js changed or missing; refusing launch')
            print('PASS: managed '+spec.title+' preferences')


if __name__ == '__main__':
    try:
        from update_guard import guard
        with guard(project=PATHS.project, expected_layout=PATHS.version):
            main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f'ERROR: {exc}')
