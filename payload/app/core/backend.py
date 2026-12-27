"""Read-only inspection and argument construction for the v4 backend."""
import fcntl
import json
from dns_settings import settings
import network_mode as net
from browser_model import browser_from_config, browser_spec
import os
import re
import stat
import subprocess
from pathlib import Path
from project_paths import ActivePaths

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
V4 = PROJECT / 'v4'
ROOT = ActivePaths(PROJECT).directory('profiles')
NAME = re.compile(r'[a-z][a-z0-9-]{0,19}')


def valid_name(name):
    return isinstance(name, str) and NAME.fullmatch(name) is not None and name != 'test'


def run(args, timeout=12):
    return subprocess.run([str(a) for a in args], cwd=PROJECT, text=True,
                          capture_output=True, timeout=timeout, check=False)


def read_profile(name):
    if not valid_name(name):
        raise ValueError('Недопустимое имя профиля')
    result = run(['/usr/bin/python3', HERE / 'profile.py', 'inspect', name])
    if result.returncode:
        raise ValueError(result.stderr.strip() or result.stdout.strip() or 'Profile operation failed')
    value=json.loads(result.stdout); c=value['config']; dns,mode=settings(c)
    return dict(name=name,browser=browser_from_config(c).key,home=value['home'],gateway=c['gateway_port'],timezone=c['timezone'],
                locale=c['locale'],language=c['browser_language'],upstream=str(c.get('proxy_id',c.get('upstream_port'))),dns=dns,ip_mode=mode,audio=c.get('audio',False),network_mode=net.network_mode(c),udp_mode=net.udp_mode(c),http3=net.http3_enabled(c))


def session_state(name):
    runtime = os.environ.get('XDG_RUNTIME_DIR')
    if not runtime:
        return 'unknown'
    lock = Path(runtime) / ('castom-firefox4-' + name) / 'session.lock'
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                return 'unknown'
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 'held'
            else:
                fcntl.flock(f, fcntl.LOCK_UN)
                return 'free'
    except FileNotFoundError:
        return 'free'
    except OSError:
        return 'unknown'


def service_state(name, part):
    unit = f'castom-firefox4-{part}-{name}.service'
    try:
        p = run(['/usr/bin/systemctl', 'show', unit, '--no-pager',
                 '-p', 'LoadState', '-p', 'ActiveState'], timeout=3)
        data = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
        state = data.get('ActiveState', 'unknown')
        if data.get('LoadState') == 'not-found' and state == 'inactive':
            return 'inactive'
        return state if p.returncode == 0 else 'unknown'
    except (OSError, subprocess.SubprocessError):
        return 'unknown'


def network_state(states):
    if all(s == 'active' for s in states):
        return 'active'
    if all(s == 'inactive' for s in states):
        return 'inactive'
    return 'unknown' if 'unknown' in states else 'partial'


def inspect(name):
    states = [service_state(name, part) for part in ('dns', 'relay-host', 'relay-netns')]
    session = session_state(name)
    browser = service_state(name, 'browser')
    if browser not in ('inactive','failed'):
        session = 'unknown' if browser == 'unknown' else 'held'
    return dict(services=states, network=network_state(states), session=session)


def snapshot(*, include_state=True):
    from proxies import Catalogue
    items=Catalogue().read()
    profiles, errors = [], []
    for path in sorted(ROOT.glob('*/config.json')):
        name = path.parent.name
        try:
            profile = read_profile(name)
            proxy=items.get(profile['upstream'])
            profile['proxy_ready']=bool(proxy)
            if proxy:
                profile['proxy_label']=f"{proxy['name']} · {proxy['kind']} · {proxy['host']}:{proxy['port']}"
            else:
                profile['proxy_label']='Выберите прокси в редакторе (старое назначение: '+profile['upstream']+')'
            if include_state:
                profile.update(inspect(name))
            profiles.append(profile)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            errors.append(f'{name}: {exc}')
    return profiles, errors


def create_args(name, timezone, locale, language, gateway, upstream, dns=None, ip_mode=None, audio=None, network_mode=None, udp_mode=None, http3=None, browser=None):
    if not valid_name(name):
        raise ValueError('Имя: a-z, 0-9, дефис, до 20 символов; test зарезервировано')
    args=['/usr/bin/python3', HERE / 'manage.py', 'create', name, '--timezone', timezone, '--locale', locale,
            '--language', language, '--port', str(gateway), '--proxy', str(upstream)]
    if browser is not None: args+=['--browser',browser_spec(browser).key]
    if dns is not None: args+=['--dns',json.dumps(dns),'--ip-mode',ip_mode]
    if audio is not None:
        if type(audio) is not bool: raise ValueError('Invalid audio permission')
        args.append('--audio' if audio else '--no-audio')
    if network_mode is not None:
        args += ['--network-mode', net.validate_mode(network_mode)]
    if udp_mode is not None:
        if type(udp_mode) is not str or udp_mode not in net.UDP_MODES: raise ValueError('Invalid UDP mode')
        args+=['--udp-mode',udp_mode]
    if http3 is not None:
        if type(http3) is not bool: raise ValueError('Invalid HTTP/3 opt-in')
        args.append('--http3' if http3 else '--no-http3')
    return args


def terminal_args(action, name):
    if action not in ('start', 'stop', 'status', 'journal') or not valid_name(name):
        raise ValueError('Недопустимая операция')
    return ['/usr/bin/python3', HERE / 'client.py', action, name]


def maintenance_args(action, name, *args):
    if action not in ('edit', 'archive', 'restore', 'recover'):
        raise ValueError('Недопустимая операция')
    if action == 'restore':
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,19}--[0-9]{8}T[0-9]{6}--[0-9a-f]{12}', name):
            raise ValueError('Недопустимый ID архива')
    elif not valid_name(name):
        raise ValueError('Недопустимое имя')
    return ['/usr/bin/python3', HERE / 'manage.py', action, name, *args]


def archives():
    root = ActivePaths(PROJECT).directory('archives')
    return sorted(p.name for p in root.glob('*') if p.is_dir() and not p.is_symlink() and
                  re.fullmatch(r'[a-z][a-z0-9-]{0,19}--[0-9]{8}T[0-9]{6}--[0-9a-f]{12}', p.name))
