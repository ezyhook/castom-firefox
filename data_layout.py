#!/usr/bin/env python3
"""Read-only RC3 -> project/data inventory. Never migrate or inspect secret contents."""
from dataclasses import dataclass
import os
from pathlib import Path
import pwd
import re
import stat

# On-disk destinations only. Archive member names are a separate wire format.
DIRECTORIES = (
    ('profiles', 'profiles-v4', 'profiles'),
    ('archives', 'archives-v4', 'archives'),
    ('deletion-stage', 'deleted-v4', 'state/deleted'),
    ('proxies', 'proxy-catalog', 'proxies'),
    ('dns', 'dns-catalog', 'dns'),
    ('backups', 'backups', 'backups'),
    ('update-stage', 'v5.7/stage', 'state/updates'),
)
SETTINGS = ('manager-state.json', 'layout-state.json', 'language.json',
            'update-preferences.json')

@dataclass(frozen=True)
class Entry:
    name: str
    old: Path
    new: Path
    directory: bool = True


def entries(project, home=None, config=None):
    project = Path(project).resolve()
    home = Path(pwd.getpwuid(os.getuid()).pw_dir) if home is None else Path(home)
    if config is None:
        config = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')
        if not config.is_absolute():
            config = Path.home()/'.config'
    config = Path(config)
    data = project/'data'
    result = [Entry(name, project/old, data/new) for name, old, new in DIRECTORIES]
    result += [Entry('flatpak', home/'.local/share/castom-firefox/flatpak', data/'flatpak')]
    result += [Entry(name, config/'castom-firefox'/name, data/'config'/name, False)
               for name in SETTINGS]
    result += [Entry('install-marker', project/'fresh-install.json',
                     data/'state/install/fresh-install.json', False)]
    return result


def mountpoints():
    """Include bind mounts, not just different filesystem device IDs."""
    return tuple(Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), line.split()[4]))
                 for line in Path('/proc/self/mountinfo').read_text().splitlines())


def path_state(path, directory, uid, mounts=()):
    # Reject symlinks in existing parents as well as symlink leaves. Do not
    # resolve and then treat a different target as belonging to this project.
    try:
        if path.resolve() != path:
            return 'unsafe: symlink path'
        try:
            info = path.lstat()
        except FileNotFoundError:
            return 'absent'
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            return 'unsafe: wrong file type'
        if info.st_uid != uid:
            return 'unsafe: wrong owner'
        if info.st_mode & 0o077:
            return 'unsafe: group/other access (private data requires 0700/0600)'
        if directory and any(m == path or path in m.parents for m in mounts):
            return 'unsafe: mounted filesystem in data tree'
        return 'present'
    except (OSError, RuntimeError) as exc:
        return 'unsafe: cannot inspect ('+type(exc).__name__+')'


def existing_device(path):
    for parent in (path, *path.parents):
        try:
            return parent.stat().st_dev
        except FileNotFoundError:
            continue
    raise ValueError('No existing ancestor')


def inventory(project, home=None, config=None, mounts=None):
    """Inventory metadata only. A clear result is NOT permission to migrate."""
    project = Path(project).resolve()
    uid = os.getuid()
    mounts = mountpoints() if mounts is None else tuple(mounts)
    root = project/'data'
    rows = []
    issues = []
    root_state = path_state(root, True, uid, mounts)
    if root_state.startswith('unsafe:'):
        issues.append(('data', root_state))
    for parent in (root/'config', root/'state', root/'state/install'):
        state = path_state(parent, True, uid, mounts)
        if state.startswith('unsafe:'):
            issues.append((str(parent.relative_to(project)), state))
    for item in entries(project, home, config):
        old = path_state(item.old, item.directory, uid, mounts)
        new = path_state(item.new, item.directory, uid, mounts)
        if old.startswith('unsafe:') or new.startswith('unsafe:'):
            action = 'BLOCKED'
        elif old == new == 'present':
            action = 'CONFLICT (never merge automatically)'
        elif old == 'present':
            try:
                action = ('COPY-VERIFY' if existing_device(item.old) != existing_device(item.new.parent)
                          else 'RELOCATE (mount/rename checks still required)')
            except OSError:
                action = 'BLOCKED (cannot determine filesystem)'
        elif new == 'present':
            action = 'TARGET EXISTS (not proof of migration)'
        else:
            action = 'ABSENT'
        rows.append((item, old, new, action))
    # These are not RC3's active profile root. Do not confuse them with it or
    # discard an interrupted staging/deletion operation.
    for name in ('profiles', '.cf6-checkout-staging.json'):
        if os.path.lexists(project/name):
            issues.append((name, 'legacy or interrupted state requires review'))
    deleted = project/'deleted-v4'
    if path_state(deleted, True, uid, mounts) == 'present':
        try:
            if any(deleted.iterdir()):
                issues.append(('deleted-v4', 'interrupted deletion contains retained data'))
        except OSError:
            issues.append(('deleted-v4', 'cannot inspect retained data'))
    return rows, issues


def report(project):
    rows, issues = inventory(project)
    print('CASTOM_FIREFOX - read-only data layout inventory')
    print('PROJECT:', project)
    print('TARGET:', project/'data')
    for item, old, new, action in rows:
        print(f'{item.name}: {action}')
        print(f'  legacy: {item.old} [{old}]')
        print(f'  target: {item.new} [{new}]')
    for name, issue in issues:
        print(f'REVIEW: {name}: {issue}')
    blocked = bool(issues) or any(row[3].startswith(('BLOCKED', 'CONFLICT')) for row in rows)
    print('RESULT:', 'REVIEW REQUIRED' if blocked else 'INVENTORY COMPLETE')
    print('No files, locks, permissions, controller state or credentials changed.')
    print('This is an inventory only: no data migration or migration readiness is claimed.')
    return not blocked
