"""Inspection and maintenance of deployed layout-2 applications.

Source revisions and privileged controller authorizations are verified
independently. Inspecting an application never executes its entry point.
"""
import json
import os
from pathlib import Path
import stat
import subprocess

import installer
import runtime_stage
import trusted_runtime
import universal
from project_paths import ActivePaths, private_directory

VERSION = b'6.1.1\n'
COMPATIBLE_VERSIONS = (VERSION, b'6.1\n', b'6.1-rc2\n', b'6.1-rc1\n', b'6.1-dev\n',
                       b'6.0\n', b'6.0-rc4\n')
JOURNAL = 'application-update.json'
MAX_SOURCE = 4 * 1024 * 1024


def need(ok, message):
    installer.need(ok, message)


def default_project():
    """Use one deployment selection for every public installer command."""
    parent = installer.HERE.parent
    candidates = [p for p in (parent/'instance', parent/'rc4')
                  if os.path.lexists(p/'data/state/install/layout.json')]
    need(len(candidates) <= 1,
         'Multiple deployments found; select one with --project')
    return candidates[0] if candidates else parent/'instance'


def revisions():
    candidates = [installer.rc2.M['payload'],
                  *installer.rc2.M.get('previous_payloads', [])]
    allowed = {installer.h.digest(version) for version in COMPATIBLE_VERSIONS}
    return [r for r in candidates if r.get('VERSION') in allowed]


def read_source(path):
    """Read an owned regular file without following its final component."""
    path = Path(path)
    if not os.path.lexists(path):
        return None
    installer.h.owned_dir(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & 0o022 and before.st_nlink == 1
             and before.st_size <= MAX_SOURCE,
             'Unsafe application source: ' + str(path))
        data = stream.read(MAX_SOURCE + 1)
        after = os.fstat(stream.fileno())
        stable = ('st_dev', 'st_ino', 'st_uid', 'st_mode', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        need(all(getattr(before, key) == getattr(after, key) for key in stable)
             and len(data) == before.st_size,
             'Application source changed while reading: ' + str(path))
    return data, stat.S_IMODE(before.st_mode)


def source_files(project):
    """Inventory only source roots; never traverse profile or Flatpak data."""
    known = set().union(*revisions())
    result = {}
    for top in sorted({Path(rel).parts[0] for rel in known}):
        path = project/top
        if not os.path.lexists(path):
            continue
        if path.is_dir() and not path.is_symlink():
            installer.h.owned_dir(path)
            for entry in path.rglob('*'):
                if entry.is_dir() and not entry.is_symlink():
                    installer.h.owned_dir(entry)
                    continue
                value = read_source(entry)
                rel = entry.relative_to(project)
                # Direct desktop invocation of older versions produced these.
                # Unknown Python sources are never accepted as cache files.
                if entry.parent.name == '__pycache__' and entry.suffix == '.pyc':
                    continue
                result[str(rel)] = value
        else:
            result[top] = read_source(path)
    return result


def paths_for(project):
    project = private_directory(Path(project))
    paths = ActivePaths(project)
    need(paths.version == 2, 'Expected an RC4 data/ deployment')
    marker = read_source(paths.directory('install-state')/'fresh-install.json')
    need(marker is not None and marker[0] == trusted_runtime.canonical(
        {'origin': 'fresh', 'uid': os.getuid()}), 'Invalid RC4 installation marker')
    return paths


def inspect(project, *, current=False, allow_pending=False):
    project = Path(project)
    paths = paths_for(project)
    need(allow_pending or not os.path.lexists(paths.directory('install-state')/JOURNAL),
         'Interrupted application update; run install.sh --recover --project ' + str(project))
    files = source_files(project)
    actual = {rel: installer.h.digest(value[0]) for rel, value in files.items()}
    need(actual in revisions(),
         'Unknown or mixed application revision; source files were not replaced')
    is_current = actual == installer.rc2.M['payload']
    need(not current or is_current,
         'An application update is available; run install.sh --upgrade --project ' + str(project))
    for rel, value in files.items():
        source = installer.HERE/'payload'/rel
        if source.exists() and source.stat().st_mode & 0o100:
            need(value[1] & 0o100, 'Missing executable bit: ' + rel)
    return {'version': files['VERSION'][0].decode('ascii').strip(), 'current': is_current,
            'revision': installer.h.digest(trusted_runtime.canonical(actual)),
            'payload': actual, 'files': files}


def root_action(action, project, *args, capture=False):
    result = subprocess.run(universal.root_command(action, project, *args),
                            text=True, capture_output=capture, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout or '').strip() if capture else ''
        raise ValueError(detail or ('Controller operation failed: ' + action))
    return result.stdout if capture else None


def root_state(project):
    state = json.loads(root_action('runtime-state', project, capture=True))
    need(type(state) is dict and state.get('schema') == 1
         and state.get('uid') == os.getuid() and state.get('project') == str(project),
         'Unexpected controller state')
    record = trusted_runtime.build_record(project, os.getuid(), state['sources'],
                                         state['active_sha256'], state['previous_sha256'])
    need(record['sources'] in runtime_stage.root_setup().cache_repair_pins(),
         'Unknown installed controller revision')
    need(isinstance(state['authorization_sha256'], str)
         and trusted_runtime.HEX.fullmatch(state['authorization_sha256'])
         and type(state['active']) is bool and type(state['enabled']) is bool,
         'Invalid controller lifecycle state')
    return state


def record_from_state(project, state):
    return trusted_runtime.build_record(project, os.getuid(), state['sources'],
                                       state['active_sha256'], state['previous_sha256'])


def verify_controller(project, state=None):
    state = root_state(project) if state is None else state
    need(not state.get('pending'),
         'Controller update is pending; run install.sh --recover --project ' + str(project))
    trusted_runtime.verify_artifacts(record_from_state(project, state))
    if state['active']:
        root_action('runtime-verify', project, state['active_sha256'])
    print('CONTROLLER:', state['revision'], 'active=' + str(state['active']),
          'enabled=' + str(state['enabled']))
    return state


def check(project):
    info = inspect(project)
    print('APPLICATION:', info['version'], 'current=' + str(info['current']))
    if universal.controller_state() == 'absent':
        print('PENDING: application prepared; controller is not installed')
        return False
    state = verify_controller(project)
    installer.flatpak_verify(project)
    if state['active'] or state['enabled']:
        installer.verify_desktop(project)
    else:
        installer.verify_no_desktop(project)
        print('STATE: deactivated; data and private Firefox retained')
    print('PASS: read-only layout-2 installation check')
    return True


def control(project, enabled):
    with installer.h.lock():
        installer.rc2.idle(project)
        inspect(project)
        if enabled:
            from fresh_activate import desktop_preflight
            desktop_preflight(project)
        root_action('runtime-enable' if enabled else 'runtime-disable', project)
        try:
            installer.desktop(project, 'sync' if enabled else 'uninstall')
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            action='reactivate' if enabled else 'deactivate'
            raise ValueError(f'Controller state changed; desktop integration incomplete. '
                             f'Retry --{action} after resolving: {exc}') from exc
    print('PASS: application ' + ('reactivated' if enabled else 'deactivated'))
