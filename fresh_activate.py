"""Explicit activation of a prepared layout-2 candidate.

Never replace an existing foreign or legacy controller. A failed desktop
sync can be retried after independently verifying the installed controller.
"""
import os
from pathlib import Path
import re
import subprocess

import installer
import runtime_stage
import trusted_runtime
import universal
from project_paths import ActivePaths, private_directory


def need(ok, message):
    if not ok:
        raise ValueError(message)


def verify_prepared(project, digest):
    need(os.getuid() != 0, 'Run as desktop user')
    project = private_directory(Path(project))
    need(project != installer.HERE, 'Choose a separate deployment directory')
    paths = ActivePaths(project)
    need(paths.version == 2, 'Expected prepared layout 2')
    marker = installer.h.read_local(paths.directory('install-state')/'fresh-install.json')
    need(marker is not None and marker[0] == trusted_runtime.canonical(
        {'origin': 'fresh', 'uid': os.getuid()}), 'Expected fresh marker')
    installer.rc2.verify_package()
    for rel, expected in installer.rc2.M['payload'].items():
        value = installer.h.read_local(project/rel)
        need(value is not None and installer.h.digest(value[0]) == expected,
             'Staged source mismatch: ' + rel)
    need(isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest),
         'Supply the prepared binary SHA-256 explicitly')
    record = trusted_runtime.build_record(project, os.getuid(),
                                           runtime_stage.root_setup().RUNTIME_PINS, digest)
    trusted_runtime.verify_artifacts(record)
    mod = installer.load_private(project)
    store, env = mod.store_env()
    need(store == paths.directory('flatpak') and env.get('FLATPAK_USER_DIR') == str(store),
         'Unexpected private Flatpak store')
    mod.verify(store, env)
    return record


def desktop_preflight(project):
    """Refuse old launcher ownership before changing system state."""
    # Read-only, using the same staged desktop module and XDG resolution.
    script = """import sys
sys.path.insert(0, sys.argv[1])
import desktop_entries as d
from pathlib import Path
p = Path(sys.argv[2])
apps = d.data_home()/'applications'
for name in [d.APP+'.desktop', *[x.name for x in apps.glob(d.PREFIX+'*.desktop')]]:
    d.read_owned(apps/name, d.owner(p))
"""
    subprocess.run(['/usr/bin/python3', '-B', '-I', '-c', script,
                    str(project/'app/ui'), str(project)], check=True)


def activate(project, digest):
    project = Path(project)
    with installer.h.lock():
        verify_prepared(project, digest)
        desktop_preflight(project)
        state = universal.controller_state()
        if state == 'absent':
            need(not any((project/'data/profiles').iterdir()),
                 'Fresh controller requires empty profiles')
            subprocess.run(universal.root_command('runtime-install', project, digest), check=True)
        else:
            need(state == 'existing', 'Unexpected controller state')
        # Root independently binds the service to the project, UID and digest.
        # An existing foreign service is never stopped or replaced.
        subprocess.run(universal.root_command('runtime-verify', project, digest), check=True)
        subprocess.run(['/usr/bin/python3', '-B', '-I',
                        str(project/'app/ui/desktop_entries.py'), 'sync'], check=True)
    print('PASS: layout-2 controller and desktop integration verified')
