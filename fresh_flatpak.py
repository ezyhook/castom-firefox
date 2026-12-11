"""Install Firefox into an explicitly staged, independent layout-2 store."""
import os
from pathlib import Path
import subprocess

import installer
from project_paths import ActivePaths, private_directory
from trusted_runtime import canonical
from runtime_stage import publish_file

REMOTE = 'flathub'
URL = 'https://dl.flathub.org/repo/'
REPO = URL + 'flathub.flatpakrepo'
REF = 'app/org.mozilla.firefox/x86_64/stable'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def install(project):
    """Populate only data/flatpak; never fall back to another installation."""
    need(os.getuid() != 0, 'Run as desktop user')
    project = private_directory(Path(project))
    paths = ActivePaths(project)
    need(paths.version == 2, 'Expected fresh layout 2')
    marker = paths.directory('install-state')/'fresh-install.json'
    value = installer.h.read_local(marker)
    need(value is not None and value[0] == canonical({'origin': 'fresh', 'uid': os.getuid()}),
         'Expected fresh installation marker')
    # Check the staged source against the reviewed payload before importing it.
    expected = installer.rc2.M['payload']
    need(all(installer.h.digest(installer.h.read_local(project/rel)[0]) == digest
             for rel, digest in expected.items()), 'Staged source integrity failed')
    store = private_directory(paths.directory('flatpak'))
    mod = installer.load_private(project)
    actual, env = mod.store_env()
    need(actual == store and env.get('FLATPAK_USER_DIR') == str(store),
         'Private store mismatch')
    env = {**env, 'LC_ALL': 'C.UTF-8'}
    fp = '/usr/bin/flatpak'

    def query(*args):
        return installer.run(fp, *args, env=env, timeout=30)

    def remotes():
        rows = query('remotes', '--user', '--columns=name,url,options').splitlines()
        for row in rows:
            fields = row.split()
            need(len(fields) >= 2 and fields[0] == REMOTE
                 and fields[1].rstrip('/') == URL.rstrip('/')
                 and 'no-gpg-verify' not in row,
                 'Unrecognized or unsigned private remote')
        need(len(rows) <= 1, 'Multiple private remotes')
        return bool(rows)

    if not remotes():
        subprocess.run([fp, 'remote-add', '--user', REMOTE, REPO],
                       env=env, check=True, timeout=120)
    need(remotes(), 'Flathub remote not configured')
    try:
        mod.verify(store, env)
    except (OSError, ValueError, subprocess.SubprocessError):
        subprocess.run([fp, 'install', '--user', '--noninteractive',
                        '--assumeyes', REMOTE, REF],
                       env=env, check=True, timeout=3600)
    mod.verify(store, env)
    return store
