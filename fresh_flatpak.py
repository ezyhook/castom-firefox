"""Prepare allowlisted browser packages in the independent layout-2 store."""
import os
from pathlib import Path
import subprocess

import installer
from project_paths import ActivePaths, private_directory
from trusted_runtime import canonical

REMOTE = 'flathub'
URL = 'https://dl.flathub.org/repo/'
REPO = URL + 'flathub.flatpakrepo'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def install(project, *, browser='firefox'):
    """Prepare a fixed browser package; never fall back to another installation.

    Firefox is mandatory. Optional preparation is deliberately separate from profile selection
    and launch. The managed launcher verifies the selected deployment again.
    """
    need(type(browser) is str and browser in ('firefox', 'librewolf'),
         'Unsupported browser type')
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
    spec = mod.browser_spec(browser)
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
        need(browser == 'firefox', 'Optional browser requires the existing signed Flathub remote')
        subprocess.run([fp, 'remote-add', '--user', REMOTE, REPO],
                       env=env, check=True, timeout=120)
    need(remotes(), 'Flathub remote not configured')

    def install_ref():
        subprocess.run([fp, 'install', '--user', '--noninteractive',
                        '--assumeyes', REMOTE, spec.ref],
                       env=env, check=True, timeout=3600)

    if browser == 'firefox':
        try:
            mod.verify(store, env)
        except (OSError, ValueError, subprocess.SubprocessError):
            install_ref()
        mod.verify(store, env)
    else:
        # A healthy Firefox baseline is mandatory even when preparing the
        # optional application. Never treat a bad existing deployment as absent.
        mod.verify(store, env)
        refs = {row.strip().removeprefix('app/') for row in
                query('list', '--user', '--app', '--columns=ref').splitlines()
                if row.strip()}
        if spec.ref.removeprefix('app/') not in refs:
            install_ref()
        mod.verify(store, env, browser=spec.key)
        need(query('info', '--user', '--show-origin', spec.ref).strip() == REMOTE,
             'Optional browser deployment is not from the expected Flathub remote')
        mod.verify(store, env)
    return store
