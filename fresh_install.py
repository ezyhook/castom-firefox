"""Explicit fresh deployment preparation; never activate or replace a controller."""
import os
from pathlib import Path
import tempfile

import fresh_layout
import fresh_flatpak
import fresh_runtime
import installer
import universal
from project_paths import ActivePaths, private_directory
from trusted_runtime import canonical


def need(ok, message):
    if not ok:
        raise ValueError(message)


def prepare(project, binary=None, digest=None):
    """Prepare a separate layout-2 candidate; root activation remains disabled."""
    need(os.getuid() != 0, 'Run as desktop user')
    project = Path(project)
    need(project.is_absolute() and project.parent.resolve() == project.parent,
         'Expected physical target path')
    need(project != installer.HERE, 'Choose a separate deployment directory')
    installer.h.owned_dir(project.parent)
    installer.rc2.verify_package()
    explicit = binary is not None or digest is not None
    if explicit:
        universal.approved_binary(binary, digest)
    with installer.h.lock():
        if os.path.lexists(project):
            private_directory(project)
            paths = ActivePaths(project)
            need(paths.version == 2, 'Refusing existing legacy project')
            marker = installer.h.read_local(paths.directory('install-state')/'fresh-install.json')
            need(marker is not None and marker[0] == canonical(
                {'origin': 'fresh', 'uid': os.getuid()}), 'Expected fresh marker')
        else:
            paths = fresh_layout.stage_project(project)
        need(not any(paths.directory('profiles').iterdir()), 'Expected empty profiles')
        need(not any(paths.directory('archives').iterdir()), 'Expected empty archives')
        with tempfile.TemporaryDirectory(prefix='.fresh-binary-',
                                         dir=paths.directory('update-stage')) as tmp:
            source, sha = (universal.approved_binary(binary, digest) if explicit
                           else universal.download_release(Path(tmp)))
            record, version = fresh_runtime.prepare(project, source, sha)
        store = fresh_flatpak.install(project)
        print('PASS: shared sing-box:', version, record['active'])
        print('PASS: private Firefox:', store)
        print('PREPARED:', project)
        print('PENDING: privileged activation and desktop integration are not enabled')
        return record
