"""Fresh layout-2 filesystem preparation; no legacy migration or activation."""
import os
import shutil
import stat
import tempfile
from pathlib import Path

import installer
import migrate
from project_paths import (DIRECTORIES, LEGACY_DIRECTORIES, LAYOUT_BYTES,
                           LAYOUT_MARKER, ProjectPaths, ActivePaths,
                           private_directory)
from runtime_stage import publish_file
from trusted_runtime import canonical


def need(ok, message):
    if not ok:
        raise ValueError(message)


def initialize_data(project):
    """Publish an empty private data tree into a new, offline project.

    Never merge, erase, or copy data from another installation. The layout
    marker selects storage only; it does not authorize a root controller.
    """
    need(os.getuid() != 0, 'Run as desktop user')
    project = Path(project)
    need(project.is_absolute() and project.resolve() == project,
         'Expected physical project path')
    private_directory(project)
    paths = ProjectPaths(project)
    need(not os.path.lexists(paths.data), 'Data already exists; refusing to merge')
    for old in LEGACY_DIRECTORIES.values():
        need(not os.path.lexists(project/old), 'Legacy data present: ' + old)
    with tempfile.TemporaryDirectory(prefix='.fresh-data-', dir=project) as tmp:
        stage = Path(tmp)/'data'
        stage.mkdir(mode=0o700)
        for rel in DIRECTORIES.values():
            path = stage/rel
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            private_directory(path)
        # mkdir(parents=True) can inherit the caller's umask on intermediates.
        for path in stage.rglob('*'):
            path.chmod(0o700)
        marker = stage/LAYOUT_MARKER
        publish_file(marker, LAYOUT_BYTES)
        publish_file(marker.parent/'fresh-install.json',
                     canonical({'origin': 'fresh', 'uid': os.getuid()}))
        for path in sorted((p for p in stage.rglob('*') if p.is_dir()),
                           key=lambda p: len(p.parts), reverse=True):
            installer.h.syncdir(path)
        installer.h.syncdir(stage)
        installer.publish_no_replace(stage, paths.data)
    active = ActivePaths(project)
    need(active.version == 2, 'Fresh layout verification failed')
    return active


def stage_project(target):
    """Create a separate candidate tree; do not install Flatpak or start root."""
    need(os.getuid() != 0, 'Run as desktop user')
    target = Path(target)
    need(target.is_absolute() and target.parent.resolve() == target.parent,
         'Expected physical target path')
    installer.h.owned_dir(target.parent)
    need(not os.path.lexists(target), 'Target already exists; no files replaced')
    migrate.verify_package()
    with tempfile.TemporaryDirectory(prefix='.fresh-project-', dir=target.parent) as tmp:
        stage = Path(tmp)/'project'
        shutil.copytree(installer.HERE/'payload', stage)
        for path in (stage, *stage.rglob('*')):
            path.chmod(0o700 if path.is_dir() or path.stat().st_mode & 0o100 else 0o600)
        # Compatibility launchers remain in the reviewed payload for now;
        # fresh data never uses their historical storage paths.
        initialize_data(stage)
        for path in sorted((p for p in stage.rglob('*') if p.is_dir()),
                           key=lambda p: len(p.parts), reverse=True):
            installer.h.syncdir(path)
        for path in stage.rglob('*'):
            if path.is_file():
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        installer.h.syncdir(stage)
        installer.publish_no_replace(stage, target)
    return ActivePaths(target)
