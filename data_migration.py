#!/usr/bin/env python3
"""Prepare private layout-2 user data without activating or deleting anything.

The future installer must hold the existing update/session/profile/catalogue
locks and prove controller idle before calling this internal staging primitive.
It has no live CLI. The yielded tree is temporary, not a completed migration;
Flatpak/OSTree is staged separately; privileged artifacts and legacy recovery records require their
own integration before the installer may publish a layout marker.
"""
import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

import data_layout as inventory
from project_paths import (ProjectPaths, private_directory, LEGACY_DIRECTORIES,
                           LEGACY_CREATION_LOCK, LEGACY_EDIT_MARKER)
from flatpak_migration import stage_store

ARCHIVE_ID = re.compile(r'([a-z][a-z0-9-]{0,19})--[0-9]{8}T[0-9]{6}--[0-9a-f]{12}')
PENDING = ('final publication of verified Flatpak/OSTree store',
           'privileged controller, binaries and authorization',
           'legacy recovery-record review and final atomic switch')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def attrs(fd):
    return {name: os.getxattr(fd, name) for name in os.listxattr(fd)}


def copy_attrs(source, destination):
    expected = attrs(source)
    for key, value in expected.items():
        os.setxattr(destination, key, value)
    for key in set(os.listxattr(destination)) - set(expected):
        os.removexattr(destination, key)
    need(attrs(destination) == expected, 'Extended attribute copy differs')


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def mkdir_private(path, boundary):
    need(path == boundary or boundary in path.parents, 'Stage path escaped')
    if path != boundary:
        mkdir_private(path.parent, boundary)
    if not os.path.lexists(path):
        path.mkdir(mode=0o700)
    return private_directory(path)


def copy_verified(source, target, mounts):
    """Copy regular user files and directories only; never follow links.

    Preserve owner-access mode, timestamps, group and extended attributes;
    reject hardlinks/special files instead of silently changing semantics.
    Recheck the opened inode before and after the copy and read back SHA-256.
    This is user-level I/O; no root reads/writes or trust decisions occur here.
    """
    s = source.lstat()
    need(source.resolve() == source and s.st_uid == os.getuid(), 'Unsafe migration source: ' + str(source))
    need(not s.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), 'Special permission bits: ' + str(source))
    need(not any(m == source or source in m.parents for m in mounts), 'Mounted migration source: ' + str(source))
    if stat.S_ISDIR(s.st_mode):
        # Use the open directory's identity, not only a previously checked path.
        fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            need(identity(os.fstat(fd)) == identity(s), 'Directory changed: ' + str(source))
            target.mkdir(mode=0o700)
            names = sorted(os.listdir(fd))
            for name in names:
                copy_verified(source/name, target/name, mounts)
            need(identity(os.fstat(fd)) == identity(s) and identity(source.lstat()) == identity(s), 'Directory changed: ' + str(source))
            out = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchown(out, -1, s.st_gid)
                os.fchmod(out, stat.S_IMODE(s.st_mode))
                copy_attrs(fd, out)
                os.utime(out, ns=(s.st_atime_ns, s.st_mtime_ns))
                os.fsync(out)
            finally:
                os.close(out)
        finally:
            os.close(fd)
        return
    need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, 'Link or special migration file: ' + str(source))
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        need(identity(os.fstat(f.fileno())) == identity(s), 'File changed: ' + str(source))
        out = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, 'w+b') as g:
            digest = hashlib.sha256()
            total = 0
            while chunk := f.read(1024 * 1024):
                digest.update(chunk); g.write(chunk); total += len(chunk)
            g.flush(); os.fsync(g.fileno()); g.seek(0)
            need(total == s.st_size and hashlib.file_digest(g, 'sha256').digest() == digest.digest(), 'Copied file differs: ' + str(source))
            need(identity(os.fstat(f.fileno())) == identity(s) and identity(source.lstat()) == identity(s), 'File changed during migration: ' + str(source))
            os.fchown(g.fileno(), -1, s.st_gid)
            os.fchmod(g.fileno(), stat.S_IMODE(s.st_mode))
            copy_attrs(f.fileno(), g.fileno())
            os.utime(g.fileno(), ns=(s.st_atime_ns, s.st_mtime_ns))
            os.fsync(g.fileno())


def regenerate_preferences(staged, project, model):
    """Verify old managed files, then change only the managed Downloads path."""
    target = ProjectPaths(project).directory('profiles')
    result = []
    for root, archived in ((staged/'profiles', False), (staged/'archives', True)):
        for path in sorted(root.iterdir()):
            if not archived and path.name == LEGACY_CREATION_LOCK:
                need(path.is_file() and not path.is_symlink(), 'Unsafe creation lock')
                # This is a staged copy, not the live lock. Never publish an
                # old lock name into the new layout. Original remains locked.
                path.unlink()
                continue
            match = ARCHIVE_ID.fullmatch(path.name) if archived else None
            need(not archived or match is not None, 'Invalid archive directory: ' + path.name)
            name = model.name_check(match[1] if archived else path.name)
            need(path.is_dir() and not path.is_symlink(), 'Unsafe profile directory: ' + str(path))
            need(not any(os.path.lexists(path/marker) for marker in (LEGACY_EDIT_MARKER, '.edit-pending')), 'Interrupted profile edit: ' + name)
            c = model.validate(json.loads((path/'config.json').read_text()), name)
            need(json.loads((path/'sing-box-dns.json').read_text()) == model.gateway(c), 'Managed DNS config differs: ' + name)
            prefs = path/'home/firefox/user.js'
            old = model.preferences(c, project/LEGACY_DIRECTORIES['profiles']/name/'home')
            need(prefs.is_file() and prefs.read_text() == old, 'Managed user.js differs: ' + name)
            new = model.preferences(c, target/name/'home').encode()
            with prefs.open('wb') as stream:
                stream.write(new); stream.flush(); os.fsync(stream.fileno())
            need(prefs.read_bytes() == new, 'Managed preference verification failed: ' + name)
            result.append(('archive' if archived else 'profile', path.name))
    return result


@contextlib.contextmanager
def stage_user_data(project, model, home=None, config=None):
    """Internal preparation only; requires caller's exclusive offline locks.

    The source is not deleted or renamed. No layout marker is emitted and no controller action is performed.
    A present private Flatpak store is copied and verified independently. A cancelled or
    failed preparation removes only the newly allocated private staging tree.
    """
    need(os.getuid() != 0, 'Run migration preparation as desktop user')
    project = Path(project).resolve()
    need(not os.path.lexists(project/'data'), 'Existing data/ requires explicit conflict review')
    mounts = inventory.mountpoints()
    rows, issues = inventory.inventory(project, home, config, mounts)
    need(not issues and not any(action.startswith(('BLOCKED', 'CONFLICT')) for _, _, _, action in rows), 'Unsafe or ambiguous migration inventory')
    with tempfile.TemporaryDirectory(prefix='.cf6-data-stage-', dir=project) as temp:
        staged = Path(temp)/'data'; staged.mkdir(mode=0o700)
        for item, old, _, _ in rows:
            if old != 'present':
                continue
            target = staged/item.new.relative_to(project/'data')
            mkdir_private(target.parent, staged)
            if item.name == 'flatpak':
                stage_store(item.old, target, mounts)
            else:
                copy_verified(item.old, target, mounts)
        for name in ('profiles', 'archives', 'proxies', 'dns', 'backups', 'config', 'state/install', 'state/updates', 'state/deleted', 'icons'):
            mkdir_private(staged/name, staged)
        profiles = regenerate_preferences(staged, project, model)
        # Recheck mount topology and inventory before handing an incomplete stage
        # to a future transaction coordinator. No source path is changed.
        need(inventory.mountpoints() == mounts, 'Mount topology changed during preparation')
        after, issues = inventory.inventory(project, home, config, mounts)
        need(after == rows and not issues, 'Migration inventory changed during preparation')
        for folder in sorted((p for p in staged.rglob('*') if not p.is_symlink() and p.is_dir()), key=lambda p: len(p.parts), reverse=True):
            syncdir(folder)
        syncdir(staged)
        yield staged, profiles, PENDING
