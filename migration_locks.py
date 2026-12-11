"""Offline user-side lock set for migration preparation.

This is not a cutover barrier: legacy commands can wait on an old inode or
create a previously absent catalogue. Root administration is independent.
Do not rename live roots or activate layout 2 while relying on this alone.
"""
import contextlib
import fcntl
import os
import stat
from pathlib import Path

from project_paths import (LEGACY_DIRECTORIES, LEGACY_CREATION_LOCK,
                           private_directory, layout_version)
import helpers
import migrate


def require(ok, message):
    if not ok:
        raise ValueError(message)


@contextlib.contextmanager
def file_lock(path):
    path = Path(path)
    private_directory(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW |
                 os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and s.st_nlink == 1 and not s.st_mode & 0o077,
                'Unsafe migration lock: ' + str(path))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Busy migration lock: ' + str(path)) from None
        current = path.lstat()
        require((s.st_dev, s.st_ino) == (current.st_dev, current.st_ino),
                'Migration lock replaced: ' + str(path))
        yield
        current = path.lstat()
        require((s.st_dev, s.st_ino) == (current.st_dev, current.st_ino),
                'Migration lock replaced while held: ' + str(path))
    finally:
        os.close(fd)


def profile_names(project, model):
    import re
    names = set()
    for key in ('profiles', 'archives'):
        root = project/LEGACY_DIRECTORIES[key]
        if not os.path.lexists(root):
            continue
        private_directory(root)
        for path in root.iterdir():
            if key == 'profiles' and path.name == LEGACY_CREATION_LOCK:
                continue
            name = path.name
            if key == 'archives':
                match = re.fullmatch(r'([a-z][a-z0-9-]{0,19})--[0-9]{8}T[0-9]{6}--[0-9a-f]{12}', name)
                require(match is not None, 'Invalid archive: ' + name)
                name = match[1]
            require(re.fullmatch(r'[a-z][a-z0-9-]{0,19}', name) is not None,
                    'Invalid profile name: ' + name)
            model.name_check(name)
            private_directory(path)
            names.add(name)
    return tuple(sorted(names))


def runtime_directory():
    runtime = Path(os.environ['XDG_RUNTIME_DIR'])
    require(runtime == Path('/run/user')/str(os.getuid()), 'Invalid runtime directory')
    return private_directory(runtime)


@contextlib.contextmanager
def offline(project, model, idle_profile):
    """Acquire existing cooperative locks in backup.offline order.

    All locks are nonblocking. Existing lock files remain on disk. Missing
    source directories are never created. This only protects preparation.
    idle_profile must query the live controller for the named profile.
    """
    project = Path(project)
    require(os.getuid() != 0, 'Run migration as desktop user')
    helpers.owned_dir(project)
    require(layout_version(project) == 1, 'Expected legacy layout')
    runtime = runtime_directory()
    with contextlib.ExitStack() as stack:
        stack.enter_context(file_lock(runtime/'castom-firefox-update.lock'))
        migrate.idle(project)
        before = profile_names(project, model)
        roots = tuple(project/LEGACY_DIRECTORIES[key] for key in ('profiles', 'proxies', 'dns'))
        present = tuple(os.path.lexists(p) for p in roots)
        for name in before:
            folder = runtime/('castom-firefox4-' + name)
            folder.mkdir(mode=0o700, exist_ok=True)
            private_directory(folder)
            for leaf in ('session.lock', 'network.lock'):
                stack.enter_context(file_lock(folder/leaf))
            idle_profile(name)
        for root, exists in zip(roots[1:], present[1:]):
            if exists:
                stack.enter_context(file_lock(root/'catalog.lock'))
        if present[0]:
            stack.enter_context(file_lock(roots[0]/LEGACY_CREATION_LOCK))

        def recheck():
            require(before == profile_names(project, model), 'Profile inventory changed')
            require(present == tuple(os.path.lexists(p) for p in roots),
                    'Legacy roots changed')
            require(layout_version(project) == 1, 'Layout changed')
            migrate.idle(project)
            for name in before:
                idle_profile(name)

        recheck()
        yield before
        recheck()

def require_cutover_barrier():
    """Fail closed until all installed entry points and root handoff are guarded."""
    raise ValueError('Live cutover unavailable: legacy entry points and root handoff are not fenced')
