"""Cooperative operation guard shared by clients and offline maintenance."""
import contextlib
import fcntl
import os
import stat
from pathlib import Path


def runtime_directory():
    runtime = Path(os.environ['XDG_RUNTIME_DIR'])
    if runtime != Path('/run/user')/str(os.getuid()):
        raise ValueError('Invalid XDG_RUNTIME_DIR')
    s = runtime.lstat()
    if (runtime.resolve() != runtime or not stat.S_ISDIR(s.st_mode)
            or s.st_uid != os.getuid() or s.st_mode & 0o077):
        raise ValueError('Invalid XDG_RUNTIME_DIR')
    return runtime


@contextlib.contextmanager
def guard(exclusive=False, *, project=None, expected_layout=None):
    """Acquire a nonblocking lock; never implicitly upgrade a shared lock.

    Callers holding an exclusive lock must invoke internal operations directly,
    not acquire a second guard. Shared nesting is supported by flock.
    """
    if (project is None) != (expected_layout is None):
        raise ValueError('Project and expected layout must be supplied together')
    path = runtime_directory()/'castom-firefox-update.lock'
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW |
                 os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        s = os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                or s.st_mode & 0o077 or s.st_nlink != 1):
            raise ValueError('Invalid update lock')
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Firefox session or update is active') from None
        current = path.lstat()
        if (s.st_dev, s.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError('Update lock replaced')
        if project is not None:
            from project_paths import layout_version
            if layout_version(project) != expected_layout:
                raise ValueError('Data layout changed; restart operation')
        yield
    finally:
        os.close(fd)
