"""Cooperative lock for the current manager/client and Flatpak updater."""
import contextlib,fcntl,os,stat
from pathlib import Path

@contextlib.contextmanager
def guard(exclusive=False):
    runtime=Path(os.environ['XDG_RUNTIME_DIR'])
    if runtime!=Path('/run/user')/str(os.getuid()) or runtime.stat().st_uid!=os.getuid():
        raise ValueError('Invalid XDG_RUNTIME_DIR')
    fd=os.open(runtime/'castom-firefox-update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077: raise ValueError('Invalid update lock')
        try: fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError('Firefox session or update is active') from None
        yield
    finally: os.close(fd)
