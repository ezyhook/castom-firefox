"""Offline, minimal filesystem sandbox for sing-box inspection. No fallback."""
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

BWRAP = Path('/usr/bin/bwrap')
PRLIMIT = Path('/usr/bin/prlimit')
CA_FILES = (Path('/etc/ssl/certs/ca-certificates.crt'), Path('/etc/ssl/cert.pem'))
# Fixed host glibc allowlist. Never derive host mount paths from a candidate ELF.
LOADER_PATHS = (Path('/lib64/ld-linux-x86-64.so.2'), Path('/usr/lib64/ld-linux-x86-64.so.2'),
                Path('/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'), Path('/usr/lib/ld-linux-x86-64.so.2'))
LIB_DIRS = (Path('/usr/lib/x86_64-linux-gnu'), Path('/lib/x86_64-linux-gnu'), Path('/usr/lib'), Path('/lib'))
LIB_NAMES = ('libc.so.6', 'libdl.so.2', 'libpthread.so.0')
GUEST_LIB = '/cf-lib'
LIMIT = 1024 * 1024
ENV = {'PATH':'/usr/bin:/bin', 'LANG':'C', 'LC_ALL':'C'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    p = Path(path).resolve(strict=True)
    need(stat.S_ISREG(p.stat().st_mode), 'Expected regular file: '+str(p))
    return str(p)


def trusted_tool(path):
    p = Path(regular(path))
    st = p.stat()
    need(st.st_uid == 0 and not st.st_mode & 0o022 and os.access(p, os.X_OK),
         'Unsafe system tool: '+str(p))
    return str(p)


def trusted_library(path):
    p = Path(regular(path))
    need(p.is_relative_to('/usr/lib') or p.is_relative_to('/usr/lib64') or
         p.is_relative_to('/lib') or p.is_relative_to('/lib64'),
         'Library outside system directories: '+str(p))
    for item in (p, *p.parents):
        st = item.stat()
        need(st.st_uid == 0 and not st.st_mode & 0o022,
             'Unsafe system library or parent: '+str(item))
    return str(p)


def glibc_mounts():
    loader = next((p for p in LOADER_PATHS if p.is_file()), None)
    need(loader is not None, 'System x86-64 glibc loader not found')
    mounts = [(trusted_library(loader), '/lib64/ld-linux-x86-64.so.2')]
    # Use one complete directory; avoid mixing libcs from multiple installations.
    directory = next((d for d in LIB_DIRS if all((d/n).is_file() for n in LIB_NAMES)), None)
    need(directory is not None, 'Required glibc libraries missing: '+', '.join(LIB_NAMES))
    mounts.extend((trusted_library(directory/n), GUEST_LIB+'/'+n) for n in LIB_NAMES)
    return mounts


def build_command(binary, operation, config=None):
    need(operation in ('version', 'check'), 'Unsupported offline operation')
    need((operation == 'check') == (config is not None), 'Unexpected configuration argument')
    b = trusted_tool(BWRAP)
    pr = trusted_tool(PRLIMIT)
    cert = next((p for p in CA_FILES if p.is_file()), None)
    need(cert is not None, 'System CA bundle not found')
    args = [pr, '--cpu=30', '--fsize='+str(LIMIT), '--nofile=128', '--core=0', '--', b,
            '--unshare-user', '--disable-userns', '--unshare-net', '--unshare-pid',
            '--unshare-ipc', '--unshare-uts', '--cap-drop', 'ALL', '--new-session',
            '--die-with-parent', '--clearenv', '--setenv', 'HOME', '/tmp',
            '--setenv', 'XDG_CACHE_HOME', '/tmp/cache', '--setenv', 'LANG', 'C',
            '--setenv', 'PATH', '/nonexistent', '--setenv', 'LD_LIBRARY_PATH', GUEST_LIB, '--setenv', 'SSL_CERT_FILE', '/etc/ssl/certs/ca-certificates.crt',
            '--proc', '/proc', '--dev', '/dev', '--size', str(16*1024*1024), '--tmpfs', '/tmp',
            '--dir', '/etc', '--dir', '/etc/ssl', '--dir', '/etc/ssl/certs',
            '--ro-bind', regular(cert), '/etc/ssl/certs/ca-certificates.crt',
            '--ro-bind', regular(binary), '/sing-box', '--chdir', '/tmp']
    for source, dest in glibc_mounts():
        args += ['--ro-bind', source, dest]
    if config is not None:
        args += ['--ro-bind', regular(config), '/gateway.json']
    args += ['--', '/sing-box', operation]
    if config is not None:
        args += ['-c', '/gateway.json']
    return args


def run(binary, operation, config=None, timeout=20):
    try:
        args = build_command(binary, operation, config)
        with tempfile.TemporaryFile() as output:
            result = subprocess.run(args, cwd='/', env=ENV, stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT,
                                    close_fds=True, timeout=timeout, check=False)
            output.seek(0)
            raw = output.read(LIMIT+1)
        need(len(raw) < LIMIT, 'Offline sandbox output limit reached')
        text = raw.decode('utf-8', 'replace').strip()
        need(result.returncode == 0, 'Offline sandbox or sing-box failed (no unsandboxed fallback): '+text[-1500:])
        return text
    except (OSError, subprocess.SubprocessError) as e:
        raise ValueError('Offline sandbox unavailable; no direct execution: '+str(e)) from None


def version(binary):
    text = run(binary, 'version', timeout=15)
    m = re.search(r'^sing-box version ([0-9A-Za-z.+-]{1,64})$', text, re.M)
    need(m is not None, 'Cannot determine sing-box version in offline sandbox')
    return m.group(1)
