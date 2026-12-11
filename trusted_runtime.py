#!/usr/bin/env python3
"""Pinned project artifacts -> trusted runtime (layout 2 controller).

A root-owned systemd unit embeds the reviewed bootstrap and authorization;
no user module or mutable manifest is loaded with privilege at service start.
The legacy OneShot does not select this unit until storage migration is ready.
"""
import base64
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

RUN = Path('/run/castom-firefoxd')
PIN = Path('/sys/fs/bpf/castom_firefoxd')
LEGACY_PIN = Path('/sys/fs/bpf/castom_firefoxd_v55')
UNIT = Path('/etc/systemd/system/castom-firefoxd.service')
DROP = UNIT.with_name(UNIT.name + '.d')
SERVICE = UNIT.name
CACHE = Path('/var/cache/castom-firefoxd')
BASE = CACHE / 'trusted'
LIB = BASE / 'controller'
BIN = BASE / 'bin/sing-box'
CONF = BASE / 'controller.json'
SOURCE_FILES = ('admin.py', 'daemon.py', 'dns-template.json', 'dns_settings.py',
                'filter.c', 'start-gateway.py', 'bootstrap.py')
MAX_SOURCE = 1024 * 1024
MAX_BINARY = 150 * 1024 * 1024
MAX_CONFIG = 4096
HEX = re.compile(r'[a-f0-9]{64}')
SAFE_PROJECT = re.compile(r'/[A-Za-z0-9_./-]+')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def physical_project(value):
    need(isinstance(value, str) and SAFE_PROJECT.fullmatch(value), 'Invalid project path')
    path = Path(value)
    need(path.anchor == '/' and path != Path('/') and str(path) == value and '..' not in path.parts,
         'Invalid project path')
    return path


def validate_record(record):
    need(type(record) is dict and set(record) == {'uid', 'project', 'sources', 'config', 'active', 'previous'},
         'Invalid systemd trust record')
    need(type(record['uid']) is int and record['uid'] > 0, 'Invalid desktop UID')
    physical_project(record['project'])
    pins = record['sources']
    need(type(pins) is dict and set(pins) == set(SOURCE_FILES), 'Invalid controller source pins')
    for value in (*pins.values(), record['config'], record['active']):
        need(isinstance(value, str) and HEX.fullmatch(value), 'Invalid SHA-256 pin')
    previous = record['previous']
    need(previous is None or (isinstance(previous, str) and HEX.fullmatch(previous) and previous != record['active']),
         'Invalid rollback pin')
    return record


def config_bytes(project, uid):
    return canonical({'uid': uid, 'project': str(project)})


def build_record(project, uid, pins, active, previous=None):
    return validate_record({'uid': uid, 'project': str(project), 'sources': dict(pins),
                            'config': sha(config_bytes(project, uid)), 'active': active,
                            'previous': previous})


def persistent_files(record):
    """Fixed paths, never accept paths from an untrusted manifest."""
    validate_record(record)
    files = [(f'system/controller/{name}', record['sources'][name], MAX_SOURCE,
              'controller/' + name, 0o755 if name == 'admin.py' else 0o644) for name in SOURCE_FILES]
    files.append(('config/controller.json', record['config'], MAX_CONFIG, 'controller.json', 0o600))
    files.append(('bin/' + record['active'], record['active'], MAX_BINARY, 'bin/sing-box', 0o755))
    if record['previous']:
        files.append(('bin/' + record['previous'], record['previous'], MAX_BINARY, 'bin/sing-box.previous', 0o755))
    return files


@contextlib.contextmanager
def data_fd(project, uid):
    """Walk using dirfds, reject symlinks on EVERY component.

    Ancestors before project may belong to other users or root (e.g. /mnt).
    They are NOT trust anchors. The pinned byte digests are the trust anchor.
    No path under this tree is opened for writing by root.
    """
    project = physical_project(str(project))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in project.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        need(st.st_uid == uid and not st.st_mode & 0o022, 'Unsafe project directory')
        child = os.open('data', flags, dir_fd=fd)
        os.close(fd)
        fd = child
        st = os.fstat(fd)
        need(st.st_uid == uid and not st.st_mode & 0o077, 'Unsafe private data directory')
        yield fd
    finally:
        os.close(fd)


def read_pinned(root_fd, relative, uid, digest, maximum):
    """Hash the exact bytes that will be copied, not a path checked earlier."""
    parts = relative.split('/')
    need(all(p and p not in ('.', '..') and re.fullmatch(r'[A-Za-z0-9_.-]+', p) for p in parts),
         'Invalid artifact path')
    need(isinstance(digest, str) and HEX.fullmatch(digest), 'Invalid artifact digest')
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            s = os.fstat(fd)
            need(s.st_uid == uid and not s.st_mode & 0o077, 'Unsafe artifact directory: ' + relative)
        # O_PATH inspects the inode without opening a device, pipe or symlink
        # as root. Reopen only this pinned, already validated regular inode.
        handle = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            info = os.fstat(handle)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and
                 not info.st_mode & 0o077 and info.st_nlink == 1 and 0 < info.st_size <= maximum,
                 'Unsafe artifact: ' + relative)
            file_fd = os.open('/proc/self/fd/' + str(handle), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(file_fd, 'rb') as stream:
                before = os.fstat(stream.fileno())
                need((before.st_dev, before.st_ino, before.st_uid, before.st_mode, before.st_nlink,
                      before.st_size, before.st_ctime_ns) ==
                     (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                      info.st_size, info.st_ctime_ns), 'Artifact changed before read: ' + relative)
                data = stream.read(maximum + 1)
                after = os.fstat(stream.fileno())
                need(len(data) == before.st_size and
                     (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                     (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                     'Artifact changed while reading: ' + relative)
        finally:
            os.close(handle)
        need(sha(data) == digest, 'Artifact SHA-256 mismatch: ' + relative)
        return data
    finally:
        os.close(fd)


def verify_artifacts(record):
    """No writes, no imported user modules, no executed artifact."""
    validate_record(record)
    with data_fd(record['project'], record['uid']) as fd:
        result = {}
        for relative, digest, maximum, target, mode in persistent_files(record):
            data = read_pinned(fd, relative, record['uid'], digest, maximum)
            if target == 'controller.json':
                need(data == config_bytes(record['project'], record['uid']), 'Controller config differs from authorization')
            if target.startswith('bin/'):
                need(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'\x3e\x00',
                     'Expected Linux amd64 ELF')
            result[target] = (data, mode)
        return result


def protected_directory(path):
    for item in (path, *path.parents):
        info = item.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'Unsafe trusted directory: ' + str(item))
    return path


def write_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def compile_bpf(directory):
    include = ['-I/usr/include']
    if Path('/usr/include/x86_64-linux-gnu').is_dir():
        include.append('-I/usr/include/x86_64-linux-gnu')
    subprocess.run(['/usr/bin/clang', '-target', 'bpfel', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
                    *include, '-c', str(directory/'filter.c'), '-o', str(directory/'filter.o')],
                   cwd='/', env=ENV, stdin=subprocess.DEVNULL, check=True, timeout=90)
    obj = directory/'filter.o'
    info = obj.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size > 0 and info.st_nlink == 1,
         'Invalid compiled BPF object')
    obj.chmod(0o644)


@contextlib.contextmanager
def runtime_lock(runtime):
    fd = os.open(runtime/'update.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077 and st.st_nlink == 1,
             'Unsafe root update lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def publish(stage, target):
    """Atomic exchange in root-owned runtime; no window without trusted files."""
    libc = ctypes.CDLL(None, use_errno=True)
    if os.path.lexists(target):
        protected_directory(target)
        flags = 2  # RENAME_EXCHANGE
    else:
        flags = 1  # RENAME_NOREPLACE
    rc = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(target), flags)
    if rc:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    syncdir(target.parent)


def executable_cache(runtime):
    # A separate root-only test runtime remains self-contained.
    cache = CACHE if Path(runtime) == RUN else Path(runtime)
    protected_directory(cache)
    need(not os.statvfs(cache).f_flag & os.ST_NOEXEC,
         'Protected executable cache is on a noexec filesystem: ' + str(cache))
    return cache


def verify_materialized(record, artifacts, runtime=RUN):
    """Check the exact protected copy, including modes; never trust a user path."""
    target = protected_directory(executable_cache(runtime)/'trusted')
    for folder in ('controller', 'bin'):
        protected_directory(target/folder)
    expected = dict(artifacts, **{'trust.json': (canonical(record), 0o600)})
    for name, (data, mode) in expected.items():
        path = target/name
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == mode and info.st_size == len(data),
             'Unsafe protected artifact: ' + str(path))
        need(path.read_bytes() == data, 'Protected artifact differs: ' + str(path))
    object_path = target/'controller/filter.o'
    obj = object_path.lstat()
    need(stat.S_ISREG(obj.st_mode) and obj.st_uid == 0 and obj.st_nlink == 1 and
         stat.S_IMODE(obj.st_mode) == 0o644 and 0 < obj.st_size <= MAX_SOURCE,
         'Unsafe protected BPF object')
    checksum = target/'controller/filter.sha256'
    info = checksum.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
         stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 65,
         'Unsafe protected BPF checksum')
    need(checksum.read_bytes() == (sha(object_path.read_bytes())+'\n').encode('ascii'),
         'Protected BPF object differs')
    # Reject unexpected copies, including stale update candidates. Only the
    # bootstrap may create the protected runtime tree.
    expected_paths = set(expected) | {'controller/filter.o','controller/filter.sha256','controller','bin'}
    need({str(p.relative_to(target)) for p in target.rglob('*')} == expected_paths,
         'Unexpected protected runtime content')
    return target


def require_idle_publication(runtime):
    """Never exchange controller/BPF/binary copies while a session may use them."""
    runs = runtime/'runs'
    if os.path.lexists(runs):
        protected_directory(runs)
        need(not any(runs.iterdir()), 'Controller session markers remain; refusing runtime exchange')
    # Unit startup always uses RUN. A separate root-only test runtime must not
    # inspect or change the real host controller.
    if runtime != RUN:
        return
    def output(args):
        return subprocess.run(args, cwd='/', env=ENV, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=30, check=True).stdout
    active = output(['/usr/bin/systemctl', 'list-units', '--all', '--state=active,activating,deactivating,reloading',
                     '--no-legend', '--plain', 'castom-firefox*-*.service'])
    need(not active.strip(), 'Managed services remain; refusing runtime exchange')
    namespaces = output(['/usr/bin/ip', 'netns', 'list'])
    # The broker intentionally retains empty namespaces after a stopped session.
    for line in namespaces.splitlines():
        if not line.strip():continue
        name=line.split()[0]
        if name.startswith('castom-firefox'):
            need(re.fullmatch(r'castom-firefox4-[a-z][a-z0-9-]{0,19}',name), 'Unexpected managed namespace')
            need(not output(['/usr/bin/ip','netns','pids',name]).strip(), 'Managed namespace still has processes')
    for pin in (PIN, LEGACY_PIN):
        if os.path.lexists(pin):
            protected_directory(pin)
            need(not any(pin.iterdir()), 'Managed BPF pins remain; refusing runtime exchange')


def materialize(record, runtime=RUN):
    """Prepare verified root runtime only; never execute a user artifact as root."""
    need(os.geteuid() == 0, 'Trusted runtime preparation requires root')
    validate_record(record)
    runtime = protected_directory(Path(runtime))
    cache = executable_cache(runtime)
    # Keep runtime serialization separate from any user session lock.
    with runtime_lock(runtime):
        artifacts = verify_artifacts(record)
        # A normal restart may need to reap old sessions. Reuse an exact,
        # verified copy without exchanging it while those sessions exist.
        try:
            return verify_materialized(record, artifacts, runtime)
        except (OSError, ValueError):
            require_idle_publication(runtime)
        with tempfile.TemporaryDirectory(prefix='.trusted-', dir=cache) as temp:
            stage = Path(temp)/'new'
            stage.mkdir(mode=0o755)
            for name in ('controller', 'bin'):
                (stage/name).mkdir(mode=0o755)
                (stage/name).chmod(0o755)
            for name, (data, mode) in artifacts.items():
                write_new(stage/name, data, mode)
            # Never compile from the mutable project path.
            compile_bpf(stage/'controller')
            write_new(stage/'controller/filter.sha256', (sha((stage/'controller/filter.o').read_bytes())+'\n').encode('ascii'), 0o600)
            write_new(stage/'trust.json', canonical(record), 0o600)
            for p in (stage/'controller', stage/'bin', stage):
                syncdir(p)
            stage.chmod(0o755)
            # Invalidate any previous trial before replacing trusted runtime.
            # The root lock prevents a concurrent broker start/trial operation.
            (runtime/'update-probe.json').unlink(missing_ok=True)
            (cache/'sing-box.candidate').unlink(missing_ok=True)
            publish(stage, cache/'trusted')
    return cache/'trusted'


def render_unit(record, reviewed_bootstrap, expected_sha256):
    """The caller must verify reviewed_bootstrap against an independent pin.

    Return unit bytes only. Do not write/enable a service here. A base64
    payload avoids systemd shell quoting; systemd never invokes a shell.
    The leading ':' disables systemd environment substitution in ExecStartPre.
    """
    validate_record(record)
    need(isinstance(reviewed_bootstrap, bytes) and 0 < len(reviewed_bootstrap) <= 64 * 1024,
         'Invalid reviewed bootstrap')
    need(isinstance(expected_sha256, str) and HEX.fullmatch(expected_sha256) and
         sha(reviewed_bootstrap) == expected_sha256 and record['sources']['bootstrap.py'] == expected_sha256,
         'Bootstrap SHA-256 mismatch')
    encoded_code = base64.b64encode(reviewed_bootstrap).decode('ascii')
    encoded_record = base64.b64encode(canonical(record)).decode('ascii')
    project = record['project']
    lines = [
        '[Unit]', 'Description=Castom Firefox restricted network controller',
        'After=local-fs.target', f'RequiresMountsFor=/sys/fs/bpf {project}/data',
        '', '[Service]', 'Type=simple', 'User=root', 'Group=root', 'UMask=0077',
        'RuntimeDirectory=castom-firefoxd', 'RuntimeDirectoryMode=0755',
        'RuntimeDirectoryPreserve=yes', 'CacheDirectory=castom-firefoxd',
        'CacheDirectoryMode=0755', 'Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin',
        'Environment=CF_TRUST=' + encoded_record,
        'ExecStartPre=:/usr/bin/python3 -I -B -c "import base64;exec(compile(base64.b64decode(\'' + encoded_code + '\'),\'<systemd-trusted-bootstrap>\',\'exec\'))"',
        'ExecStart=/usr/bin/python3 -I -B ' + str(LIB/'daemon.py'),
        'Restart=on-failure', 'RestartSec=2', 'NoNewPrivileges=yes', 'LimitCORE=0',
        '', '[Install]', 'WantedBy=multi-user.target', '',
    ]
    return '\n'.join(lines).encode('ascii')


def main():
    need(os.geteuid() == 0, 'Run only from the reviewed root-owned systemd unit')
    # CF_TRUST is authoritative only because systemd loads it from its protected unit.
    raw = base64.b64decode(os.environ['CF_TRUST'], validate=True)
    need(len(raw) <= 16 * 1024, 'Trust record too large')
    materialize(json.loads(raw))
    print('PASS: pinned controller artifacts copied to protected runtime', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: trusted runtime preparation failed: ' + str(exc))
