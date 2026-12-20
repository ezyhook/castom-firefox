#!/usr/bin/python3 -I
"""Explicit layout-2 binary administration from the protected runtime.

The systemd unit is the persistent trust anchor. No privileged operation
imports project code, writes into the project or executes sing-box as root.
"""
import contextlib
import fcntl
import importlib.util
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = Path('/run/castom-firefoxd')
CACHE = Path('/var/cache/castom-firefoxd')
LIB = CACHE/'trusted/controller'
UNIT = Path('/etc/systemd/system/castom-firefoxd.service')
SERVICE = UNIT.name
CAND = CACHE/'sing-box.candidate'
PROOF = RUN/'update-probe.json'
TRUST = CACHE/'trusted/trust.json'
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def protected(path, directory=False):
    for item in (path, *path.parents):
        st = item.lstat()
        want_dir = item != path or directory
        need((stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode)) and
             st.st_uid == 0 and not st.st_mode & 0o022 and (want_dir or st.st_nlink == 1),
             'Unsafe protected path: '+str(item))
    return path


def read_root(path, maximum, mode=None):
    protected(path)
    with path.open('rb') as f:
        st = os.fstat(f.fileno())
        need(0 < st.st_size <= maximum and (mode is None or stat.S_IMODE(st.st_mode) == mode),
             'Unexpected protected file: '+str(path))
        data = f.read(maximum+1)
    need(len(data) == st.st_size, 'Protected file changed: '+str(path))
    return data


def bootstrap():
    # The bootstrap itself is a pinned controller artifact, copied at startup.
    # Import from the protected runtime only, never from the user's checkout.
    path = protected(LIB/'bootstrap.py')
    sys.dont_write_bytecode=True
    spec = importlib.util.spec_from_file_location('cf_runtime_bootstrap', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def systemctl(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], cwd='/', env=ENV,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          check=True, timeout=90).stdout.strip()


def selected_unit(expected):
    need(read_root(UNIT, 128*1024, 0o644) == expected, 'Unexpected systemd authorization unit')
    need(systemctl('show', SERVICE, '-p', 'FragmentPath', '--value') == str(UNIT),
         'Unexpected controller unit location')
    need(not systemctl('show', SERVICE, '-p', 'DropInPaths', '--value'), 'Unexpected controller unit overrides')
    need(systemctl('show', SERVICE, '-p', 'NeedDaemonReload', '--value') == 'no',
         'Controller unit needs daemon-reload before administration')


def unit_for(runtime, record, code):
    digest = runtime.sha(code)
    need(record['sources']['bootstrap.py'] == digest, 'Bootstrap source differs from authorization')
    return runtime.render_unit(record, code, digest)


def current(runtime, uid):
    raw = read_root(TRUST, 16*1024, 0o600)
    record = runtime.validate_record(json.loads(raw))
    need(record['uid'] == uid and raw == runtime.canonical(record), 'Unauthorized or noncanonical trust record')
    code = read_root(LIB/'bootstrap.py', 64*1024, 0o644)
    unit = unit_for(runtime, record, code)
    selected_unit(unit)
    need(systemctl('is-active', SERVICE) == 'active', 'Controller is not active')
    runtime.verify_materialized(record, runtime.verify_artifacts(record))
    return record, code, unit


@contextlib.contextmanager
def administration_lock():
    protected(RUN, True)
    fd = os.open(RUN/'admin.lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077 and st.st_nlink == 1,
             'Unsafe administrator lock')
        fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def replace_root(runtime, path, data, mode):
    protected(path.parent, True)
    if os.path.lexists(path):
        protected(path)
    fd, temp = tempfile.mkstemp(prefix='.castom-update-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(temp, path)
        runtime.syncdir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def stage(runtime, record, digest):
    need(isinstance(digest, str) and runtime.HEX.fullmatch(digest) and digest != record['active'],
         'Expected a different content-addressed candidate SHA-256')
    with runtime.data_fd(record['project'], record['uid']) as fd:
        data = runtime.read_pinned(fd, 'bin/'+digest, record['uid'], digest, runtime.MAX_BINARY)
    need(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'\x3e\x00',
         'Expected Linux amd64 ELF')
    PROOF.unlink(missing_ok=True)
    replace_root(runtime, CAND, data, 0o755)
    return digest


def authorized_change(runtime, record, action, digest=None):
    if action in ('activate','activate-uot'):
        need(isinstance(digest, str) and runtime.HEX.fullmatch(digest) and digest != record['active'],
             'Expected tested candidate SHA-256')
        data = read_root(CAND, runtime.MAX_BINARY, 0o755)
        proof = json.loads(read_root(PROOF, 4096, 0o600))
        uot = action == 'activate-uot'
        need(type(proof) is dict and proof.get('sha256') == digest == runtime.sha(data) and
             proof.get('authorization') == runtime.sha(runtime.canonical(record)) and
             proof.get('udp_mode') == ('uot-v2' if uot else 'off') and
             proof.get('udp_verified') is uot and
             proof.get('network_modes') == ['socks','tun'],
             'Candidate has not passed the protected trial for this authorization')
        stamp = proof.get('time')
        need(type(stamp) is int and 0 <= time.time()-stamp <= 86400, 'Trial expired')
        target = digest
    elif action == 'rollback':
        need(digest is None and record['previous'] is not None, 'No authorized previous binary')
        target = record['previous']
    else:
        raise ValueError('Unknown authorization change')
    new = runtime.validate_record(dict(record, active=target, previous=record['active']))
    # Verify both the new active and retained rollback bytes BEFORE any stop.
    runtime.verify_artifacts(new)
    return new


def verify_started(runtime, record, code):
    selected_unit(unit_for(runtime, record, code))
    runtime.verify_materialized(record, runtime.verify_artifacts(record))
    user = pwd.getpwuid(record['uid'])
    snippet = '''import json,socket,struct,sys
with socket.socket(socket.AF_UNIX) as s:
 s.settimeout(2);s.connect('/run/castom-firefoxd/control.sock')
 assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==0
 s.sendall(b'{"op":"ping"}\\n');reply=json.loads(s.makefile('rb').readline(65537));assert reply['ok']
 r=reply['result'];assert r['uid']==int(sys.argv[1]) and r['storage_layout']==2 and r['updates']=='runtime'
 assert r['version']=='5.5' and r['project']==sys.argv[4]
 assert r['active_sha256']==sys.argv[2] and r['previous_sha256']==json.loads(sys.argv[3])'''
    for _ in range(40):
        try:
            subprocess.run(['/usr/bin/setpriv',f'--reuid={record["uid"]}',f'--regid={user.pw_gid}',
                            '--init-groups','--','/usr/bin/python3','-I','-c',snippet,str(record['uid']),
                            record['active'],json.dumps(record['previous']),record['project']], cwd='/', env=ENV,
                           stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=5)
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            time.sleep(.25)
    raise ValueError('New controller API authorization not verified')


def switch(runtime, old, new, code, old_unit):
    """Called under admin.lock. The broker cannot start a session until released.

    Unit replacement is durable and atomic. A crash leaves one authorized
    record (old or new); boot materializes only that record. For ordinary
    errors restore the old unit and verify the restarted service.
    """
    new_unit = unit_for(runtime, new, code)
    attempted=False
    try:
        with runtime.runtime_lock(RUN):
            selected_unit(old_unit)
            runtime.require_idle_publication(RUN)
            # Do not stop or change authorization if a source changed after trial.
            runtime.verify_artifacts(old);runtime.verify_artifacts(new)
            attempted=True
            systemctl('stop', SERVICE)
            runtime.require_idle_publication(RUN)
            need(read_root(UNIT,128*1024,0o644)==old_unit,'Authorization changed before switch')
            replace_root(runtime,UNIT,new_unit,0o644)
            systemctl('daemon-reload')
        # ExecStartPre takes update.lock; release it before starting systemd.
        systemctl('start', SERVICE)
        verify_started(runtime,new,code)
    except BaseException:
        if not attempted:raise
        try:
            with runtime.runtime_lock(RUN):
                runtime.require_idle_publication(RUN)
                need(read_root(UNIT,128*1024,0o644) in (old_unit,new_unit),
                     'Authorization changed during rollback')
                systemctl('stop', SERVICE)
                replace_root(runtime,UNIT,old_unit,0o644)
                systemctl('daemon-reload')
            systemctl('start', SERVICE)
            verify_started(runtime,old,code)
        except BaseException:
            print('REVIEW: restart recovery not verified; retained systemd authorization requires administrator review',file=sys.stderr)
            raise
        raise
    # Runtime publication also invalidates trial evidence. No user data removed.
    PROOF.unlink(missing_ok=True);CAND.unlink(missing_ok=True)


def caller_uid(env):
    # Polkit also supplies SUDO_UID for compatibility with sudo.
    values = [env[key] for key in ('PKEXEC_UID','SUDO_UID') if key in env]
    need(values and all(v.isascii() and v.isdecimal() for v in values)
         and len(set(values))==1, 'Missing, invalid or conflicting authenticated caller UID')
    uid=int(values[0])
    need(uid>0,'Run from the authorized desktop user')
    return uid


def main():
    need(os.geteuid()==0 and HERE==LIB,'Use the protected administrator via pkexec or sudo')
    uid=caller_uid(os.environ)
    args=sys.argv[1:];need(args and ((args[0] in ('stage','activate','activate-uot') and len(args)==2) or
                                    (args[0] in ('rollback','status') and len(args)==1)),
                           'Usage: admin.py stage SHA256 | activate SHA256 | activate-uot SHA256 | rollback | status')
    os.umask(0o077)
    runtime=bootstrap()
    with administration_lock():
        record,code,unit=current(runtime,uid)
        if args[0]=='status':
            print('PASS: protected administrator; active SHA256:',record['active']);return
        with runtime.runtime_lock(RUN):
            runtime.require_idle_publication(RUN)
            if args[0]=='stage':
                print('PASS: protected candidate staged:',stage(runtime,record,args[1]));return
            new=authorized_change(runtime,record,args[0],args[1] if len(args)==2 else None)
        switch(runtime,record,new,code,unit)
        print('PASS: persistent sing-box authorization changed:',new['active'])


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: '+str(exc))
