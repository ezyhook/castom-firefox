"""Experimental, independently confined TUN worker.

The desktop test runs as the normal user. Only fixed system tools and the
verified shared sing-box are invoked with sudo. The root controller's full
mount-alias audit and persistent lifecycle will be integrated separately.
"""
import hashlib
from pathlib import Path
import re

CAP_NET_ADMIN = 1 << 12
BIN = '/var/cache/castom-firefoxd/trusted/bin/sing-box'
NETNS = re.compile(r'cf-tun-probe-([0-9a-f]{12})')
MASK = re.compile(r'-?/[A-Za-z0-9_./@-]+')
REQUIRED = tuple(map(Path, ('/usr', '/etc', '/proc', '/sys', '/dev', '/run',
                            '/bin', '/sbin', '/lib', '/lib64', BIN)))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def below(path, parent):
    return path == parent or parent in path.parents


def names(ns):
    match = NETNS.fullmatch(ns)
    require(match is not None, 'Invalid disposable namespace token')
    return ns + '-worker.service', 'cf-tun-' + match[1]


def validate_mask(token):
    require(type(token) is str and MASK.fullmatch(token),
            'Unsupported worker mask syntax')
    path = Path(token.lstrip('-'))
    require(path.anchor == '/' and str(path) == token.lstrip('-')
            and path != Path('/') and '..' not in path.parts
            and not any(below(x, path) for x in REQUIRED),
            'Worker mask overlaps required paths')
    return path


def masks(value, home, project):
    """Reuse the already verified live host gateway's private path plan."""
    require(type(value) is str and value.split(), 'Empty verified gateway mask plan')
    paths = []
    for token in value.split() + ['/run/castom-firefoxd', '/run/netns']:
        validate_mask(token)
        if token not in paths:
            paths.append(token)
    mandatory = [Path(p) for p in paths if not p.startswith('-')]
    for private in (Path(home), Path(project), Path('/run/user')):
        require(any(below(private, mask) for mask in mandatory),
                'Private path not covered by the gateway mask plan: ' + str(private))
    return tuple(paths)


def properties(ns, mask_paths, runtime_max):
    unit, user = names(ns)
    require(type(runtime_max) is int and 60 <= runtime_max <= 300,
            'Invalid disposable worker lifetime')
    require(type(mask_paths) is tuple and bool(mask_paths), 'Invalid worker masks')
    for mask in mask_paths:
        validate_mask(mask)
    return unit, user, [
        'Type=exec', 'DynamicUser=yes', 'User=' + user, 'Group=' + user,
        'UMask=0077', 'KillMode=control-group', 'TimeoutStopSec=5s',
        f'RuntimeMaxSec={runtime_max}s', 'NoNewPrivileges=yes',
        'CapabilityBoundingSet=CAP_NET_ADMIN', 'AmbientCapabilities=CAP_NET_ADMIN',
        'RestrictNamespaces=yes', 'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK',
        'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateMounts=yes',
        'PrivatePIDs=yes', 'ProtectProc=invisible', 'PrivateTmp=disconnected',
        'InaccessiblePaths=' + ' '.join(mask_paths),
        'PrivateDevices=yes', 'BindPaths=/dev/net/tun',
        'DevicePolicy=closed', 'DeviceAllow=/dev/net/tun rw',
        'ProtectControlGroups=yes', 'ProtectKernelTunables=yes',
        'ProtectKernelModules=yes', 'ProtectKernelLogs=yes', 'ProtectClock=yes',
        'RestrictSUIDSGID=yes', 'MemoryMax=512M', 'TasksMax=64', 'LimitCORE=0',
        'IPAddressDeny=any', 'IPAddressAllow=127.0.0.1/32',
        'NetworkNamespacePath=/run/netns/' + ns,
        'LoadCredential=tun.json:/run/' + ns + '/tun.json',
    ], [BIN, 'run', '-c', '/run/credentials/' + unit + '/tun.json']


def parse_records(text, separator):
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition(separator)
        if sep:
            require(key not in result, 'Duplicate process/unit field: ' + key)
            result[key] = value.strip()
    return result


def gateway_mask_plan(result, cmd, profile, gateway_uid):
    """Resolve the managed gateway via the root-owned session generation.

    The controller may retain old fixed-name support, but a present generation
    marker is authoritative. Never select a service by wildcard or fall back
    from a malformed marker or an inactive token-owned unit.
    """
    require(type(profile) is str and re.fullmatch(r'[a-z][a-z0-9-]{0,19}', profile)
            and profile != 'test', 'Invalid gateway profile')
    require(type(gateway_uid) is int and gateway_uid > 0, 'Invalid gateway UID')
    directory = Path('/run/castom-firefoxd/runs') / profile
    marker = directory/'unit-generation'

    def generation():
        require(result('/usr/bin/env', 'LC_ALL=C', '/usr/bin/stat', '-c', '%F:%u:%a',
                       directory, root=True) == 'directory:0:755',
                'Unsafe managed gateway run directory')
        reply = cmd('/usr/bin/env','LC_ALL=C','/usr/bin/stat','-c','%F:%u:%a:%h:%s',
                    marker, root=True, check=False)
        if reply.returncode != 0:
            require('No such file or directory' in reply.stderr,
                    'Cannot inspect managed gateway generation')
            return None
        require(reply.stdout.strip() == 'regular file:0:600:1:25',
                'Unsafe managed gateway generation marker')
        value = cmd('/usr/bin/cat',marker,root=True).stdout
        require(re.fullmatch(r'[0-9a-f]{24}\n',value),
                'Invalid managed gateway generation marker')
        return value[:-1]

    token = generation()
    unit = 'castom-firefox4-dns-' + profile + ('-'+token if token is not None else '') + '.service'

    def snapshot():
        return parse_records(result('/usr/bin/systemctl','show','--no-pager',
                             '-p','Id','-p','LoadState','-p','ActiveState','-p','MainPID',
                             '-p','InvocationID','-p','ControlGroup','-p','DynamicUser','-p','User',
                             '-p','PrivatePIDs','-p','ProtectHome','-p','InaccessiblePaths',
                             unit,root=True),'=')

    info = snapshot()
    require(info.get('Id') == unit and info.get('LoadState') == 'loaded'
            and info.get('ActiveState') == 'active' and info.get('DynamicUser') == 'yes'
            and info.get('User') == 'cf-gw-'+profile and info.get('PrivatePIDs') == 'yes'
            and info.get('ProtectHome') == 'yes'
            and info.get('ControlGroup') == '/system.slice/'+unit,
            'Managed gateway unit identity or restrictions not verified')
    pid = info.get('MainPID','')
    invocation = info.get('InvocationID','')
    require(pid.isascii() and pid.isdecimal() and int(pid)>0
            and re.fullmatch(r'[0-9a-f]{32}',invocation) and invocation != '0'*32,
            'Missing managed gateway PID or invocation identity')
    proc = '/proc/'+pid
    process = parse_records(result('/usr/bin/cat',proc+'/status',root=True),':')
    require(list(map(int,process['Uid'].split())) == [gateway_uid]*4
            and int(process['CapEff'],16) == int(process['CapBnd'],16) == 0
            and process['NoNewPrivs'] == '1'
            and len(process['NSpid'].split()) >= 2 and process['NSpid'].split()[-1] == '1',
            'Managed gateway process identity or restrictions not verified')
    require(result('/usr/bin/cat',proc+'/cgroup',root=True) == '0::'+info['ControlGroup'],
            'Managed gateway cgroup membership not verified')
    require(info.get('InaccessiblePaths','').split(), 'Empty verified gateway mask plan')
    require(generation() == token and snapshot() == info,
            'Managed gateway changed during mask verification')
    return info['InaccessiblePaths']


def unit_identity(info, unit, user):
    require(info.get('ActiveState') == 'active' and info.get('DynamicUser') == 'yes'
            and info.get('User') == user and info.get('Group') == user
            and info.get('ControlGroup') == '/system.slice/' + unit,
            'Unexpected dynamic worker unit identity')
    pid = info.get('MainPID', '')
    invocation = info.get('InvocationID', '')
    require(pid.isascii() and pid.isdecimal() and int(pid) > 0
            and re.fullmatch(r'[0-9a-f]{32}', invocation)
            and invocation != '0'*32, 'Missing worker PID or invocation token')
    return int(pid), invocation


def process_identity(info, uid, gid, owner, gateway_uid):
    require(type(uid) is int and uid > 0 and uid not in (owner, gateway_uid)
            and type(gid) is int and gid > 0, 'Worker UID is not independent')
    require(list(map(int, info['Uid'].split())) == [uid]*4
            and list(map(int, info['Gid'].split())) == [gid]*4
            and set(map(int, info['Groups'].split())) <= {gid},
            'Unexpected worker IDs/groups')
    require(all(int(info[k], 16) == CAP_NET_ADMIN
                for k in ('CapEff', 'CapPrm', 'CapBnd'))
            and all(int(info[k], 16) & ~CAP_NET_ADMIN == 0
                    for k in ('CapInh', 'CapAmb')),
            'Worker capabilities exceed CAP_NET_ADMIN or are incomplete')
    require(info['NoNewPrivs'] == '1' and info['Seccomp'] == '2',
            'Worker privilege or syscall filter missing')
    nested = info['NSpid'].split()
    require(len(nested) >= 2 and nested[-1] == '1',
            'Private PID namespace not confirmed')


def check_filters(text):
    rows = [line.split() for line in text.splitlines() if line.strip()]
    for hook, name in (('cgroup_inet_ingress', 'sd_fw_ingress'),
                       ('cgroup_inet_egress', 'sd_fw_egress')):
        require(any(len(row) >= 3 and row[0].isdigit() and row[1] == hook
                    and row[-1] == name for row in rows), 'Missing TUN IP filter: ' + hook)
    require(any(len(row) >= 2 and row[0].isdigit() and row[1] == 'cgroup_device'
                for row in rows), 'Missing TUN device filter')


def identity_of(result, user):
    passwd = result('/usr/bin/getent', 'passwd', user)
    fields = passwd.split(':')
    require(len(fields) == 7 and fields[0] == user, 'Dynamic UID lookup failed')
    return int(fields[2]), int(fields[3])


def stat_identity(cmd, path, *, missing=False):
    reply = cmd('/usr/bin/env', 'LC_ALL=C', '/usr/bin/stat', '-Lc', '%d:%i', path,
                root=True, check=False)
    if reply.returncode == 0:
        value = reply.stdout.strip()
        require(re.fullmatch(r'[0-9]+:[0-9]+', value), 'Unexpected stat identity')
        return value
    require(missing and ('No such file or directory' in reply.stderr
                         or 'Not a directory' in reply.stderr),
            'Cannot verify masked path: ' + str(path))
    return None


def verify(result, cmd, *, ns, net_id, owner, gateway_uid, mask_paths, home,
           project, config_hash, host_namespaces, expected=None):
    """Verify live identity and actual filters before sending browser traffic."""
    unit, user = names(ns)

    def unit_info():
        return parse_records(result('/usr/bin/systemctl', 'show', '-p', 'ActiveState',
                             '-p', 'MainPID', '-p', 'InvocationID', '-p', 'DynamicUser',
                             '-p', 'User', '-p', 'Group', '-p', 'ControlGroup', unit), '=')

    info = unit_info()
    identity = unit_identity(info, unit, user)
    require(expected is None or identity == expected, 'Worker invocation changed')
    pid, _ = identity
    proc = '/proc/' + str(pid)
    uid, gid = identity_of(result, user)
    process_identity(parse_records(result('/usr/bin/cat', proc+'/status', root=True), ':'),
                     uid, gid, owner, gateway_uid)
    for kind in ('net', 'pid', 'mnt'):
        actual = result('/usr/bin/readlink', proc+'/ns/'+kind, root=True)
        require(re.fullmatch(kind+r':\[[0-9]+\]', actual)
                and actual != host_namespaces[kind]
                and (kind != 'net' or actual == net_id), 'Incorrect worker '+kind+' namespace')
    require(result('/usr/bin/readlink', proc+'/exe', root=True) == BIN,
            'Unexpected worker executable')
    cg = info['ControlGroup']
    require(result('/usr/bin/cat', proc+'/cgroup', root=True) == '0::'+cg,
            'Unexpected worker cgroup membership')
    check_filters(result('/usr/bin/env', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
                         'bpftool', 'cgroup', 'show', '/sys/fs/cgroup'+cg, root=True))
    for raw in (*mask_paths, str(home), str(project)):
        path = raw.lstrip('-')
        source = stat_identity(cmd, path, missing=raw.startswith('-'))
        if source is not None:
            guest = stat_identity(cmd, proc+'/root'+path, missing=True)
            require(guest != source, 'Private path still visible in TUN worker: '+path)
    require(stat_identity(cmd, '/dev') != stat_identity(cmd, proc+'/root/dev'),
            'Private device mount not confirmed')
    cmd('/usr/bin/test', '-c', proc+'/root/dev/net/tun', root=True)
    require(result('/usr/bin/stat', '-Lc', '%t:%T', '/dev/net/tun', root=True)
            == result('/usr/bin/stat', '-Lc', '%t:%T', proc+'/root/dev/net/tun', root=True),
            'Unexpected TUN device identity')
    credential = proc+'/root/run/credentials/'+unit+'/tun.json'
    require(result('/usr/bin/sha256sum', credential, root=True).split()[0] == config_hash,
            'Worker credential differs from verified configuration')
    require(unit_identity(unit_info(), unit, user) == identity,
            'Worker invocation changed during verification')
    return identity, uid


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()
