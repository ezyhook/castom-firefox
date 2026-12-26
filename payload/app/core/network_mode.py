"""Versioned per-profile network contract; pure data only.

The caller must validate the complete profile and hold the existing session
and network locks when changing a mode. RPC capability/status checks here
are not substitutes for privileged unit, namespace, or BPF verification.
"""
from dns_settings import settings

NETWORK_CONTRACT = 1
NETWORK_MODES = ('socks', 'tun')
UDP_CONTRACT = 1
UDP_MODES = ('off', 'uot-v2')


def udp_mode(data):
    mode=network_mode(data)
    udp=data.get('udp_mode','off')
    if type(udp) is not str or udp not in UDP_MODES or (udp!='off' and mode!='tun'):
        raise ValueError('UDP requires explicit TUN UoT v2 mode')
    return udp


def http3_enabled(data):
    """Browser-only opt-in; it never grants an additional network capability."""
    udp = udp_mode(data)
    enabled = data.get('http3', False)
    if type(enabled) is not bool:
        raise ValueError('Invalid HTTP/3 opt-in')
    if enabled and udp != 'uot-v2':
        raise ValueError('HTTP/3 requires TUN with UDP over TCP v2')
    return enabled


def supports_udp(ping):
    return (supports_tun(ping) and type(ping.get('udp_contract')) is int
            and ping['udp_contract']==UDP_CONTRACT and ping.get('udp_modes')==list(UDP_MODES))



def validate_mode(mode):
    if type(mode) is not str or mode not in NETWORK_MODES:
        raise ValueError('Invalid network mode')
    return mode


def network_mode(data):
    if type(data) is not dict:
        raise ValueError('Invalid network settings')
    return validate_mode(data.get('network_mode', 'socks'))


def edit_mode(profile, requested, *, verify_idle):
    """Return a copy; keep absent legacy SOCKS and preserve mode on edits.

    The caller holds the session and network locks through idle verification
    and the atomic profile write. An idle RPC failure must propagate.
    """
    previous = network_mode(profile)
    result = dict(profile)
    if requested is None:
        http3_enabled(result)
        return result
    wanted = validate_mode(requested)
    if wanted != previous:
        verify_idle()
        # Explicit SOCKS after TUN is distinct from an old absent field:
        # its preferences must reset the persistent Firefox TRR overrides.
        result['network_mode'] = wanted
    http3_enabled(result)
    return result


def supports_tun(ping):
    if type(ping) is not dict:
        return False
    version = ping.get('network_contract')
    modes = ping.get('network_modes')
    return (type(version) is int and version == NETWORK_CONTRACT
            and type(modes) is list and len(modes) == len(NETWORK_MODES)
            and all(type(mode) is str for mode in modes)
            and set(modes) == set(NETWORK_MODES))


def start_fields(profile, ping):
    """Build only the network-mode extension to an existing start RPC."""
    mode = network_mode(profile)
    udp = udp_mode(profile)
    http3_enabled(profile)
    if mode == 'socks':
        # The legacy controller must continue receiving its exact old request.
        return {}
    if not supports_tun(ping):
        raise ValueError('Controller does not support TUN network contract 1')
    extension={'network_mode': 'tun'}
    if udp!='off':
        if not supports_udp(ping):
            raise ValueError('Controller does not support UDP contract 1')
        extension['udp_mode']=udp
    return extension


def start_order(mode):
    parts = ('dns', 'relay-host', 'relay-netns')
    if validate_mode(mode) == 'tun':
        parts += ('tun',)
    return parts + ('browser',)


def stop_order(mode):
    return tuple(reversed(start_order(mode)))


def check_active_status(profile, status):
    """Check the shape of an already authenticated active session response.

    Never use a status snapshot as proof of idle, ownership, or readiness.
    The controller must establish these independently under its own locks.
    """
    expected_mode = network_mode(profile)
    expected_udp = udp_mode(profile)
    if type(status) is not dict:
        raise ValueError('Invalid session status')
    if status.get('managed') is not True or status.get('browser_present') is not True:
        raise ValueError('Managed browser session not active')
    if network_mode(status) != expected_mode or udp_mode(status)!=expected_udp:
        raise ValueError('Managed session network mode mismatch')
    if expected_udp!='off' and status.get('udp_verified_at_start') is not True:
        raise ValueError('Managed UDP readiness not verified')
    services = status.get('services')
    required = set(start_order(expected_mode))
    if type(services) is not dict or not required <= services.keys():
        raise ValueError('Missing managed service status')
    if any(services[name] != 'active' for name in required):
        raise ValueError('Required managed service not active')
    extra = services.keys() - required
    if extra:
        # A TUN-aware controller may report the unused component as inactive.
        if expected_mode != 'socks' or extra != {'tun'} or services['tun'] != 'inactive':
            raise ValueError('Unexpected managed service status')


def network_preferences(profile):
    """Network-only Firefox overlay, including explicit mode-switch resets."""
    mode = network_mode(profile)
    dns, ip_mode = settings(profile)
    transparent = mode == 'tun'
    port = '' if dns['port'] == 443 else ':' + str(dns['port'])
    uri = 'https://' + dns['host'] + port + dns['path'] if transparent else ''
    return {
        'network.proxy.type': 0 if transparent else 1,
        'network.proxy.socks': '' if transparent else '127.0.0.1',
        'network.proxy.socks_port': 0 if transparent else 1080,
        'network.proxy.socks_version': 5,
        'network.proxy.socks_remote_dns': not transparent,
        'network.proxy.socks5_remote_dns': not transparent,
        'network.proxy.no_proxies_on': '',
        'network.proxy.http': '',
        'network.proxy.ssl': '',
        'network.trr.mode': 3 if transparent else 5,
        'network.trr.uri': uri,
        'network.trr.custom_uri': uri,
        'network.trr.bootstrapAddr': dns['ip'] if transparent else '',
        'network.trr.excluded-domains': '',
        'network.dns.disableIPv6': transparent and ip_mode == 'ipv4',
        'network.dns.disablePrefetch': True,
        'network.prefetch-next': False,
        'network.http.speculative-parallel-limit': 0,
        'network.http.http3.enable': http3_enabled(profile),
        'network.captive-portal-service.enabled': False,
        'network.connectivity-service.enabled': False,
        'network.manage-offline-status': False,
        'media.peerconnection.enabled': False,
    }
