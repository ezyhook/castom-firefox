"""Fixed UDP-over-TCP laboratory policy; never installed in a real profile."""

from copy import deepcopy

TUN = 'tun0'
TUN_ADDRESSES = ['172.29.150.1/30', 'fd45:fe8a:6270::1/126']
TARGETS = ('198.18.0.42', '2001:db8:42::42')
TARGET_CIDRS = (TARGETS[0] + '/32', TARGETS[1] + '/128')
ECHO_PORT = 19042
DENIED_PORT = ECHO_PORT + 1
IN_PORT = 1080
OUT_PORT = 1081


def uot_outbound():
    return {
        'type': 'socks', 'tag': 'protected', 'server': '127.0.0.1',
        'server_port': OUT_PORT, 'version': '5', 'network': 'udp',
        'udp_over_tcp': {'enabled': True, 'version': 2},
    }


def config(role):
    """Three separate instances; only receiver may create a real UDP socket."""
    if role == 'client':
        inbound = {
            'type': 'tun', 'tag': 'lab-in', 'interface_name': TUN,
            'address': deepcopy(TUN_ADDRESSES), 'mtu': 1400,
            'stack': 'gvisor', 'auto_route': False, 'dns_mode': 'disabled',
        }
    elif role in ('gateway', 'receiver'):
        inbound = {
            'type': 'socks', 'tag': 'lab-in', 'listen': '127.0.0.1',
            'listen_port': IN_PORT,
        }
    else:
        raise ValueError('Unknown lab role')
    outbound = uot_outbound() if role != 'receiver' else {
        'type': 'direct', 'tag': 'protected',
    }
    return {
        'log': {'level': 'info'},
        'inbounds': [inbound],
        'outbounds': [outbound],
        'route': {
            'rules': [
                {'inbound': 'lab-in', 'network': 'udp',
                 'ip_cidr': list(TARGET_CIDRS), 'port': ECHO_PORT,
                 'action': 'route', 'outbound': 'protected'},
                {'action': 'reject'},
            ],
            'final': 'protected',
        },
    }
