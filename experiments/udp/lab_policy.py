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
NATIVE_PORT = 1082


def uot_outbound():
    return {
        'type': 'socks', 'tag': 'protected', 'server': '127.0.0.1',
        'server_port': OUT_PORT, 'version': '5', 'network': 'udp',
        'udp_over_tcp': {'enabled': True, 'version': 2},
    }


def config(role, *, native_tail=False):
    """Use a controlled native SOCKS5 tail only inside the receiver namespace."""
    if type(native_tail) is not bool or (role == 'native' and not native_tail):
        raise ValueError('Native tail must be explicitly selected')
    if role == 'client':
        inbound = {
            'type': 'tun', 'tag': 'lab-in', 'interface_name': TUN,
            'address': deepcopy(TUN_ADDRESSES), 'mtu': 1400,
            'stack': 'gvisor', 'auto_route': False, 'dns_mode': 'disabled',
        }
    elif role in ('gateway', 'receiver', 'native'):
        inbound = {
            'type': 'socks', 'tag': 'lab-in', 'listen': '127.0.0.1',
            'listen_port': NATIVE_PORT if role == 'native' else IN_PORT,
        }
    else:
        raise ValueError('Unknown lab role')
    if role in ('client', 'gateway'):
        outbound = uot_outbound()
    elif role == 'receiver' and native_tail:
        # Keep UoT on the cross-namespace stream. The adapter alone creates
        # a native SOCKS5 association to the isolated local test peer.
        outbound = {
            'type': 'socks', 'tag': 'protected', 'server': '127.0.0.1',
            'server_port': NATIVE_PORT, 'version': '5', 'network': 'udp',
            'udp_over_tcp': False,
        }
    else:
        outbound = {'type': 'direct', 'tag': 'protected'}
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
