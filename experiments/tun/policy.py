"""Experimental transparent inbound; deliberately no host egress configuration."""
from pathlib import Path
import ipaddress
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'payload/app/core'))
from dns_settings import settings

TUN = 'tun0'
SOCKS_PORT = 1080
IPV4 = '172.29.150.1/30'
IPV6 = 'fd45:fe8a:6270::1/126'
DNS_TARGET = '172.29.150.2'


def config(dns, mode):
    dns, mode = settings({'dns': dns, 'ip_mode': mode})
    strategy = 'ipv4_only' if mode == 'ipv4' else 'prefer_ipv4'
    addresses = [IPV4] + ([IPV6] if mode == 'dual' else [])
    rules = []
    if mode == 'ipv4':
        rules.append({'inbound': 'tun-in', 'ip_version': 6, 'action': 'reject'})
    rules.extend([
        {'inbound': 'tun-in', 'port': 53, 'action': 'hijack-dns'},
        {'inbound': 'tun-in', 'network': 'udp', 'action': 'reject'},
        {'inbound': 'tun-in', 'port': 853, 'action': 'reject'},
    ])
    return {
        'log': {'level': 'warn'},
        'inbounds': [{
            'type': 'tun', 'tag': 'tun-in', 'interface_name': TUN,
            'address': addresses, 'mtu': 1400, 'stack': 'gvisor',
            'auto_route': False, 'dns_mode': 'disabled',
        }],
        'outbounds': [{
            'type': 'socks', 'tag': 'protected', 'server': '127.0.0.1',
            'server_port': SOCKS_PORT, 'version': '5', 'network': 'tcp',
        }],
        'dns': {
            'servers': [{
                'type': 'https', 'tag': 'remote-dns', 'server': dns['ip'],
                'server_port': dns['port'], 'path': dns['path'],
                'tls': {'enabled': True, 'server_name': dns['host'], 'insecure': False},
                'detour': 'protected',
            }],
            'final': 'remote-dns', 'strategy': strategy, 'timeout': '8s',
        },
        'route': {'rules': rules, 'final': 'protected',
                  'default_domain_resolver': 'remote-dns'},
    }


def check_links(links, ready=False, mode='dual'):
    if mode not in ('ipv4', 'dual'):
        raise ValueError('Invalid IP mode')
    names = {link['ifname'] for link in links}
    if names != ({'lo', TUN} if ready else {'lo'}):
        raise ValueError('Unexpected namespace interfaces')
    if not ready:
        return
    tun = next(link for link in links if link['ifname'] == TUN)
    if 'UP' not in tun.get('flags', []):
        raise ValueError('TUN not up')
    expected = {ipaddress.ip_interface(IPV4)}
    if mode == 'dual':
        expected.add(ipaddress.ip_interface(IPV6))
    addresses = {ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                 for a in tun.get('addr_info', []) if a['family'] in ('inet', 'inet6')}
    # Kernel-generated link-local IPv6 is not a default-route-capable address.
    if mode == 'dual':
        addresses = {a for a in addresses if not a.ip.is_link_local}
    else:
        addresses = {a for a in addresses if a.version == 4 or not a.ip.is_link_local}
    if addresses != expected:
        raise ValueError('Unexpected TUN addresses')


def check_routes(routes4, routes6, mode):
    if mode not in ('ipv4', 'dual'):
        raise ValueError('Invalid IP mode')
    for routes, expected in ((routes4, True), (routes6, mode == 'dual')):
        if not expected:
            if routes:
                raise ValueError('Unexpected IPv6 default route')
            continue
        if (len(routes) != 1 or routes[0].get('dst') != 'default'
                or routes[0].get('dev') != TUN or routes[0].get('gateway')):
            raise ValueError('Default route is not exclusively through TUN')
