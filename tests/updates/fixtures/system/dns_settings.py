"""Strict data-only DoH settings, shared verbatim with the root broker."""
import ipaddress
import re

PRESETS = {
    'Cloudflare': {'ip':'1.1.1.1','host':'cloudflare-dns.com','port':443,'path':'/dns-query'},
    'Quad9': {'ip':'9.9.9.9','host':'dns.quad9.net','port':443,'path':'/dns-query'},
    'Google': {'ip':'8.8.8.8','host':'dns.google','port':443,'path':'/dns-query'},
    'AdGuard': {'ip':'94.140.14.14','host':'dns.adguard-dns.com','port':443,'path':'/dns-query'},
}


def validate_dns(value):
    if type(value) is not dict or set(value) != {'ip','host','port','path'}:
        raise ValueError('Invalid DoH fields')
    ip, host, port, path = (value[k] for k in ('ip','host','port','path'))
    if not isinstance(ip,str) or len(ip)>15:
        raise ValueError('DoH requires numeric IPv4')
    addr=ipaddress.IPv4Address(ip)
    if str(addr)!=ip or not addr.is_global or addr.is_multicast:
        raise ValueError('DoH requires public unicast IPv4')
    if not isinstance(host,str) or len(host)>253 or '.' not in host or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in host.split('.')) or re.fullmatch(r'[0-9.]+',host):
        raise ValueError('DoH requires TLS DNS hostname')
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('Invalid DoH port')
    if not isinstance(path,str) or not re.fullmatch(r'/[A-Za-z0-9._~/-]{0,255}',path) or path.startswith('//'):
        raise ValueError('Invalid DoH path (no query, fragment or credentials)')
    return dict(value)


def settings(c):
    dns=validate_dns(c.get('dns',PRESETS['Cloudflare']))
    mode=c.get('ip_mode','dual')
    if mode not in ('dual','ipv4'):
        raise ValueError('Invalid IP mode')
    return dns,mode


def apply_dns(config,dns,mode):
    dns,mode=settings({'dns':dns,'ip_mode':mode})
    strategy='ipv4_only' if mode=='ipv4' else 'prefer_ipv4'
    config['dns']={'servers':[{'type':'https','tag':'remote-dns','server':dns['ip'],
        'server_port':dns['port'],'path':dns['path'],'tls':{'enabled':True,'server_name':dns['host'],'insecure':False},'detour':'upstream'}], 'final':'remote-dns','strategy':strategy}
    rules=[{'inbound':'firefox-in','network':'udp','action':'reject'}]
    if mode=='ipv4':
        rules.append({'inbound':'firefox-in','ip_version':6,'action':'reject'})
    rules.append({'inbound':'firefox-in','action':'resolve','server':'remote-dns','strategy':strategy})
    if mode=='ipv4':
        # Only a resolved IPv4 destination may reach upstream. Reject everything else.
        rules.extend([{'inbound':'firefox-in','ip_cidr':['::/0'],'action':'reject'},
                      {'inbound':'firefox-in','ip_cidr':['0.0.0.0/0'],'action':'route','outbound':'upstream'},
                      {'inbound':'firefox-in','action':'reject'}])
    config['route']={'rules':rules,'final':'upstream','default_domain_resolver':'remote-dns'}
    return config
