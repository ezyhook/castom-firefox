"""Pure configuration model used by user-side offline sing-box checks.

No privileged controller code is imported. Parity with the protected model
is checked by regression tests.
"""
import ipaddress
import json
import re
from pathlib import Path
import dns_settings as _dns

CORE = Path(__file__).resolve().parent


def require(ok, text):
    if not ok:
        raise ValueError(text)


def endpoint(value):
    require(type(value) is dict and set(value)=={'kind','host','ip','port','credentials'}, 'Invalid endpoint')
    kind,host,ip,port,secret=(value[k] for k in ('kind','host','ip','port','credentials'))
    require(kind in ('SOCKS5','HTTP','HTTPS'), 'Invalid proxy protocol')
    require(isinstance(ip,str) and len(ip)<=15, 'IPv4 endpoint required')
    addr=ipaddress.IPv4Address(ip)
    require(str(addr)==ip and not (addr.is_unspecified or addr.is_multicast or addr.is_reserved or addr.is_link_local or addr in ipaddress.IPv4Network('0.0.0.0/8') or addr==ipaddress.IPv4Address('255.255.255.255')), 'Invalid upstream IPv4')
    require(isinstance(host,str) and 0<len(host)<=253, 'Invalid proxy hostname')
    try:
        literal=ipaddress.IPv4Address(host)
    except ValueError:
        require('.' in host and not re.fullmatch(r'[0-9.]+',host) and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x) for x in host.split('.')), 'Invalid proxy hostname')
    else:
        require(literal==addr,'Numeric proxy address mismatch')
    require(type(port) is int and 1<=port<=65535, 'Invalid proxy port')
    if secret is not None:
        require(type(secret) is dict and set(secret)=={'user','password'}, 'Invalid credentials')
        for key in ('user','password'):
            v=secret[key]
            require(isinstance(v,str) and 0<len(v)<=(255 if key=='user' else 1024) and all(32<=ord(c)!=127 for c in v), 'Invalid credentials')
            try:
                encoded=v.encode('utf-8')
            except UnicodeError:
                raise ValueError('Invalid credential encoding') from None
            if kind=='SOCKS5': require(len(encoded)<=255,'SOCKS5 credential too long')
        require(':' not in secret['user'],'Invalid username')
    return value


def gateway_config(ep, gateway, dns=None, ip_mode="dual"):
    endpoint(ep)
    c=json.loads((CORE/'dns-template.json').read_text())
    c['log']={'disabled':True}
    c['inbounds'][0]['listen_port']=gateway
    out={'type':'socks' if ep['kind']=='SOCKS5' else 'http','tag':'upstream','server':ep['ip'],'server_port':ep['port']}
    if ep['kind']=='SOCKS5': out.update(version='5',network='tcp')
    if ep['kind']=='HTTPS': out['tls']={'enabled':True,'server_name':ep['host'],'insecure':False}
    if ep['credentials'] is not None:
        out.update(username=ep['credentials']['user'],password=ep['credentials']['password'])
    c['outbounds']=[out]
    return _dns.apply_dns(c,_dns.PRESETS['Cloudflare'] if dns is None else dns,ip_mode)
