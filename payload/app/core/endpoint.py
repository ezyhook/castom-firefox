"""Resolve only the proxy's own hostname, using an explicit direct bootstrap DoH.
No system DNS fallback; HTTPS validates the service certificate and proxy TLS name.
"""
import ipaddress
import json
import subprocess
from urllib.parse import urlencode
from proxies import validate, credentials


def resolve(host, *, timeout=15):
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        pass
    timeout=min(15,float(timeout))
    if not 0 < timeout <= 15:
        raise ValueError('Proxy resolution deadline expired')
    network_timeout=min(12,timeout)
    # Numeric TCP destination and explicit certificate hostname. No local DNS.
    url='https://cloudflare-dns.com/dns-query?'+urlencode({'name':host,'type':'A'})
    try:
        p=subprocess.run(['/usr/bin/curl','-q','--proxy','','--noproxy','*',
                          '--resolve','cloudflare-dns.com:443:1.1.1.1',
                          '--proto','=https','--connect-timeout',str(min(5,network_timeout)),
                          '--max-time',str(network_timeout),
                          '--max-filesize','65536','--silent','--fail',
                          '-H','accept: application/dns-json',url],
                         env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                         capture_output=True,text=True,timeout=timeout,check=True)
        response=json.loads(p.stdout)
        if response.get('Status')!=0: raise ValueError()
        for a in response.get('Answer',[]):
            if a.get('type')==1:
                return str(ipaddress.IPv4Address(a['data']))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        pass
    raise ValueError('Bootstrap DoH failed: supply a numeric IPv4 proxy address or check connectivity')


def prepare(item, secret, *, timeout=15):
    v=validate(*(item[k] for k in ('name','kind','host','port','auth')))
    auth=credentials(secret['user'],secret['password'],v['kind']) if v['auth'] else None
    return {'kind':v['kind'],'host':v['host'],'ip':resolve(v['host'],timeout=timeout),
            'port':v['port'],'credentials':auth}
