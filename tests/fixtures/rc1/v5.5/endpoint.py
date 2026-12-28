"""Resolve only the proxy's own hostname, using an explicit direct bootstrap DoH.
No system DNS fallback; HTTPS validates the service certificate and proxy TLS name.
"""
import ipaddress
import json
import subprocess
from urllib.parse import urlencode
from proxies import validate, credentials


def resolve(host):
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        pass
    # Numeric TCP destination and explicit certificate hostname. No local DNS.
    url='https://cloudflare-dns.com/dns-query?'+urlencode({'name':host,'type':'A'})
    try:
        p=subprocess.run(['/usr/bin/curl','-q','--proxy','','--noproxy','*',
                          '--resolve','cloudflare-dns.com:443:1.1.1.1',
                          '--proto','=https','--connect-timeout','5','--max-time','12',
                          '--max-filesize','65536','--silent','--fail',
                          '-H','accept: application/dns-json',url],
                         env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                         capture_output=True,text=True,timeout=15,check=True)
        response=json.loads(p.stdout)
        if response.get('Status')!=0: raise ValueError()
        for a in response.get('Answer',[]):
            if a.get('type')==1:
                return str(ipaddress.IPv4Address(a['data']))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        pass
    raise ValueError('Bootstrap DoH failed: supply a numeric IPv4 proxy address or check connectivity')


def prepare(item, secret):
    v=validate(*(item[k] for k in ('name','kind','host','port','auth')))
    auth=credentials(secret['user'],secret['password'],v['kind']) if v['auth'] else None
    return {'kind':v['kind'],'host':v['host'],'ip':resolve(v['host']),
            'port':v['port'],'credentials':auth}
