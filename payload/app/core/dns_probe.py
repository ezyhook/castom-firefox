"""Check a DoH server through a RUNNING profile's gateway. No direct fallback.
This tests HTTPS/DoH reachability, not the gateway's actual DNS configuration.
"""
import argparse
import http.client
import ipaddress
import secrets
import socket
import subprocess
import struct
import time
from dns_settings import validate_dns
from dns_catalog import Catalogue
from rpc import call


def read_exact(sock,size):
    chunks=bytearray()
    while len(chunks)<size:
        part=sock.recv(size-len(chunks))
        if not part: raise ValueError('SOCKS connection closed')
        chunks.extend(part)
    return bytes(chunks)


def socks_connect(sock,ip,port):
    sock.sendall(b'\x05\x01\x00')
    if read_exact(sock,2)!=b'\x05\x00': raise ValueError('Invalid SOCKS greeting')
    sock.sendall(b'\x05\x01\x00\x01'+ipaddress.IPv4Address(ip).packed+struct.pack('!H',port))
    ver,result,rsv,atyp=read_exact(sock,4)
    if ver!=5 or rsv!=0 or result: raise ValueError('SOCKS CONNECT rejected (code %s)'%result)
    length={1:4,4:16}.get(atyp)
    if atyp==3: length=read_exact(sock,1)[0]
    if length is None: raise ValueError('Invalid SOCKS address type')
    read_exact(sock,length+2)


def dns_query():
    ident=secrets.randbelow(65536)
    return struct.pack('!6H',ident,0x0100,1,0,0,0)+b'\x07example\x03com\x00\x00\x01\x00\x01'


def validate_reply(query,response):
    if len(response)<12: raise ValueError('Short DNS reply')
    ident,flags,qd,an,_,_=struct.unpack('!6H',response[:12])
    if response[:2]!=query[:2] or not flags&0x8000 or flags&0x0200 or flags&0x000f or qd!=1 or an<1:
        raise ValueError('DNS query failed (rcode=%s, answers=%s)'%(flags&15,an))
    if response[12:len(query)]!=query[12:]: raise ValueError('Unexpected DNS question')
    return an


def probe(profile,dns):
    dns=validate_dns(dns)
    status=call('status',name=profile)
    if not status.get('managed') or status.get('services',{}).get('dns')!='active' or not status.get('bpf'):
        raise ValueError('Запусти выбранный профиль: нужен активный проверенный DNS gateway')
    gateway=status.get('gateway')
    if type(gateway) is not int or not 1101<=gateway<=1199:
        raise ValueError('Invalid gateway port')
    q=dns_query(); started=time.monotonic()
    host=dns['host']; port=dns['port']; authority=host if port==443 else f'{host}:{port}'
    # Numeric CONNECT target, original URL hostname for SNI and certificate checks.
    # curl -q ignores ~/.curlrc; explicit SOCKS + empty no-proxy disallows bypass.
    cmd = ['/usr/bin/curl', '-q', '--noproxy', '',
           '--socks5-hostname', f'127.0.0.1:{gateway}',
           '--connect-to', f'{host}:{port}:{dns["ip"]}:{port}',
           '--http2', '--proto', '=https', '--connect-timeout', '5',
           '--max-time', '15', '--max-filesize', '65535',
           '--silent', '--show-error',
           '--header', 'Content-Type: application/dns-message',
           '--header', 'Accept: application/dns-message',
           '--data-binary', '@-',
           '--write-out', '\n%{http_code}\t%{http_version}\t%{content_type}',
           f'https://{authority}{dns["path"]}']
    try:
        result = subprocess.run(cmd, input=q, capture_output=True, timeout=20)
    except subprocess.TimeoutExpired as e:
        raise ValueError('DoH request timed out') from e
    if result.returncode:
        raise ValueError(f'DoH curl failed (exit {result.returncode}): '+
                         result.stderr.decode('utf-8', 'replace').strip()[:500])
    body, sep, meta = result.stdout.rpartition(b'\n')
    fields = meta.decode('ascii', 'replace').split('\t')
    if not sep or len(fields)!=3:
        raise ValueError('Missing DoH HTTP metadata')
    code, version, content_type = fields
    if code!='200' or content_type.split(';')[0].strip().lower()!='application/dns-message':
        raise ValueError(f'Unexpected DoH HTTP response: {code} (HTTP/{version})')
    if len(body)>65535:
        raise ValueError('DNS reply too large')
    answers=validate_reply(q,body)
    return f'PASS: DoH {host} through profile {profile}; HTTP/{version}; DNS answers={answers}; {int((time.monotonic()-started)*1000)} ms'



if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('profile');p.add_argument('dns_name');a=p.parse_args()
    try: print(probe(a.profile,Catalogue().list()[a.dns_name]))
    except (OSError,ValueError,KeyError,http.client.HTTPException) as e: raise SystemExit('ERROR: '+str(e))
