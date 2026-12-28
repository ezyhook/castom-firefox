"""Client for the single-user, root-owned Unix socket."""
import json
import os
import socket
import struct

SOCKET = '/run/castom-firefoxd/control.sock'


def call(op, **kwargs):
    if os.getuid() == 0:
        raise ValueError('Run client as normal user')
    request = (json.dumps(dict(op=op, **kwargs))+'\n').encode()
    if len(request)>16384:
        raise ValueError('Request too large')
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(150)
            conn.connect(SOCKET)
            uid = struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]
            if uid != 0:
                raise ValueError('Controller peer is not root')
            conn.sendall(request)
            with conn.makefile('rb') as f:
                data = f.readline(1024*1024)
        if not data.endswith(b'\n'):
            raise ValueError('Incomplete controller response')
        reply = json.loads(data)
    except (OSError,ValueError) as e:
        raise ValueError('Controller unavailable or invalid response: '+str(e)) from e
    if not reply.get('ok'):
        raise ValueError(reply.get('error','Controller refused request'))
    return reply['result']
