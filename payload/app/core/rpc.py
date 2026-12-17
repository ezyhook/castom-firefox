"""Client for the single-user, root-owned Unix socket."""
import json
import os
import socket
import struct
from pathlib import Path
from project_paths import layout_version

SOCKET = '/run/castom-firefoxd/control.sock'


def exchange(op, **kwargs):
    if os.getuid() == 0:
        raise ValueError('Run client as normal user')
    request = (json.dumps(dict(op=op, **kwargs))+'\n').encode()
    if len(request)>16384:
        raise ValueError('Request too large')
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(300 if op in ('start','probe-auto','probe-update') else 150)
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


def identity(status, project, layout, uid):
    """Check compatibility; legacy responses have no explicit layout field."""
    if (not isinstance(status, dict) or status.get('version') != '5.5'
            or status.get('uid') != uid or status.get('storage_layout', 1) != layout):
        raise ValueError('Controller API, UID or storage layout mismatch')
    if layout == 2 and (status.get('project') != str(project)
                        or status.get('updates') != 'runtime'):
        raise ValueError('Controller project or runtime mismatch')


def call(op, **kwargs):
    project = Path(__file__).resolve().parents[2]
    layout = layout_version(project)
    status = exchange('ping')
    identity(status, project, layout, os.getuid())
    if op == 'ping':
        return status
    if layout == 2:
        return exchange(op, **kwargs, project=str(project), storage_layout=2)
    return exchange(op, **kwargs)
