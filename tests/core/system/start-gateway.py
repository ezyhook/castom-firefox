#!/usr/bin/env python3

import errno
import os
import socket
import sys
import subprocess
import ipaddress
import json
from pathlib import Path

if len(sys.argv) != 5:
    raise SystemExit("FAIL: invalid arguments")
gate=Path(sys.argv[1])
binary=sys.argv[2]
config=str(Path(os.environ["CREDENTIALS_DIRECTORY"])/"gateway.json")
address=str(ipaddress.IPv4Address(sys.argv[3]))
upstream=int(sys.argv[4])
if not 1<=upstream<=65535:
    raise SystemExit('FAIL: invalid port')
other=1099 if upstream!=1099 else 1096
outbounds=json.loads(Path(config).read_text())['outbounds']
if len(outbounds)!=1 or outbounds[0].get('server')!=address or outbounds[0].get('server_port')!=upstream or outbounds[0].get('type') not in ('http','socks'):
    raise SystemExit('FAIL: unexpected upstream configuration')


def passed(message):
    print(f"PASS: {message}", flush=True)


def expect_denied(label, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise SystemExit(
                f"FAIL: {label}: unexpected error: {exc}"
            )
        passed(f"{label}: EPERM")
    else:
        raise SystemExit(f"FAIL: {label}: operation allowed")


def tcp_connect(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(address)


def udp_connect(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect(address)


def udp_send(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(b"test", address)


if os.getuid() == 0:
    raise SystemExit("FAIL: running as root")

passed(f"running as UID={os.getuid()}")

import time

print("WAIT: controller BPF verification", flush=True)

deadline = time.monotonic() + 60

while not gate.is_file():
    if time.monotonic() >= deadline:
        raise SystemExit("FAIL: BPF verification timeout")

    time.sleep(0.1)

print("PASS: controller verified BPF attachments", flush=True)

print("========== TCP TESTS ==========", flush=True)

tcp_connect(socket.AF_INET, (address, upstream))
passed(f"TCP {address}:{upstream} allowed")

expect_denied(
    "TCP wrong port",
    lambda: tcp_connect(socket.AF_INET, (address, 19101 if upstream!=19101 else 19102))
)

expect_denied(
    "TCP wrong IPv4 address",
    lambda: tcp_connect(socket.AF_INET, ("127.0.0.2" if address!="127.0.0.2" else "127.0.0.3", upstream))
)

expect_denied(
    "TCP IPv6",
    lambda: tcp_connect(socket.AF_INET6, ("::1", upstream))
)

expect_denied(
    f"TCP other upstream {other}",
    lambda: tcp_connect(socket.AF_INET, (address, other))
)

expect_denied(
    "TCP other external IPv4",
    lambda: tcp_connect(socket.AF_INET, ("192.0.2.1" if address!="192.0.2.1" else "192.0.2.2", upstream))
)

print("========== UDP TESTS ==========", flush=True)

expect_denied(
    "UDP4 connect",
    lambda: udp_connect(socket.AF_INET, (address, upstream))
)

expect_denied(
    "UDP6 connect",
    lambda: udp_connect(socket.AF_INET6, ("::1", upstream))
)

expect_denied(
    "UDP4 sendto",
    lambda: udp_send(socket.AF_INET, (address, upstream))
)

expect_denied(
    "UDP6 sendto",
    lambda: udp_send(socket.AF_INET6, ("::1", upstream))
)

print("========== UNIX SOCKET TEST ==========", flush=True)

try:
    s = socket.socket(socket.AF_UNIX)
except OSError as exc:
    if exc.errno != errno.EAFNOSUPPORT:
        raise
    passed("Unix socket creation blocked")
else:
    s.close()
    raise SystemExit("FAIL: Unix socket creation allowed")


print("PASS: all socket security tests completed", flush=True)
print("========== START SING-BOX ==========", flush=True)

# Do not expose credentials in parser errors or sing-box logs.
try:
    check=subprocess.run([binary,'check','-c',config],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
except (OSError,subprocess.SubprocessError):
    raise SystemExit('FAIL: sing-box config check failed') from None
if check.returncode:
    raise SystemExit('FAIL: sing-box rejected runtime config (details suppressed to protect credentials)')
passed('sing-box runtime config validated')
with open(os.devnull,'wb') as sink:
    os.dup2(sink.fileno(),1)
    os.dup2(sink.fileno(),2)
os.execv(binary, [binary, "run", "-c", config])
