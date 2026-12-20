"""Stop one network unit of a running UoT test profile and verify isolation."""
import argparse
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from experiments.udp.check_managed import require

SYSTEMCTL = '/usr/bin/systemctl'
SUDO = ('/usr/bin/sudo', '-n')
NETWORK = ('tun', 'relay-netns', 'relay-host', 'dns')


def generation(name):
    require(re.fullmatch('[a-z][a-z0-9-]{0,19}', name), 'Invalid profile name')
    marker = f'/run/castom-firefoxd/runs/{name}/unit-generation'
    result = subprocess.run([*SUDO, '/usr/bin/cat', '--', marker],
                            capture_output=True, check=True, timeout=5)
    require(re.fullmatch(rb'[0-9a-f]{24}\n', result.stdout), 'Invalid session generation')
    return result.stdout[:-1].decode('ascii')


def state(unit):
    result = subprocess.run([SYSTEMCTL, 'show', '--no-pager', '-p', 'LoadState',
                             '-p', 'ActiveState', '-p', 'MainPID', unit],
                            text=True, capture_output=True, timeout=5)
    data = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    # Collected transient units can have a nonzero show result after shutdown.
    missing = data.get('LoadState') == 'not-found'
    active = data.get('ActiveState')
    pid = data.get('MainPID', '')
    require(active and pid.isdecimal() and
            ((missing and active == 'inactive' and pid == '0') or
             (data.get('LoadState') == 'loaded' and result.returncode == 0)),
            'Cannot verify systemd state of ' + unit)
    require(active != 'inactive' or pid == '0', 'Inactive unit still has a process')
    return active


def stop_and_observe(name, part, token):
    require(part in NETWORK, 'Invalid network component')
    units = {key: f'castom-firefox4-{key}-{name}-{token}.service' for key in NETWORK}
    require(all(state(unit) == 'active' for unit in units.values()), 'Network already degraded')
    require(generation(name) == token, 'Session changed before stop')
    print(f'STOP: {name} {part} only', flush=True)
    subprocess.run([*SUDO, SYSTEMCTL, 'stop', units[part]], check=True, timeout=40)
    # A status RPC can itself trigger shutdown. Observe systemd first.
    until = time.monotonic() + 30
    while True:
        states = {key: state(unit) for key, unit in units.items()}
        if all(value == 'inactive' for value in states.values()):
            break
        require(time.monotonic() < until, f'Incomplete network shutdown: {states}')
        time.sleep(.5)
    require(generation(name) == token, 'Session changed during shutdown')
    print('PASS: all four network units inactive before post-fault status', flush=True)


def verify_offline(net):
    # Executed only after setpriv in the original network namespace.
    from experiments.udp.packet import verify_identity
    from experiments.tun.probe_network import blocked
    verify_identity(net)
    if [name for _, name in socket.if_nameindex()] != ['lo']:
        return {'error': 'Unexpected interface after shutdown'}
    try:
        blocked()
    except ValueError:
        return {'error': 'Direct TCP/UDP egress unexpectedly accepted'}
    except OSError as exc:
        return {'error': f'Inconclusive direct probe ({type(exc).__name__}, errno={exc.errno})'}
    return {'offline': True}


def check_fault(cli, udp, control, part):
    require(part in NETWORK, 'Invalid network component')
    target, other = live.check(cli, udp, control)
    token = generation(udp)
    control_token = generation(control)
    require(live.snapshot(cli, udp, 'uot-v2') == target, 'Target session changed')
    stop_and_observe(udp, part, token)
    status = live.read_json(udp + ' disconnected status', cli, 'status', udp)
    require(status.get('managed') is True and status.get('browser_present') is True
            and status.get('network_mode') == 'tun' and status.get('udp_mode') == 'uot-v2'
            and status.get('namespace') == target[0]
            and status.get('services') == dict.fromkeys(NETWORK, 'inactive') | {'browser': 'active'},
            'Expected an active browser with all network units stopped')
    result = live.run_in_namespace(target, str(Path(__file__).resolve()), '--verify-offline')
    if isinstance(result, dict) and 'error' in result:
        raise RuntimeError(result['error'])
    require(result == {'offline': True}, 'Missing offline probe result')
    print(f'PASS: {udp} browser active, loopback only, six IPv4/IPv6 TCP/UDP probes denied',
          flush=True)
    require(live.snapshot(cli, control, 'off') == other, 'Control session changed')
    live.check_https(control, other)
    require(live.snapshot(cli, control, 'off') == other and generation(control) == control_token,
            'Control session changed during HTTPS check')
    require(generation(udp) == token and live.namespace_id(target[0], udp) == target[1],
            'Target session changed during checks')
    print(f'PASS: {part} loss isolated to {udp}, {control} still active with BPF and HTTPS')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--verify-offline':
        print(json.dumps(verify_offline(sys.argv[2])))
        return
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    parser.add_argument('--stop', choices=NETWORK, required=True,
                        help='Disconnect the UDP profile by stopping this component')
    args = parser.parse_args()
    check_fault(args.project.resolve() / 'castom-firefox', args.udp_profile,
                args.tcp_profile, args.stop)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'FAIL: {error}')
