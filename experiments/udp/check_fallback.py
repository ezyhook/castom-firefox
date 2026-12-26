"""Restrictive, temporary IPv4 QUIC-loss test for an opted-in Firefox profile."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from experiments.udp import check_managed as live
from experiments.udp.packet import verify_identity

IP = '/usr/bin/ip'
RULE = ('priority', '2', 'ipproto', 'udp', 'dport', '443', 'prohibit')
# Execute only the fixed ip command, inside the exact captured namespace.
# A profile closing/relaunching cannot redirect the operation to its replacement.
PIN = 'test "$(/usr/bin/readlink /proc/self/ns/net)" = "$1" || exit 77; shift; exec /usr/bin/ip "$@"'
WAIT_SECONDS = 90


def namespace_ip(session, *args):
    name, net, _, _ = session
    live.require(re.fullmatch(r'castom-firefox4-[a-z][a-z0-9-]{0,19}', name)
                 and re.fullmatch(r'net:\[[0-9]+\]', net)
                 and net != os.readlink('/proc/self/ns/net'), 'Invalid namespace identity')
    return subprocess.run(['/usr/bin/sudo', '-n', IP, 'netns', 'exec', name,
                           '/usr/bin/sh', '-c', PIN, 'sh', net, '-4', *args],
                          capture_output=True, timeout=8, check=True).stdout


def rules(session):
    snapshot = json.loads(namespace_ip(session, '-j', 'rule', 'show'))
    live.require(type(snapshot) is list and all(type(row) is dict
                 and type(row.get('priority')) is int for row in snapshot),
                 'Invalid IPv4 policy rules')
    return snapshot


def change_rule(session, operation):
    live.require(operation in ('add', 'del'), 'Invalid rule operation')
    namespace_ip(session, 'rule', operation, *RULE)


def require_baseline(snapshot):
    live.require(len(snapshot) >= 3 and snapshot[0]['priority'] == 0
                 and snapshot[1]['priority'] == 1
                 and all(row['priority'] != 2 for row in snapshot),
                 'Expected link-local guard and unused rule priority 2')


def require_added(before, current):
    added = [row for row in current if row['priority'] == 2]
    live.require(len(added) == 1
                 and [row for row in current if row['priority'] != 2] == before
                 and added[0].get('action') == 'prohibit'
                 and added[0].get('ipproto') in ('udp', '17', 17)
                 and added[0].get('src') == 'all'
                 and added[0].get('dport') == 443
                 and added[0].get('dport_mask', 65535) in (65535, '0xffff', '0xFFFF')
                 and set(added[0]) <= {'priority', 'src', 'action', 'ipproto',
                                       'dport', 'dport_mask', 'protocol'},
                 'Unexpected IPv4 rule changes')


def restore_rule(session, before):
    # If add timed out, the kernel might still have installed the rule.
    # Delete only the exact restrictive selector, never flush the ruleset.
    current = rules(session)
    if current != before:
        if any(row['priority'] == 2 for row in current):
            change_rule(session, 'del')
        live.require(rules(session) == before, 'Original IPv4 rules not restored')
    print('PASS: original IPv4 rules restored', flush=True)


def connect_probe(net):
    verify_identity(net)
    outcomes = {}
    # UDP connect only: no datagrams are transmitted to these destinations.
    for port in (443, 3478):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            outcomes[str(port)] = sock.connect_ex(('1.1.1.1', port))
    route = live.read_json('TCP route', IP, '-j', '-4', 'route', 'get',
                           '1.1.1.1', 'ipproto', 'tcp', 'dport', '443')
    live.require(type(route) is list and len(route) == 1
                 and route[0].get('dev') == 'tun0'
                 and 'gateway' not in route[0], 'TCP route no longer uses tun0')
    return outcomes


def verify_probe(session, blocked):
    data = live.run_in_namespace(session, str(Path(__file__).resolve()), '--probe')
    expected = {'443': errno.EACCES if blocked else 0, '3478': 0}
    live.require(data == expected,
                 'Unexpected UDP route probe; cannot establish selective rejection')
    print('PASS: UDP/443 ' + ('explicitly prohibited' if blocked else 'route available')
          + '; UDP/3478 and TCP TUN route retained', flush=True)


def profile_config(project, name, enabled):
    live.require(re.fullmatch('[a-z][a-z0-9-]{0,19}', name), 'Invalid profile name')
    script = project / 'app/core/profile.py'
    value = live.read_json('Inspect profile ' + name, '/usr/bin/python3', '-B', script,
                           'inspect', name)['config']
    live.require(value.get('network_mode') == 'tun'
                 and value.get('udp_mode', 'off') == ('uot-v2' if enabled else 'off')
                 and value.get('http3', False) is enabled
                 and (not enabled or value.get('ip_mode') == 'ipv4'),
                 name + ': incorrect mode or HTTP/3 opt-in (target must be IPv4-only)')
    proc = subprocess.run(['/usr/bin/python3', '-B', script, 'prefs', name],
                          capture_output=True, timeout=15)
    live.require(proc.returncode == 0, name + ': managed preferences mismatch')


def observe_browser():
    nonce = secrets.token_hex(8)
    print('Open this NEW URL in the UoT Firefox, not the control browser:', flush=True)
    print('https://cloudflare.com/cdn-cgi/trace?cf-fallback=' + nonce, flush=True)
    print('Use a hard reload if needed. Compare the returned IPv4 with the earlier H3 trace.',
          flush=True)
    print('Within 90 seconds enter h2-match, h2-mismatch, h3, no-response, or other:',
          flush=True)
    readable, _, _ = select.select([sys.stdin], [], [], WAIT_SECONDS)
    if not readable:
        return 'timeout'
    answer = sys.stdin.readline().strip()
    return answer if answer in ('h2-match', 'h2-mismatch', 'h3', 'no-response', 'other') else 'other'


def check(project, udp, control):
    live.require(sys.stdin.isatty() and udp != control
                 and os.getuid() != 0 and os.geteuid() != 0,
                 'Run interactively as desktop user after sudo -v')
    profile_config(project, udp, True)
    profile_config(project, control, False)
    cli = project / 'castom-firefox'
    sessions = live.check(cli, udp, control)
    target = sessions[0]
    before = rules(target)
    require_baseline(before)
    verify_probe(target, False)
    # The only change is an additional prohibit rule inside the test namespace.
    # No controller or host policy is edited.
    try:
        change_rule(target, 'add')
        require_added(before, rules(target))
        verify_probe(target, True)
        live.require(live.check(cli, udp, control) == sessions,
                     'Managed session changed during selective rejection')
        outcome = observe_browser()
        require_added(before, rules(target))
        verify_probe(target, True)
    finally:
        try:
            restore_rule(target, before)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            raise RuntimeError('Rule cleanup unconfirmed: close the UoT test profile and verify idle') from error
    verify_probe(target, False)
    live.require(live.check(cli, udp, control) == sessions,
                 'Managed session changed after rule removal')
    if outcome == 'h2-match':
        print('PASS: operator observed fresh HTTP/2 with unchanged browser IPv4 while UDP/443 was prohibited')
    elif outcome == 'h2-mismatch':
        raise RuntimeError('Browser IPv4 did not match the pre-fault trace')
    else:
        sys.exit('INCONCLUSIVE: browser fallback not confirmed (' + outcome + '); rule removed')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--probe':
        print(json.dumps(connect_probe(sys.argv[2])))
        return
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project', type=Path)
    parser.add_argument('udp_profile')
    parser.add_argument('tcp_profile')
    args = parser.parse_args()
    # SIGTERM also unwinds the temporary-rule try/finally.
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    check(args.project.resolve(), args.udp_profile, args.tcp_profile)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit('INTERRUPTED: verify rule restoration; if unconfirmed close the UoT profile and verify idle')
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        # Do not expose subprocess arguments or captured raw profile output.
        sys.exit('FAIL: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__))
