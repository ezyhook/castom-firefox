"""Validate the live gateway before running any network probe."""
import json
import sys


def settings(s):
    if not isinstance(s, dict):
        raise ValueError('Invalid controller response')
    services = s.get('services')
    if not isinstance(services, dict) or s.get('managed') is not True or services.get('dns') != 'active' or not s.get('bpf'):
        raise ValueError('Start the selected Firefox profile first: no active verified DNS gateway')
    port, mode = s.get('gateway'), s.get('ip_mode')
    if type(port) is not int or not 1101 <= port <= 1199 or mode not in ('dual', 'ipv4'):
        raise ValueError('Invalid gateway port or IP mode in controller response')
    return port, mode


if __name__ == '__main__':
    try:
        print(*settings(json.load(sys.stdin)))
    except (ValueError, TypeError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        sys.exit(1)
