"""Stable desktop window identities, independent of Flatpak and network identity."""
import re
import sys

PROFILE_PREFIX = 'io.github.castomfirefox.Profile-'
NAME = re.compile(r'[a-z][a-z0-9-]{0,19}')


def valid_name(name):
    return isinstance(name, str) and NAME.fullmatch(name) is not None and name != 'test'


def profile_app_id(name):
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    return PROFILE_PREFIX + name


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Expected one profile name')
    try:
        print(profile_app_id(sys.argv[1]))
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
