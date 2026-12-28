"""Profile-specific desktop identities scoped to the real Flatpak application."""
import re
import sys
from pathlib import Path

# The launcher runs this helper with Python isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_model import BROWSERS, browser_spec

PROFILE_PREFIX = 'io.github.castomfirefox.Profile-'
PROFILE_PREFIXES = (PROFILE_PREFIX, *(b.app_id + '.' + PROFILE_PREFIX for b in BROWSERS.values()))
NAME = re.compile(r'[a-z][a-z0-9-]{0,19}')


def valid_name(name):
    return isinstance(name, str) and NAME.fullmatch(name) is not None and name != 'test'


def legacy_profile_app_id(name):
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    return PROFILE_PREFIX + name


def profile_app_id(name, browser):
    # GNOME Shell verifies the desktop ID prefix against the sandboxed app ID.
    # This is a desktop identity only, not a different Flatpak ref.
    return browser_spec(browser).app_id + '.' + legacy_profile_app_id(name)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Expected profile name and browser type')
    try:
        print(profile_app_id(sys.argv[1], sys.argv[2]))
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
