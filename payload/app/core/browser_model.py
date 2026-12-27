"""Fixed Gecko browser identities for the independent user installation.

This module describes supported packages, not launch readiness. The privileged
controller must enforce its own reviewed contract; it must not import this code
from the user-owned application tree.
"""
from dataclasses import dataclass
from types import MappingProxyType


DEFAULT_BROWSER = 'firefox'
BROWSER_CONTRACT = 1


@dataclass(frozen=True, slots=True)
class Browser:
    key: str
    title: str
    app_id: str
    command: str
    profile_directory: str

    @property
    def ref(self):
        return f'app/{self.app_id}/x86_64/stable'


BROWSERS = MappingProxyType({
    'firefox': Browser('firefox', 'Firefox', 'org.mozilla.firefox',
                       'firefox', 'firefox'),
    'librewolf': Browser('librewolf', 'LibreWolf',
                         'io.gitlab.librewolf-community',
                         'librewolf', 'librewolf'),
})


def browser_spec(value=DEFAULT_BROWSER):
    """Resolve an exact allowlisted key, never an arbitrary ref or command."""
    if type(value) is not str or value not in BROWSERS:
        raise ValueError('Unsupported browser type')
    return BROWSERS[value]


def browser_from_config(config):
    """Missing selector means Firefox; an invalid explicit value is an error."""
    if type(config) is not dict:
        raise ValueError('Invalid profile configuration')
    return browser_spec(config.get('browser', DEFAULT_BROWSER))


def supports_browsers(ping):
    return (type(ping) is dict and type(ping.get('browser_contract')) is int
            and ping['browser_contract'] == BROWSER_CONTRACT
            and ping.get('browsers') == list(BROWSERS))


def start_fields(profile, ping):
    """Old controllers can only start Firefox; never downgrade LibreWolf."""
    spec = browser_from_config(profile)
    if supports_browsers(ping):
        return {'browser': spec.key}
    if spec.key != DEFAULT_BROWSER:
        raise ValueError('Controller does not support LibreWolf browser contract 1')
    return {}
