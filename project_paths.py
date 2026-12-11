"""Target persistent layout, independent of user name and checkout spelling.

This is the target contract for CF-011, not a switch for the installed RC3
application. Keep old archive member names separate from these paths.
Root bootstrap intentionally implements its own fixed, pinned path mapping.
"""
from dataclasses import dataclass
from pathlib import Path


# Stable semantic keys used by the migration inventory. Directory entries are
# relative to data/, not to the location of the installer source checkout.
DIRECTORIES = {
    'profiles': 'profiles', 'archives': 'archives', 'deletion-stage': 'state/deleted',
    'proxies': 'proxies', 'dns': 'dns', 'backups': 'backups',
    'update-stage': 'state/updates', 'flatpak': 'flatpak', 'config': 'config',
    'install-state': 'state/install', 'system': 'system/controller',
    'bin': 'bin', 'cache': 'cache', 'downloads': 'downloads', 'logs': 'logs',
    'icons': 'icons',
}
SETTINGS = ('manager-state.json', 'layout-state.json', 'language.json', 'update-preferences.json')
WIRE_ROOTS = {'profiles-v4': 'profiles', 'archives-v4': 'archives',
              'proxy-catalog': 'proxies', 'dns-catalog': 'dns'}


@dataclass(frozen=True)
class ProjectPaths:
    project: Path

    def __post_init__(self):
        physical = Path(self.project).expanduser().resolve()
        if physical == Path('/'):
            raise ValueError('Project must not be the filesystem root')
        object.__setattr__(self, 'project', physical)

    @property
    def data(self):
        return self.project/'data'

    def directory(self, key):
        return self.data/DIRECTORIES[key]

    def wire_root(self, member):
        return self.directory(WIRE_ROOTS[member])

    def setting(self, name):
        if name not in SETTINGS:
            raise ValueError('Unknown application preference')
        return self.directory('config')/name

    @property
    def controller_config(self):
        return self.directory('config')/'controller.json'

    @property
    def fresh_marker(self):
        return self.directory('install-state')/'fresh-install.json'
