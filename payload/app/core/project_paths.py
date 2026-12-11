"""Versioned persistent layout, independent of user name and checkout spelling.

Legacy RC3 and the offline layout-2 candidate share this contract. The
installer does not activate layout 2 yet. Archive member names are stable.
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
# These names are part of the authenticated snapshot wire format, not live paths.
WIRE_PROFILES = 'profiles-v4'
WIRE_ARCHIVES = 'archives-v4'
WIRE_PROXIES = 'proxy-catalog'
WIRE_DNS = 'dns-catalog'
WIRE_ROOTS = {WIRE_PROFILES: 'profiles', WIRE_ARCHIVES: 'archives',
              WIRE_PROXIES: 'proxies', WIRE_DNS: 'dns'}

# Explicit compatibility values for installed RC3 deployments only.
LEGACY_FLATPAK = '.local/share/castom-firefox/flatpak'
LEGACY_CONFIG_BACKUPS = 'v55-configs'
LEGACY_CONTROLLER_LIB = Path('/usr/local/lib/castom-firefoxd-v57')
LEGACY_CONTROLLER_CONFIG = Path('/etc/castom-firefoxd-v52.json')
LEGACY_CONTROLLER_PIN = Path('/sys/fs/bpf/castom_firefoxd_v55')
LEGACY_BINARY = Path('/usr/local/lib/castom-firefox/bin/sing-box')
LEGACY_BRIDGE = 'v5.6/desktop_action.py'
LEGACY_MANAGER_PATHS = ('v5.6/manager.py', 'v5.5/manager.py')
LEGACY_LAUNCH_BRIDGE = 'v5.5/launch-netns.sh'
LEGACY_MANAGER_BRIDGE = 'v5.6/start-manager.sh'
LEGACY_RECOVERY_BACKUPS = ('v54-configs', 'v51-configs')
LEGACY_CREATION_LOCK = '.v4-create.lock'
LEGACY_EDIT_MARKER = '.v51-edit-pending'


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

# The legacy mapping is deliberately explicit. No directory-existence heuristic
# can silently switch an installation to an empty data tree.
LEGACY_DIRECTORIES = {
    'profiles': WIRE_PROFILES, 'archives': WIRE_ARCHIVES, 'deletion-stage': 'deleted-v4',
    'proxies': WIRE_PROXIES, 'dns': WIRE_DNS, 'backups': 'backups',
    'update-stage': 'v5.7/stage',
}
LAYOUT_MARKER = 'state/install/layout.json'
LAYOUT_BYTES = b'{"layout":2}\n'


def private_directory(path):
    import os
    import stat
    path = Path(path)
    s = path.lstat()
    if (path.resolve() != path or not stat.S_ISDIR(s.st_mode) or
            s.st_uid != os.getuid() or s.st_mode & 0o077):
        raise ValueError('Unsafe private data directory: ' + str(path))
    return path


def layout_version(project):
    """Select only a committed layout; a malformed marker never falls back."""
    import os
    import stat
    p = ProjectPaths(project)
    marker = p.data/LAYOUT_MARKER
    if not os.path.lexists(marker):
        return 1
    for folder in (p.data, p.data/'state', marker.parent):
        private_directory(folder)
    fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or
                s.st_mode & 0o077 or s.st_nlink != 1 or f.read(64) != LAYOUT_BYTES):
            raise ValueError('Invalid data layout marker: ' + str(marker))
    # Never choose between two simultaneously writable profile/catalog roots.
    for key, old in LEGACY_DIRECTORIES.items():
        if os.path.lexists(p.project/old):
            raise ValueError('Mixed data layouts: ' + str(p.project/old))
    return 2


@dataclass(frozen=True)
class ActivePaths:
    """Runtime paths for the selected layout, shared by all user consumers.

    This is not a root trust record. Only a completed migration may publish
    the marker. The RC4 installer does not publish it yet.
    """
    project: Path

    def __post_init__(self):
        object.__setattr__(self, 'project', ProjectPaths(self.project).project)
        object.__setattr__(self, 'version', layout_version(self.project))

    def directory(self, key):
        import os
        import pwd
        if self.version == 2:
            path = ProjectPaths(self.project).directory(key)
            # Refuse symlink ancestors, including absent leaves under symlinks.
            for parent in (path, *path.parents):
                if parent == self.project:
                    break
                if os.path.lexists(parent):
                    private_directory(parent)
            return path
        if key == 'flatpak':
            return Path(pwd.getpwuid(os.getuid()).pw_dir)/LEGACY_FLATPAK
        if key == 'config':
            base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home()/'.config')
            return (base if base.is_absolute() else Path.home()/'.config')/'castom-firefox'
        return self.project/LEGACY_DIRECTORIES[key]

    def wire_root(self, member):
        return self.directory(WIRE_ROOTS[member])

    def setting(self, name):
        if name not in SETTINGS:
            raise ValueError('Unknown application preference')
        return self.directory('config')/name

    @property
    def creation_lock_name(self):
        return '.create.lock' if self.version == 2 else LEGACY_CREATION_LOCK

    @property
    def edit_marker_name(self):
        return '.edit-pending' if self.version == 2 else LEGACY_EDIT_MARKER

    @property
    def profile_config_backups(self):
        return self.directory('backups') / ('profile-configs' if self.version == 2 else LEGACY_CONFIG_BACKUPS)

    def restore_prefix(self, operation):
        if operation not in ('restore', 'archive', 'catalog'):
            raise ValueError('Unknown restore operation')
        return ('' if self.version == 2 else 'v58-') + operation + '-'

    def require_legacy_admin(self):
        if self.version != 1:
            raise ValueError('Sing-box activation requires the new trusted runtime; unavailable in this candidate')
