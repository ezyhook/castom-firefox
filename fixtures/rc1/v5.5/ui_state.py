"""User-level preferences, independent of browser and network settings."""
import json
import os
import re
import tempfile
from pathlib import Path


def valid_name(name):
    return isinstance(name, str) and name != 'test' and re.fullmatch(r'[a-z][a-z0-9-]{0,19}', name) is not None


def state_path():
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    if not base.is_absolute():
        base = Path.home() / '.config'
    return base / 'castom-firefox' / 'manager-state.json'


def load(path=None):
    path = state_path() if path is None else Path(path)
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        name = data.get('last_profile') if isinstance(data, dict) else None
        return name if valid_name(name) else None
    except (OSError, ValueError):
        return None


def save(name, path=None):
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    path = state_path() if path is None else Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.manager-state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump({'last_profile': name}, stream)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def choose(names, current, remembered):
    """Restore by name, never by position; do not persist a fallback here."""
    if current in names:
        return current
    if remembered in names:
        return remembered
    return names[0] if names else None
