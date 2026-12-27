#!/usr/bin/env python3
"""Explicit, offline deletion of a single user-owned v4 profile or archive."""
import argparse
import os
import re
import shutil
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'core'))
from project_paths import ActivePaths


def require(ok, message):
    if not ok:
        raise ValueError(message)


def owned_directory(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and path.resolve() == path,
            'Unsafe or non-owned directory: ' + str(path))
    return path


def mountpoints():
    # mountinfo escapes whitespace and backslashes as octal sequences. Include
    # bind mounts, not just filesystems having a different st_dev.
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        field = line.split()[4]
        yield Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), field))


def reject_mounts(path):
    for mount in mountpoints():
        require(mount != path and path not in mount.parents,
                'Mounted filesystem inside profile; refusing deletion: ' + str(mount))


def delete(m, action, token, confirmation):
    require(action in ('delete', 'delete-archive'), 'Invalid deletion action')
    require(token == confirmation, 'Exact deletion confirmation required')
    require(shutil.rmtree.avoids_symlink_attacks, 'Safe recursive deletion not supported')
    model = m.model()
    if action == 'delete-archive':
        match = m.ID.fullmatch(token)
        require(match is not None, 'Invalid archive ID')
        name = model.name_check(match[1])
        root = m.ARCHIVE
    else:
        name = model.name_check(token)
        root = m.ROOT
    # Same lock order as maintenance and the normal session launcher.
    # idle() uses the privileged controller, never trusts the GUI snapshot.
    with m.exclusive(name), m.Catalogue().locked(), m.lock(owned_directory(m.ROOT) / ActivePaths(m.PROJECT).creation_lock_name):
        path = owned_directory(owned_directory(root) / token)
        m.verified_files(model, path, name)
        reject_mounts(path)
        stage_root = ActivePaths(m.PROJECT).directory('deletion-stage')
        stage_root.mkdir(mode=0o700, exist_ok=True)
        owned_directory(stage_root)
        require(stage_root.stat().st_mode & 0o077 == 0, 'Deletion staging directory must be private (0700)')
        require(stage_root.stat().st_dev == path.stat().st_dev, 'Deletion staging must be on the same filesystem')
        destination = stage_root / m.identifier(name)
        require(not destination.exists() and not destination.is_symlink(), 'Deletion staging collision')
        model.rename_no_replace(path, destination)
        # On interruption no second profile can be confused with the original.
        # Never retry/erase leftovers automatically.
        try:
            m.syncdir(root); m.syncdir(stage_root)
            reject_mounts(destination)
            shutil.rmtree(destination)
            m.syncdir(stage_root)
        except BaseException as e:
            raise RuntimeError('Deletion interrupted; inspect remaining files at ' + str(destination)) from e
    return 'DELETED: ' + str(path)


def main():
    os.umask(0o077)
    require(os.getuid() != 0, 'Run as normal user')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('delete','delete-archive'))
    parser.add_argument('name')
    parser.add_argument('--confirm', required=True)
    args = parser.parse_args()
    import manage
    from update_guard import guard
    with guard(project=manage.PROJECT, expected_layout=manage.PATHS.version):
        manage.patched()
        print(delete(manage, args.action, args.name, args.confirm))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
