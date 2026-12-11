#!/usr/bin/env python3
"""Offline relocation of the private Flatpak/OSTree store into a data stage.

This is a user-only preparation primitive. The caller must hold all managed
session/update locks and prove there are no processes using the private store.
Never change an ordinary Flatpak installation, publish a layout marker, or
remove the source. OSTree checkouts require preserving hardlinks and symlinks.
"""
import configparser
import hashlib
import os
import pwd
import re
import shutil
import stat
import subprocess
from pathlib import Path

from project_paths import private_directory

FLATPAK = '/usr/bin/flatpak'
OSTREE = '/usr/bin/ostree'
RSYNC = '/usr/bin/rsync'
FIREFOX = 'app/org.mozilla.firefox/x86_64/stable'
REF = re.compile(r'(?:app|runtime)/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+')
HEX = re.compile(r'[0-9a-f]{64}')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def disjoint(a, b):
    return a != b and a not in b.parents and b not in a.parents


def environment(store, *, pending=False):
    uid = os.getuid()
    need(uid != 0, 'Run Flatpak migration as desktop user')
    private_directory(store.parent if pending else store)
    home = Path(pwd.getpwuid(uid).pw_dir)
    xdg = Path(os.environ.get('XDG_DATA_HOME') or home/'.local/share')
    if not xdg.is_absolute():
        xdg = home/'.local/share'
    for ordinary in ((xdg/'flatpak').resolve(), (home/'.local/share/flatpak').resolve()):
        need(disjoint(store, ordinary), 'Private store overlaps ordinary Flatpak')
    return {**os.environ, 'HOME': str(home), 'FLATPAK_USER_DIR': str(store),
            'LC_ALL': 'C.UTF-8'}


def command(args, env, timeout=3600):
    result = subprocess.run([str(x) for x in args], env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=timeout, check=True)
    return result.stdout.strip()


def repo_check(store):
    repo = store/'repo'
    for folder in (repo, repo/'objects', repo/'refs'):
        s = folder.lstat()
        need(stat.S_ISDIR(s.st_mode) and folder.resolve() == folder and
             s.st_uid == os.getuid() and not s.st_mode & 0o022,
             'Unsafe OSTree directory: '+str(folder))
    config = repo/'config'
    s = config.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and
         not s.st_mode & 0o022 and s.st_size <= 1024*1024,
         'Unsafe OSTree config')
    settings = configparser.ConfigParser(interpolation=None)
    text = config.read_text()
    need(str(store) not in text, 'Absolute old-store reference in OSTree configuration')
    settings.read_string(text)
    need(settings.has_section('core') and not any(settings.get('core', key, fallback='').strip()
         for key in ('parent', 'parent-repo')), 'External parent OSTree repository is unsupported')
    return repo


def deployments(store):
    """Record all deployed app/runtime refs, active commits, origins and paths."""
    env = environment(store)
    repo_check(store)
    found = {}
    for kind in ('app', 'runtime'):
        output = command([FLATPAK, 'list', '--user', '--all', '--'+kind, '--columns=ref:full'], env)
        for line in output.splitlines():
            ref = line.strip()
            if not ref.startswith(kind+'/'):
                ref = kind+'/'+ref
            need(REF.fullmatch(ref) and ref not in found, 'Invalid or duplicate Flatpak ref: '+ref)
            def info(option):
                return command([FLATPAK, 'info', '--user', option, ref], env)
            commit = info('--show-commit')
            origin = info('--show-origin')
            location = Path(info('--show-location'))
            need(HEX.fullmatch(commit) and origin and '\n' not in origin,
                 'Invalid deployment metadata: '+ref)
            need(location.is_absolute() and location.parent == store/ref and
                 location.name.startswith(commit) and location.resolve() == location and location.is_dir(),
                 'Deployment outside the private store: '+ref)
            found[ref] = (commit, origin, str(location.relative_to(store)))
    need(FIREFOX in found, 'Private Firefox is missing')
    runtime = command([FLATPAK, 'info', '--user', '--show-runtime', FIREFOX], env)
    runtime = 'runtime/'+runtime.removeprefix('runtime/')
    need(runtime in found, 'Private Firefox runtime missing')
    remotes = command([FLATPAK, 'remotes', '--user', '--show-disabled', '--columns=name:full,url:full'], env)
    return found, runtime, tuple(sorted(remotes.splitlines()))


def snapshot(root, mounts):
    """Hash regular files once per inode, record links, mode, owner/group, xattrs.

    Compare trees without following symlinks; hardlink classes are relative to
    the store, not to the underlying filesystem's inode numbers. A Flatpak
    runtime may legitimately contain absolute sandbox symlinks.
    """
    need(not any(p == root or root in p.parents for p in mounts), 'Mounted filesystem in Flatpak store')
    entries, inodes = {}, {}
    def visit(path):
        s = path.lstat()
        rel = str(path.relative_to(root))
        need(s.st_uid == os.getuid(), 'Foreign owner in Flatpak store: '+rel)
        kind = stat.S_IFMT(s.st_mode)
        need(kind in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK), 'Special file in Flatpak store: '+rel)
        need(not s.st_mode & (stat.S_ISUID | stat.S_ISGID), 'Privileged mode in Flatpak store: '+rel)
        attrs = tuple(sorted((n, os.getxattr(path, n, follow_symlinks=False))
                             for n in os.listxattr(path, follow_symlinks=False)))
        value = None
        if kind == stat.S_IFREG:
            key = (s.st_dev, s.st_ino)
            if key not in inodes:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                with os.fdopen(fd, 'rb') as f:
                    opened = os.fstat(f.fileno())
                    need((opened.st_dev,opened.st_ino,opened.st_mode,opened.st_uid,opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns) ==
                         (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns), 'Flatpak file changed: '+rel)
                    digest = hashlib.file_digest(f, 'sha256').hexdigest()
                    current = os.fstat(f.fileno())
                    need((current.st_size,current.st_mtime_ns,current.st_ctime_ns) ==
                         (s.st_size,s.st_mtime_ns,s.st_ctime_ns), 'Flatpak file changed: '+rel)
                inodes[key] = (rel, digest)
            value = inodes[key]
        elif kind == stat.S_IFLNK:
            value = os.readlink(path)
            # Never silently retain a reference to the old host installation.
            need(not (os.path.isabs(value) and (value == str(root) or value.startswith(str(root)+'/'))),
                 'Absolute link to old Flatpak store: '+rel)
        entries[rel] = (s.st_mode, s.st_uid, s.st_gid, s.st_mtime_ns, attrs, value)
        if kind == stat.S_IFDIR:
            for child in sorted(path.iterdir(), key=lambda p:p.name):
                visit(child)
        end = path.lstat()
        need((s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns) ==
             (end.st_dev,end.st_ino,end.st_mode,end.st_size,end.st_mtime_ns,end.st_ctime_ns),
             'Flatpak tree changed: '+rel)
    visit(root)
    return entries


def stage_store(source, target, mounts):
    """Copy and verify a complete independent store. Never rename/delete source."""
    source, target = Path(source), Path(target)
    need(source.is_absolute() and target.is_absolute() and disjoint(source,target), 'Overlapping Flatpak migration paths')
    env = environment(source)
    environment(target, pending=True)
    need(not os.path.lexists(target), 'Flatpak staging target already exists')
    for tool in (FLATPAK, OSTREE, RSYNC):
        need(os.access(tool, os.X_OK), 'Missing migration tool: '+tool)
    # Refuse mount aliases before any OSTree/Flatpak query. A second scan
    # after queries records the stable source bytes for comparison.
    need(not any(p == source or source in p.parents for p in mounts), 'Mounted filesystem in Flatpak store')
    snapshot(source,mounts)
    before = deployments(source)
    expected = snapshot(source,mounts)
    target.mkdir(mode=0o700)
    try:
        command([RSYNC, '--archive', '--hard-links', '--acls', '--xattrs', '--numeric-ids',
                 '--modify-window=-1', '--fsync', '--one-file-system', '--no-devices', '--no-specials', '--', str(source)+'/', str(target)+'/'], env)
        need(snapshot(target,mounts) == expected, 'Copied Flatpak files, links or metadata differ')
        need(snapshot(source,mounts) == expected, 'Source Flatpak changed during copy')
        # fsck validates repository objects, not just the visible deployment files.
        command([OSTREE, '--repo='+str(repo_check(target)), 'fsck'], environment(target))
        need(deployments(target) == before and deployments(source) == before,
             'Flatpak refs, commits, origins or remotes differ')
        # Querying deployments must not modify the source or copied data.
        need(snapshot(source,mounts) == expected, 'Source Flatpak changed during verification')
        need(snapshot(target,mounts) == expected, 'Copied Flatpak changed during verification')
        return before
    except BaseException:
        def retry_remove(function, path, error):
            path = Path(path)
            if path.is_symlink():
                raise error[1]
            parent = path.parent
            if parent == target or target in parent.parents:
                parent.chmod(parent.stat().st_mode | stat.S_IWUSR | stat.S_IXUSR)
                function(path)
            else:
                raise error[1]
        shutil.rmtree(target, onerror=retry_remove)
        raise
