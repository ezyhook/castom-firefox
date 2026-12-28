#!/usr/bin/env python3
"""User-only XDG launchers. Never overwrite or remove unrelated files."""
import argparse
import contextlib
import errno
import json
import fcntl
import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from project_paths import ActivePaths
from browser_model import browser_from_config
from desktop_identity import (PROFILE_PREFIX as PREFIX, PROFILE_PREFIXES,
                              legacy_profile_app_id, profile_app_id, valid_name)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ui_resources import MANAGER_ICON, PROFILE_ICON, ICONS, browser_icon

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
APP = MANAGER_ICON
MARK = 'X-Castom-Firefox-Project='
# Exact previously shipped manager PNG used by recognized layout-2 releases.
PREVIOUS_MANAGER_PNG = '4856d231ad9d73492641103dfa26fca891feb55473572aceff8372e7c3c26f7e'
SAFE_PATH = re.compile(r'/[A-Za-z0-9_./-]+')



def data_home():
    value = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local/share')
    return value if value.is_absolute() else Path.home()/'.local/share'


def owner(project):
    project = Path(project).resolve()
    if not SAFE_PATH.fullmatch(str(project)):
        raise ValueError('Project path must contain only ASCII letters, digits, dot, underscore, slash or hyphen')
    return MARK+str(project)


def profile_names(project):
    root = ActivePaths(project).directory('profiles')
    if root.is_symlink():
        raise ValueError('Refusing symlink profiles directory')
    names = []
    for p in sorted(root.glob('*')):
        if not valid_name(p.name) or p.is_symlink() or not p.is_dir():
            continue
        cfg=p/'config.json'
        if not cfg.is_file() or cfg.is_symlink():
            continue
        # Invalid config is not launched; keep a generic management shortcut.
        names.append(p.name)
    return names


def command(project,*args):
    owner(project)
    if not all(re.fullmatch(r'[A-Za-z0-9-]+',a) for a in args):
        raise ValueError('Invalid desktop argument')
    return ' '.join(['/usr/bin/python3',str(Path(project).resolve()/'app/ui/desktop_action.py'),*args])


def icon_path(base, icon, project=PROJECT):
    paths=ActivePaths(project)
    if paths.version==2:
        return paths.directory('icons')/(icon+'.png')
    return Path(base)/'castom-firefox/desktop-icons'/(icon+'.png')

def legacy_png_path(base, icon):
    return Path(base)/'icons/hicolor/128x128/apps'/(icon+'.png')


def icon_value(base, icon, project=PROJECT):
    path=str(icon_path(base,icon,project))
    if not Path(path).is_absolute() or any(c in path for c in '\r\n'):
        raise ValueError('Invalid absolute icon path')
    return path.replace('\\','\\\\')


def profile_identity(project, name):
    """Return display title and icon independently of launch authorization."""
    config=ActivePaths(project).directory('profiles')/name/'config.json'
    try:
        if config.is_symlink(): raise ValueError('Unsafe profile')
        data=json.loads(config.read_text())
        spec=browser_from_config(data)
        return spec.title, browser_icon(data), spec.key
    except (OSError,ValueError):
        return 'Browser', PROFILE_ICON, None


def icons_for(project):
    # Explicit legacy maintenance keeps the old two-name resource contract.
    return ICONS if ActivePaths(project).version==2 else ICONS[:2]


def entry_icon(project, name=None):
    if name is None:
        return APP
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    return profile_identity(project,name)[1] if ActivePaths(project).version==2 else PROFILE_ICON


def entry_id(project, name=None):
    if name is None:
        return APP
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    spec=profile_identity(project,name)
    return _entry_id(project,name,spec)


def _entry_id(project, name, identity):
    # Legacy installations and invalid configurations have no engine-qualified
    # window identity. An invalid profile is never authorized to launch.
    if ActivePaths(project).version==2 and identity[2] is not None:
        return profile_app_id(name,identity[2])
    return legacy_profile_app_id(name)


def profile_entry_paths(apps):
    """Enumerate both current and historical owned-name families."""
    for prefix in PROFILE_PREFIXES:
        yield from apps.glob(prefix+'*.desktop')


def _entry(project,name,base,identity,ident):
    title,icon,_=identity
    if ActivePaths(project).version==1 and name is not None:
        icon=PROFILE_ICON
    lines=['[Desktop Entry]','Type=Application','Version=1.5',
           'Name='+('Castom Firefox Manager' if name is None else title+' - '+name),
           'Comment=Isolated browser profiles', 'Terminal=false','DBusActivatable=false',
           'Categories=Network;WebBrowser;', owner(project)]
    if name is None:
        lines+=['Icon='+icon_value(base,APP,project),'Exec='+command(project,'manager'),'StartupNotify=true']
    else:
        lines+=['Icon='+icon_value(base,icon,project),'Exec='+command(project,'start',name),'StartupNotify=false',
                'Actions=Downloads;Settings;Diagnostics;StopNetwork;']
        if ActivePaths(project).version==2:
            lines.append('StartupWMClass='+ident)
        for action,label,verb in [('Downloads','Open Downloads','downloads'),('Settings','Profile settings','edit'),('Diagnostics','Diagnostics','status'),('StopNetwork','Disconnect network','stop')]:
            lines+=['','[Desktop Action '+action+']','Name='+label,'Name[ru]='+{'Downloads':'Открыть Downloads','Settings':'Настройки профиля','Diagnostics':'Диагностика','StopNetwork':'Отключить сеть'}[action],'Exec='+command(project,verb,name)]
    return '\n'.join(lines)+'\n'


def entry(project,name=None,base=None):
    base=data_home() if base is None else Path(base)
    if name is None:
        return _entry(project,None,base,('',APP,None),APP)
    if not valid_name(name):
        raise ValueError('Invalid profile name')
    identity=profile_identity(project,name)
    return _entry(project,name,base,identity,_entry_id(project,name,identity))


def wanted_entries(project,base=None):
    """Resolve each profile once, using the same identity for name and contents."""
    base=data_home() if base is None else Path(base)
    wanted={APP+'.desktop':entry(project,base=base)}
    for name in profile_names(project):
        identity=profile_identity(project,name)
        ident=_entry_id(project,name,identity)
        wanted[ident+'.desktop']=_entry(project,name,base,identity,ident)
    return wanted


class UnrelatedEntry(ValueError):
    """A regular entry that does not belong to this deployment."""


def read_owned(path,marker):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno==errno.ELOOP:
            raise ValueError('Refusing unsafe path: '+str(path)) from exc
        raise
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                or st.st_nlink!=1 or st.st_mode&0o022 or st.st_size>65536):
            raise ValueError('Refusing unsafe path: '+str(path))
        data=stream.read(65537)
        current=path.lstat()
        if len(data)!=st.st_size or (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):
            raise ValueError('Desktop entry changed while reading: '+str(path))
    if marker.encode() not in data.splitlines():
        raise UnrelatedEntry('Refusing unrelated file: '+str(path))
    return True


@contextlib.contextmanager
def launcher_lock(apps):
    st=apps.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o022:
        raise ValueError('Unsafe applications directory: '+str(apps))
    lock=apps/'.castom-firefox-sync.lock'
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                or st.st_nlink!=1 or st.st_mode&0o077):
            raise ValueError('Unsafe desktop integration lock')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Desktop integration is busy; retry the operation') from None
        current=lock.lstat()
        if (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino):
            raise ValueError('Desktop integration lock replaced')
        yield
    finally:
        os.close(fd)


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove_owned(path,marker):
    try:
        owned=read_owned(path,marker)
    except UnrelatedEntry:
        return
    if owned:
        path.unlink()
        sync_directory(path.parent)


def checked_icon(path, data, previous_digest=None):
    """Allow only exact current or explicitly pinned predecessor icon bytes."""
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno==errno.ELOOP:
            raise ValueError('Refusing unrelated icon: '+str(path)) from exc
        raise
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                or st.st_nlink!=1 or st.st_mode&0o022 or st.st_size>4*1024*1024):
            raise ValueError('Refusing unsafe icon: '+str(path))
        current=stream.read(4*1024*1024+1)
        after=path.lstat()
        if (len(current)!=st.st_size
                or (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                != (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)):
            raise ValueError('Icon changed while reading: '+str(path))
    if current!=data and (previous_digest is None or hashlib.sha256(current).hexdigest()!=previous_digest):
        raise ValueError('Refusing unrelated icon: '+str(path))
    return current


def write_atomic(path,data,marker=None,force=False,previous_digest=None):
    path.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
    if marker is None:
        if checked_icon(path,data,previous_digest)==data and not force:
            return
    elif path.exists() or path.is_symlink():
        read_owned(path,marker)
        if path.read_bytes()==data and not force:
            return
    fd,tmp=tempfile.mkstemp(prefix='.castom-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o644); os.replace(tmp,path)
        sync_directory(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def installed(project=PROJECT,base=None):
    base=data_home() if base is None else Path(base)
    try:
        return read_owned(base/'applications'/(APP+'.desktop'),owner(project))
    except (OSError,ValueError):
        return False


def sync(project=PROJECT,base=None,icon_dir=HERE/'icons',force_refresh=False,*,only_installed=False):
    project=Path(project).resolve(); marker=owner(project)
    base=data_home() if base is None else Path(base)
    apps=base/'applications'
    if only_installed and not os.path.lexists(apps):
        return None
    apps.mkdir(mode=0o755,parents=True,exist_ok=True)
    with launcher_lock(apps):
        # An automatic refresh must not resurrect entries after deactivation.
        if only_installed and not installed(project,base):
            return None
        wanted=wanted_entries(project,base)
        paths=ActivePaths(project)
        icon_paths={icon_path(base,i,project):(Path(icon_dir)/(i+'.png')).read_bytes() for i in icons_for(project)}
        if paths.version==1:
            icon_paths.update({base/'icons/hicolor/scalable/apps'/(i+'.svg'):(Path(icon_dir)/(i+'.svg')).read_bytes() for i in icons_for(project)})
            icon_paths.update({legacy_png_path(base,i):(Path(icon_dir)/(i+'.png')).read_bytes() for i in icons_for(project)})
        # Preflight conflicts before changing any entry.
        for name in wanted: read_owned(apps/name,marker)
        def previous_digest(path):
            # Only the private layout-2 Manager icon may replace known old
            # artwork; never authorize overwriting shared legacy icons.
            return PREVIOUS_MANAGER_PNG if paths.version==2 and path==icon_path(base,APP,project) else None
        for path,content in icon_paths.items():
            checked_icon(path,content,previous_digest(path))
        if paths.version==2:
            paths.directory('icons').mkdir(mode=0o700,exist_ok=True)
        for path,content in icon_paths.items(): write_atomic(path,content,previous_digest=previous_digest(path))
        for name,text in wanted.items(): write_atomic(apps/name,text.encode(),marker,force=force_refresh)
        for p in profile_entry_paths(apps):
            if p.name in wanted: continue
            remove_owned(p,marker)
    return len(wanted)-1


def uninstall(project=PROJECT,base=None,icon_dir=HERE/'icons'):
    base=data_home() if base is None else Path(base); marker=owner(project)
    apps=base/'applications'
    if not os.path.lexists(apps):
        return
    with launcher_lock(apps):
        # Without the owned manager entry, do not touch shared icon names.
        remove_icons=installed(project,base)
        for path in [apps/(APP+'.desktop'),*profile_entry_paths(apps)]:
            remove_owned(path,marker)
        if not remove_icons or ActivePaths(project).version==2:
            return
        for icon in icons_for(project):
            for path in (base/'icons/hicolor/scalable/apps'/(icon+'.svg'),icon_path(base,icon,project),legacy_png_path(base,icon)):
                if not path.is_symlink() and path.is_file() and path.stat().st_uid==os.getuid() and path.read_bytes()==(Path(icon_dir)/path.name).read_bytes():
                    path.unlink()
                    sync_directory(path.parent)


def main():
    if os.getuid()==0: raise SystemExit('Run as normal user')
    parser=argparse.ArgumentParser(); parser.add_argument('action',choices=['sync','uninstall']); args=parser.parse_args()
    try:
        if args.action=='sync': print(f'PASS: manager and {sync(force_refresh=True)} profile launchers installed')
        else: uninstall(); print('PASS: owned launchers removed')
    except (OSError,ValueError) as e: raise SystemExit('ERROR: '+str(e))

if __name__=='__main__': main()
