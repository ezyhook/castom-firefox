#!/usr/bin/env python3
"""Desktop entry dispatch: never start a browser outside its controller."""
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent.parent
BACKEND=PROJECT/'app/core'
sys.path.insert(0,str(BACKEND))
import desktop_entries as entries


def wayland_environment(env=None, uid=None):
    env=dict(os.environ if env is None else env)
    uid=os.getuid() if uid is None else uid
    runtime=Path('/run/user')/str(uid)
    if env.get('XDG_RUNTIME_DIR')!=str(runtime):
        raise ValueError('XDG_RUNTIME_DIR must be the current user systemd runtime directory')
    display=env.get('WAYLAND_DISPLAY','')
    if not re.fullmatch(r'wayland-[0-9]{1,4}',display):
        raise ValueError('WAYLAND_DISPLAY missing or unsupported; launch from GNOME/Hyprland session')
    if not (runtime/display).is_socket():
        raise ValueError('Wayland socket not found: '+str(runtime/display))
    env['XDG_SESSION_TYPE']='wayland'
    return env


def route(action,name=None):
    if action=='manager' and name is None:
        return [sys.executable,str(HERE/'manager.py')]
    if not entries.valid_name(name): raise ValueError('Invalid profile name')
    if action in ('edit','status','stop'):
        return [sys.executable,str(HERE/'manager.py'),name,action]
    if action=='start':
        return [sys.executable,str(BACKEND/'client.py'),'start',name]
    if action=='downloads':
        return None
    raise ValueError('Unknown desktop action')


def downloads(name,env):
    import backend
    home=Path(backend.read_profile(name)['home'])
    folder=home/'Downloads'
    if not folder.is_dir() or folder.is_symlink(): raise ValueError('Downloads missing or symlink: '+str(folder))
    result=subprocess.run(['/usr/bin/xdg-open',str(folder)],env=env,cwd=PROJECT,capture_output=True,text=True)
    if result.returncode: raise ValueError('Cannot open Downloads: '+(result.stderr.strip() or str(result.returncode)))


def error_window(message):
    print('ERROR: '+message,file=sys.stderr)
    try:
        import gi
        gi.require_version('Gtk','4.0')
        from gi.repository import Gio,Gtk
        app=Gtk.Application(application_id='io.github.castomfirefox.LaunchError',flags=Gio.ApplicationFlags.NON_UNIQUE)
        def activate(a):
            w=Gtk.ApplicationWindow(application=a,title='Castom Firefox - error')
            w.set_default_size(540,230)
            b=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=15)
            for side in ('top','bottom','start','end'): getattr(b,'set_margin_'+side)(20)
            b.append(Gtk.Label(label=message,wrap=True,selectable=True,xalign=0))
            close=Gtk.Button(label='Close'); close.connect('clicked',lambda *_:w.close()); b.append(close)
            w.set_child(b); w.present()
        app.connect('activate',activate); app.run([])
    except Exception:
        pass


def main(argv):
    if os.getuid()==0: raise ValueError('Run as normal user')
    if not 1<=len(argv)<=2: raise ValueError('Usage: desktop_action.py manager | start/downloads/edit/status/stop NAME')
    action=argv[0]; name=argv[1] if len(argv)==2 else None
    cmd=route(action,name)
    env=wayland_environment()
    env['PYTHONDONTWRITEBYTECODE']='1'
    if action=='downloads':
        downloads(name,env); return 0
    if not (BACKEND/'client.py').is_file(): raise ValueError('Application backend missing; run the installer')
    if action!='start':
        result=subprocess.run(cmd,cwd=PROJECT,env=env,capture_output=True,text=True)
        if result.returncode: raise ValueError((result.stderr.strip() or result.stdout.strip() or 'Manager launch failed')[:4000])
        return 0
    # Record the chosen profile, even when starting from a launcher rather than GUI.
    import backend,ui_state
    backend.read_profile(name)
    ui_state.save(name)
    result=subprocess.run(cmd,cwd=PROJECT,env=env,capture_output=True,text=True)
    if result.returncode:
        # Never pass the error as command-line arguments; present it inside this process.
        raise ValueError((result.stderr.strip() or result.stdout.strip() or 'Firefox launch failed')[:4000])
    return 0

if __name__=='__main__':
    try: raise SystemExit(main(sys.argv[1:]))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        error_window(str(e)); raise SystemExit(1)
