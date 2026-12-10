"""One startup size policy, independent of selected page or profile.
GDK reports logical/application pixels. Wayland placement remains compositor-owned.
"""
MODES=('auto','manual','maximized')
LABELS=('Автоматический','Свободный','Развёрнутый')
BASE=(1100,740)


def normalize(value):
    return value if isinstance(value,str) and value in MODES else 'auto'


def monitor_size(window):
    """Use window's monitor when known, else conservative minimum of visible monitors."""
    try:
        display=window.get_display()
        surface=window.get_surface()
        monitor=display.get_monitor_at_surface(surface) if surface is not None else None
        if monitor is not None:
            g=monitor.get_geometry()
            if g.width>0 and g.height>0:return g.width,g.height
        monitors=display.get_monitors();sizes=[]
        for i in range(monitors.get_n_items()):
            m=monitors.get_item(i)
            if m is None:continue
            g=m.get_geometry()
            if g.width>0 and g.height>0:sizes.append((g.width,g.height))
        if sizes:return min(w for w,h in sizes),min(h for w,h in sizes)
    except (AttributeError,RuntimeError,TypeError):pass
    return None


def target_size(mode,stored,geometry):
    mode=normalize(mode)
    preferred=tuple(stored) if mode=='manual' else BASE
    if geometry is None:return preferred
    w,h=geometry
    if w<=0 or h<=0:return preferred
    # Geometry includes panels/decorations on Wayland: leave conservative room.
    # Never exceed the monitor, even with an unusually small logical desktop.
    available=(max(1,min(w-32,int(w*.94))),max(1,min(h-64,int(h*.88))))
    return tuple(min(a,b) for a,b in zip(preferred,available))


def configure(window,data):
    mode=normalize(data.get('window_mode'))
    size=target_size(mode,(data['width'],data['height']),monitor_size(window))
    window.set_default_size(*size)
    window.set_resizable(mode!='auto')
    if mode=='maximized':window.maximize()
    else:window.unmaximize()
    return size


def record_manual_size(data,window,start_mode,reset=False):
    result=dict(data)
    # Remember only genuine manual window geometry. Maximized allocations and
    # auto-clamped sizes must not overwrite the user's previous manual choice.
    if not reset and start_mode=='manual' and window.get_mapped() and not window.is_maximized() and not window.is_fullscreen():
        w,h=window.get_default_size()
        if 320<=w<=3000 and 240<=h<=2200:result.update(width=w,height=h)
    return result
