"""One engine-to-icon mapping for desktop entries and GTK.

Artwork identity is independent from session state and network verification.
No user-controlled file name or path is accepted by the image helper.
"""
from pathlib import Path
from types import MappingProxyType

from browser_model import browser_from_config

MANAGER_ICON = 'io.github.castomfirefox.Manager'
PROFILE_ICON = 'io.github.castomfirefox.Profile'
BROWSER_ICONS = MappingProxyType({
    'firefox': PROFILE_ICON + '.Firefox',
    'librewolf': PROFILE_ICON + '.LibreWolf',
})
ICONS = (MANAGER_ICON, PROFILE_ICON, *BROWSER_ICONS.values())
ICON_DIR = Path(__file__).resolve().parent / 'icons'


def browser_icon(config):
    """Only immutable engine identity selects an icon; invalid data uses fallback."""
    try:
        return BROWSER_ICONS[browser_from_config(config).key]
    except (ValueError, KeyError):
        return PROFILE_ICON


def icon_file(icon, icon_dir=ICON_DIR):
    if icon not in ICONS:
        raise ValueError('Unknown application icon')
    return Path(icon_dir) / (icon + '.png')


def scaled_pixbuf(path, size):
    """Decode at the requested dimensions, not the source raster dimensions."""
    import gi
    gi.require_version('GdkPixbuf', '2.0')
    from gi.repository import GdkPixbuf
    return GdkPixbuf.Pixbuf.new_from_file_at_scale(path, size, size, True)


def set_image(image, icon, size):
    path = str(icon_file(icon))
    identity = (path, size)
    if getattr(image, '_cf_icon_identity', None) != identity:
        image.set_from_pixbuf(scaled_pixbuf(path, size))
        image._cf_icon_identity = identity


def image(Gtk, icon, size=32):
    widget = Gtk.Image()
    set_image(widget, icon, size)
    return widget


def browser_factory(Gtk, keys):
    """Native DropDown factory, keeping selected indices and keyboard behavior."""
    factory = Gtk.SignalListItemFactory()
    def setup(_factory, item):
        row = Gtk.Box(spacing=8)
        row.append(Gtk.Image())
        row.append(Gtk.Label(xalign=0))
        item.set_child(row)

    def bind(_factory, item):
        key = keys[item.get_position()]
        row = item.get_child()
        set_image(row.get_first_child(), browser_icon({'browser': key}), 28)
        row.get_last_child().set_text(item.get_item().get_string())

    factory.connect('setup', setup)
    factory.connect('bind', bind)
    return factory
