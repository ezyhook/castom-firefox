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
ROW_ICON_SIZE = 40
HEADING_ICON_SIZE = 48
SELECTOR_ICON_SIZE = 32
ABOUT_ICON_SIZE = 80
COMPONENT_ICON_SIZE = 32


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


def scaled_texture(path, size):
    import gi
    gi.require_version('Gdk', '4.0')
    from gi.repository import Gdk
    return Gdk.Texture.new_for_pixbuf(scaled_pixbuf(path, size))


def set_image(picture, icon, size):
    path = str(icon_file(icon))
    identity = (path, size)
    if getattr(picture, '_cf_icon_identity', None) != identity:
        picture.set_paintable(scaled_texture(path, size))
        picture.set_size_request(size, size)
        picture._cf_icon_identity = identity


def picture_widget(Gtk):
    # Gtk.Image renders theme-sized icons even when handed a large pixbuf.
    # Picture preserves the requested square size; center it so rows don't
    # expand the artwork to fill all available space.
    widget = Gtk.Picture(halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
    widget.set_can_shrink(False)
    return widget


def image(Gtk, icon, size=ROW_ICON_SIZE):
    widget = picture_widget(Gtk)
    set_image(widget, icon, size)
    return widget


def browser_factory(Gtk, keys):
    """Native DropDown factory, keeping selected indices and keyboard behavior."""
    factory = Gtk.SignalListItemFactory()
    def setup(_factory, item):
        row = Gtk.Box(spacing=8)
        row.append(picture_widget(Gtk))
        row.append(Gtk.Label(xalign=0))
        item.set_child(row)

    def bind(_factory, item):
        key = keys[item.get_position()]
        row = item.get_child()
        set_image(row.get_first_child(), browser_icon({'browser': key}), SELECTOR_ICON_SIZE)
        row.get_last_child().set_text(item.get_item().get_string())

    factory.connect('setup', setup)
    factory.connect('bind', bind)
    return factory
