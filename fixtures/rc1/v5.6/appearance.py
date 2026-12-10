"""Application-local GTK theme and symbolic navigation icons."""

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "v5.6")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
THEMES=('system','light','dark')
LABELS=(tr('Системная'),tr('Светлая'),tr('Тёмная'))
ICONS={'profiles':'web-browser-symbolic','proxies':'network-workgroup-symbolic','dns':'network-server-symbolic','updates':'software-update-available-symbolic','backups':'document-save-symbolic','transfer':'object-flip-horizontal-symbolic','archives':'folder-documents-symbolic','diagnostics':'utilities-system-monitor-symbolic','settings':'preferences-system-symbolic','about':'help-about-symbolic'}


def normalize(value):return value if isinstance(value,str) and value in THEMES else 'system'


def apply(settings,theme):
    theme=normalize(theme)
    if settings is None:return
    if theme=='system':
        settings.reset_property('gtk-theme-name')
        settings.reset_property('gtk-application-prefer-dark-theme')
    else:
        # Force the GTK built-in Adwaita variant for this process only.
        settings.set_property('gtk-theme-name','Adwaita')
        settings.set_property('gtk-application-prefer-dark-theme',theme=='dark')


def sidebar(app,Gtk,sections):
    side=Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
    side.add_css_class('navigation-sidebar');side.set_size_request(190,-1)
    rows={};keys={};attention={}
    for key,label in sections:
        row=Gtk.ListBoxRow();line=Gtk.Box(spacing=10)
        for edge in ('start','end','top','bottom'):getattr(line,'set_margin_'+edge)(8)
        image=Gtk.Image.new_from_icon_name(ICONS[key]);line.append(image)
        line.append(Gtk.Label(label=label,xalign=0,hexpand=True))
        dot=Gtk.Image.new_from_icon_name('software-update-available-symbolic');dot.set_visible(False);line.append(dot)
        row.set_child(line);side.append(row);rows[key]=row;keys[row]=key;attention[key]=dot
    def selected(_list,row):
        if row is not None and keys[row]!=app.stack.get_visible_child_name():app.stack.set_visible_child_name(keys[row])
    def sync(*_):
        key=app.stack.get_visible_child_name()
        if key in rows and side.get_selected_row()!=rows[key]:side.select_row(rows[key])
    side.connect('row-selected',selected)
    app.stack.connect('notify::visible-child-name',sync)
    app.nav_rows=rows
    for key in rows:
        page=app.stack.get_page(app.stack.get_child_by_name(key))
        def changed(p,*_,key=key):attention[key].set_visible(p.get_needs_attention())
        page.connect('notify::needs-attention',changed);changed(page)
    sync();return side
