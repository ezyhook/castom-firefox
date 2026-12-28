#!/usr/bin/env python3
"""Inspect the desktop entries that GIO actually sees, and decode their icons."""
import os
import sys
from pathlib import Path
import desktop_entries as d


def main():
    import gi
    gi.require_version('GdkPixbuf','2.0')
    from gi.repository import Gio, GdkPixbuf
    base = d.data_home()
    print('XDG_DATA_HOME:', base)
    dirs = [base, *(Path(p) for p in (os.environ.get('XDG_DATA_DIRS') or '/usr/local/share:/usr/share').split(':') if p)]
    print('XDG_DATA_DIRS:', ':'.join(map(str,dirs)))
    names = [d.APP, *(d.PREFIX+n for n in d.profile_names(d.PROJECT))]
    errors = 0
    for name in names:
        ident = name + '.desktop'
        print('\n===', ident, '===')
        for root in dirs:
            p = root/'applications'/ident
            if p.exists(): print('candidate:', p)
        app = Gio.DesktopAppInfo.new(ident)
        if app is None:
            print('FAIL: GIO does not find desktop entry'); errors += 1; continue
        print('GIO entry:', app.get_filename())
        if Path(app.get_filename()) != base/'applications'/ident:
            print('FAIL: unexpected desktop entry selected'); errors += 1
        icon = app.get_icon()
        print('GIO icon:', icon.to_string() if icon else '(none)')
        path = d.icon_path(base,d.entry_icon(d.PROJECT, None if name == d.APP else name[len(d.PREFIX):]))
        if not isinstance(icon, Gio.FileIcon) or icon.get_file().get_path() != str(path):
            print('FAIL: GIO did not select expected icon:', path); errors += 1; continue
        try:
            pix = GdkPixbuf.Pixbuf.new_from_file(str(path))
            print('PASS: decoded PNG', pix.get_width(), 'x', pix.get_height())
        except Exception as exc:
            print('FAIL: PNG decode:', str(exc)); errors += 1
    print('\nRESULT:', 'FAIL: '+str(errors) if errors else 'PASS: GIO entries and image decoding; GNOME Shell rendering still needs visual check')
    return int(bool(errors))


if __name__ == '__main__':
    try: sys.exit(main())
    except (OSError, ValueError, ImportError) as exc: sys.exit('ERROR: '+str(exc))
