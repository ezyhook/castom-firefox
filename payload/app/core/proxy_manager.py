#!/usr/bin/env python3

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import os
import threading
import gi
gi.require_version('Gtk','4.0')
from gi.repository import Gio, GLib, Gtk
from proxies import Catalogue, KINDS


class Panel:
    def __init__(self):
        self.catalog = Catalogue()
        self.items = {}
        self.ids = []
        self.busy = False

    def build_page(self, parent):
        self.win = parent
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12)
        for side in ('top','bottom','start','end'):
            getattr(box,'set_margin_'+side)(16)
        title = Gtk.Label(label=tr('Каталог прокси'),xalign=0); title.add_css_class('title-1'); box.append(title)
        box.append(Gtk.Label(label=tr('Прокси назначаются в редакторе профиля. Используемый профиль нужно закрыть перед изменением прокси. Проверка выполняется из основной системы, не из NetNS Firefox.'),wrap=True,xalign=0))
        self.selector = Gtk.DropDown.new_from_strings([])
        self.selector.connect('notify::selected',lambda *_: self.render()); box.append(self.selector)
        self.detail = Gtk.Label(xalign=0,wrap=True,selectable=True); box.append(self.detail)
        grid = Gtk.Grid(column_spacing=8,row_spacing=8,column_homogeneous=True); box.append(grid)
        self.buttons = {}
        for i,(key,label,action) in enumerate([('add',tr('Добавить'),lambda: self.edit(None)),('edit',tr('Редактировать'),lambda: self.edit(self.selected())),('test',tr('Проверить IPv4 / IPv6'),self.test),('delete',tr('Удалить'),self.confirm_delete),('refresh',tr('Обновить'),self.reload)]):
            b=Gtk.Button(label=label,hexpand=True); b.connect('clicked',lambda _,fn=action: fn()); grid.attach(b,i%2,i//2,1,1); self.buttons[key]=b
        box.append(Gtk.Label(label=tr('Проверка отправляет запросы к api.ipify.org и api6.ipify.org через выбранный прокси. DNS-имя самого прокси разрешается системой. HTTP и SOCKS5 без TLS не шифруют авторизацию до прокси.'),wrap=True,xalign=0))
        self.message = Gtk.Label(xalign=0,wrap=True,selectable=True); box.append(self.message)
        self.render()
        self.work(self.catalog.list,self.loaded)
        return box

    def work(self,fn,done):
        if self.busy: return
        self.busy=True; self.render()
        def worker():
            try: value,error=fn(),None
            except Exception as exc: value,error=None,str(exc)
            def finish():
                self.busy=False; done(value,error); self.render(); return GLib.SOURCE_REMOVE
            GLib.idle_add(finish)
        threading.Thread(target=worker,daemon=True).start()

    def selected(self):
        i=self.selector.get_selected()
        return self.ids[i] if i<len(self.ids) else None

    def render(self):
        item=self.items.get(self.selected())
        if item:
            self.detail.set_text(tr('{0}  {2}:{4}\nАвторизация: {6}').format(f"{item['kind']}", '', f"{item['host']}", '', f"{item['port']}", '', f"{(tr('да, GNOME Keyring') if item['auth'] else tr('нет'))}"))
        else: self.detail.set_text(tr('Каталог пуст. Нажми «Добавить» и укажи свой прокси.') if not self.items else tr('Нет выбранного прокси'))
        for key,b in self.buttons.items():
            b.set_sensitive(not self.busy and (key in ('add','refresh') or item is not None))

    def loaded(self,data,error):
        if error: self.message.set_text(error); return
        previous=self.selected(); self.items=data; self.ids=sorted(data,key=lambda k:data[k]['name'].casefold())
        self.selector.set_model(Gtk.StringList.new([data[k]['name']+' — '+data[k]['kind'] for k in self.ids]))
        if self.ids: self.selector.set_selected(self.ids.index(previous) if previous in self.ids else 0)

    def reload(self): self.work(self.catalog.list,self.loaded)

    def modal(self,title):
        win=Gtk.Window(title=title,transient_for=self.win,modal=True)
        win.set_default_size(600,490)
        box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12)
        for side in ('top','bottom','start','end'): getattr(box,'set_margin_'+side)(16)
        win.set_child(box); return win,box

    def edit(self,ident):
        existing=self.items.get(ident,{})
        win,box=self.modal(tr('Редактировать прокси') if ident else tr('Добавить прокси'))
        grid=Gtk.Grid(column_spacing=12,row_spacing=12); box.append(grid)
        def attach(row,label,widget):
            grid.attach(Gtk.Label(label=label,xalign=0),0,row,1,1); widget.set_hexpand(True); grid.attach(widget,1,row,1,1)
        name=Gtk.Entry(text=existing.get('name','')); attach(0,tr('Название'),name)
        kind=Gtk.DropDown.new_from_strings(list(KINDS)); kind.set_selected(KINDS.index(existing.get('kind','SOCKS5'))); attach(1,tr('Протокол'),kind)
        host=Gtk.Entry(text=existing.get('host','127.0.0.1')); attach(2,tr('IPv4 / DNS-имя'),host)
        port=Gtk.SpinButton.new_with_range(1,65535,1); port.set_value(existing.get('port',1080)); attach(3,tr('Порт'),port)
        auth=Gtk.CheckButton(label=tr('Использовать логин и пароль'),active=existing.get('auth',False)); grid.attach(auth,0,4,2,1)
        user=Gtk.PasswordEntry(show_peek_icon=True); attach(5,tr('Логин'),user)
        password=Gtk.PasswordEntry(show_peek_icon=True); attach(6,tr('Пароль'),password)
        def toggle(*_): user.set_sensitive(auth.get_active()); password.set_sensitive(auth.get_active())
        auth.connect('toggled',toggle); toggle()
        hint=Gtk.Label(label=tr('При редактировании оставьте оба поля пустыми, чтобы сохранить прежние данные авторизации. При смене адреса, порта или протокола их необходимо ввести заново. HTTPS проверяет сертификат прокси.'),wrap=True,xalign=0); box.append(hint)
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END); box.append(row)
        cancel=Gtk.Button(label=tr('Отмена')); cancel.connect('clicked',lambda *_:win.close()); row.append(cancel)
        save=Gtk.Button(label=tr('Сохранить')); save.add_css_class('suggested-action'); row.append(save)
        def accepted(*_):
            fields=dict(name=name.get_text(),kind=KINDS[kind.get_selected()],host=host.get_text().strip(),port=port.get_value_as_int(),auth=auth.get_active())
            u,p=(user.get_text(),password.get_text()) if fields['auth'] else ('','')
            save.set_sensitive(False); cancel.set_sensitive(False)
            def finished(value,error):
                save.set_sensitive(True); cancel.set_sensitive(True)
                if error: hint.set_text(error); return
                user.set_text(''); password.set_text(''); win.close()
                self.message.set_text(value[1] or tr('Сохранено')); self.reload()
            self.work(lambda:self.catalog.save(ident,fields,u,p),finished)
        save.connect('clicked',accepted); win.present()

    def test(self):
        ident=self.selected()
        if ident is None: return
        self.message.set_text(tr('Проверяем ')+self.items[ident]['name']+'…')
        self.work(lambda:self.catalog.test(ident),lambda value,error:self.message.set_text(error or value))

    def confirm_delete(self):
        ident=self.selected()
        if ident is None: return
        win,box=self.modal(tr('Удалить запись?'))
        box.append(Gtk.Label(label=tr('Удалить ')+self.items[ident]['name']+tr(' из каталога и удалить сохранённый секрет? Прокси, назначенный профилю или архиву, удалить нельзя.'),wrap=True,xalign=0))
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END); box.append(row)
        cancel=Gtk.Button(label=tr('Отмена')); cancel.connect('clicked',lambda *_:win.close()); row.append(cancel)
        delete=Gtk.Button(label=tr('Удалить')); delete.add_css_class('destructive-action'); row.append(delete)
        def accepted(*_):
            win.close()
            def finished(value,error): self.message.set_text(error or value or tr('Удалено')); self.reload()
            self.work(lambda:self.catalog.delete(ident),finished)
        delete.connect('clicked',accepted); win.present()


class App(Gtk.Application, Panel):
    def __init__(self):
        Gtk.Application.__init__(self,application_id='io.github.castomfirefox.Proxies',flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        Panel.__init__(self)

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present(); return
        win=Gtk.ApplicationWindow(application=self,title=tr('Castom Firefox — Прокси'))
        win.set_default_size(710,500)
        win.set_child(self.build_page(win))
        win.connect('close-request',lambda *_: self.busy or getattr(self,'pending',False))
        win.present()

if __name__=='__main__':
    if os.getuid()==0: raise SystemExit('Run as normal user')
    os.umask(0o077)
    raise SystemExit(App().run(None))
