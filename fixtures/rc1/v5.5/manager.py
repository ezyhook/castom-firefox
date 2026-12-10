#!/usr/bin/env python3
import os
import subprocess
import threading
import time
from pathlib import Path
from zoneinfo import available_timezones

import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gio, GLib, Gtk

import backend as b
import ui_state
from proxies import Catalogue
from dns_catalog import Catalogue as DNSCatalogue
from dns_settings import PRESETS


class Manager(Gtk.Application):
    def __init__(self):
        super().__init__(application_id='io.github.castomfirefox.Manager',
                         flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.profiles = {}
        self.pending = {}
        self.scanning = False
        self.creating = False
        self.rebuilding = False
        self.last_profile = ui_state.load()

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present()
            return
        self.window = Gtk.ApplicationWindow(application=self, title='Castom Firefox Manager v5.5')
        self.window.set_default_size(900, 690)
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for side in ('top', 'bottom', 'start', 'end'):
            getattr(root, 'set_margin_' + side)(18)
        self.window.set_child(root)
        header = Gtk.Box(spacing=8)
        title = Gtk.Label(label='Профили Firefox · v5.5', xalign=0, hexpand=True)
        title.add_css_class('title-1')
        header.append(title)
        refresh = Gtk.Button(label='Обновить')
        refresh.connect('clicked', lambda *_: self.refresh())
        header.append(refresh)
        self.create_button = Gtk.Button(label='Создать профиль')
        self.create_button.add_css_class('suggested-action')
        self.create_button.connect('clicked', self.create_dialog)
        header.append(self.create_button)
        archive_button = Gtk.Button(label='Архивы')
        archive_button.connect('clicked', self.restore_dialog)
        header.append(archive_button)
        proxy_button=Gtk.Button(label='Прокси')
        proxy_button.connect('clicked',lambda *_: subprocess.Popen(['/usr/bin/python3',str(b.HERE/'proxy_manager.py')],cwd=b.PROJECT))
        header.append(proxy_button)
        dns_button=Gtk.Button(label="DNS")
        dns_button.connect("clicked",lambda *_: self.dns_dialog())
        header.append(dns_button)
        root.append(header)
        self.selector = Gtk.DropDown.new_from_strings([])
        self.selector.set_hexpand(True)
        self.names = []
        self.selector.connect('notify::selected', self.on_selection_changed)
        root.append(self.selector)
        self.detail = Gtk.Label(xalign=0, selectable=True, wrap=True)
        root.append(self.detail)
        self.state = Gtk.Label(xalign=0, wrap=True)
        self.state.add_css_class('heading')
        root.append(self.state)
        grid = Gtk.Grid(column_spacing=8, row_spacing=8, column_homogeneous=True)
        root.append(grid)
        self.buttons = {}
        actions = [('start', 'Запустить Firefox'), ('downloads', 'Открыть Downloads'),
                   ('status', 'Диагностика'), ('journal', 'Журнал сети'),
                   ('stop', 'Отключить сеть'), ('edit', 'Редактировать'), ('archive', 'В архив')]
        for i, (action, label) in enumerate(actions):
            btn = Gtk.Button(label=label, hexpand=True)
            if action == 'start':
                btn.add_css_class('suggested-action')
            btn.connect('clicked', lambda _, a=action: self.action(a))
            grid.attach(btn, i % 2, i // 2, 1, 1)
            self.buttons[action] = btn
        note = Gtk.Label(label='Сеть управляется системной службой. Пароль не нужен. '
                         'Чтобы завершить сессию, закрой Firefox обычным способом.', xalign=0, wrap=True)
        note.add_css_class('dim-label')
        root.append(note)
        self.message = Gtk.Label(xalign=0, wrap=True, selectable=True)
        root.append(self.message)
        self.errors = Gtk.Label(xalign=0, wrap=True, selectable=True)
        scroller = Gtk.ScrolledWindow(vexpand=True, min_content_height=65)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_child(self.errors)
        root.append(scroller)
        self.window.present()
        self.render()
        self.refresh()
        GLib.timeout_add_seconds(4, self.refresh)

    def work(self, fn, done):
        def worker():
            try:
                value, error = fn(), None
            except Exception as exc:
                value, error = None, str(exc)
            GLib.idle_add(done, value, error)
        threading.Thread(target=worker, daemon=True).start()

    def refresh(self):
        if not self.scanning:
            self.scanning = True
            self.work(b.snapshot, self.on_snapshot)
        return GLib.SOURCE_CONTINUE

    def on_snapshot(self, result, error):
        self.scanning = False
        if error:
            self.errors.set_text('Ошибка обновления: ' + error)
            self.profiles = {}
            self.render()
            return GLib.SOURCE_REMOVE
        profiles, errors = result
        selected = self.selected_name()
        self.profiles = {p['name']: p for p in profiles}
        self.rebuilding = True
        names = [p['name'] for p in profiles]
        labels = [p['name'] + ' — ' + {'active':'сеть активна', 'inactive':'сеть выключена',
                  'partial':'неполная сеть', 'unknown':'нет данных'}[p['network']] for p in profiles]
        if names != self.names or labels != getattr(self, 'labels', []):
            self.names = names
            self.labels = labels
            self.selector.set_model(Gtk.StringList.new(labels))
            if names:
                target = ui_state.choose(names, selected, self.last_profile)
                self.selector.set_selected(names.index(target))
        self.rebuilding = False
        self.errors.set_text('\n'.join(errors))
        self.render()
        return GLib.SOURCE_REMOVE

    def remember_profile(self, name):
        if not name or name == self.last_profile:
            return
        try:
            ui_state.save(name)
        except (OSError, ValueError) as exc:
            self.message.set_text('Не удалось сохранить выбор профиля: ' + str(exc))
        else:
            self.last_profile = name

    def on_selection_changed(self, *_):
        if self.rebuilding:
            return
        name = self.selected_name()
        if name in self.profiles:
            self.remember_profile(name)
        self.render()

    def selected_name(self):
        index = self.selector.get_selected()
        return self.names[index] if index < len(self.names) else None

    def selected(self):
        return self.profiles.get(self.selected_name())

    def render(self):
        if self.rebuilding:
            return
        p = self.selected()
        for button in self.buttons.values():
            button.set_sensitive(bool(p))
        if not p:
            self.detail.set_text('Нет доступных профилей. Создай профиль или обнови список.')
            self.state.set_text('')
            return
        self.detail.set_text(f"Часовой пояс: {p['timezone']}\nЛокаль: {p['locale']} · {p['language']}\n"
                             f"Прокси: {p.get('proxy_label',p['upstream'])}    Gateway: 127.0.0.1:{p['gateway']}\n"
                             f"DNS: {p['dns']['host']} ({p['dns']['ip']}) · {p['ip_mode']}\nDownloads: {p['home']}/Downloads")
        dns, host, relay = p['services']
        session = {'held':'блокировка занята', 'free':'блокировка свободна',
                   'unknown':'нет данных'}[p['session']]
        self.state.set_text(f'Службы: DNS {dns} · Host {host} · NetNS {relay}\nСессия: {session}')
        pending = time.monotonic() < self.pending.get(p['name'], 0)
        self.buttons['start'].set_sensitive(p.get('proxy_ready',False) and not pending and p['session'] == 'free' and p['network'] == 'inactive')
        self.buttons['stop'].set_sensitive(not pending and p['network'] != 'inactive')
        for action in ('edit', 'archive'):
            self.buttons[action].set_sensitive(not pending and p['session'] == 'free' and p['network'] == 'inactive')

    def action(self, action):
        p = self.selected()
        if not p:
            return
        name = p['name']
        if action == 'edit':
            self.profile_dialog(p)
        elif action == 'archive':
            self.confirm('Архивировать профиль '+name+'?',
                         'Весь профиль и Downloads будут перемещены в archives-v4. Восстановление возможно под тем же именем.',
                         lambda: self.maintenance('archive', name))
        elif action == 'stop':
            self.confirm('Отключить сеть профиля '+name+'?',
                         'Firefox останется открытым без сети. Для восстановления закрой браузер и запусти снова.',
                         lambda: self.launch('stop', name))
        else:
            self.launch(action, name)

    def modal(self, title):
        window = Gtk.Window(title=title, transient_for=self.window, modal=True)
        window.set_default_size(580, 500)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for side in ('top', 'bottom', 'start', 'end'):
            getattr(box, 'set_margin_' + side)(18)
        window.set_child(box)
        return window, box

    def confirm(self, title, text, callback):
        window, box = self.modal(title)
        window.set_default_size(520, 200)
        box.append(Gtk.Label(label=text, xalign=0, wrap=True))
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel = Gtk.Button(label='Отмена')
        cancel.connect('clicked', lambda *_: window.close())
        ok = Gtk.Button(label='Подтвердить')
        def accepted(*_):
            window.close()
            callback()
        ok.connect('clicked', accepted)
        row.append(cancel); row.append(ok); box.append(row)
        window.present()

    def maintenance(self, action, name, *args):
        self.pending[name] = float('inf')
        self.render()
        self.message.set_text('Операция '+action+'…')
        def execute():
            result = subprocess.run([str(x) for x in b.maintenance_args(action,name,*args)], cwd=b.PROJECT,
                                    capture_output=True,text=True,timeout=180)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip() or 'Ошибка операции')
            return result.stdout.strip()
        def done(value, error):
            self.pending.pop(name,None)
            self.message.set_text(error or value or 'Готово')
            self.refresh()
            self.render()
            return GLib.SOURCE_REMOVE
        self.work(execute, done)

    def restore_dialog(self, *_):
        window, box = self.modal('Архивы профилей')
        names = b.archives()
        if not names:
            box.append(Gtk.Label(label='Нет архивов.'))
        else:
            selector = Gtk.DropDown.new_from_strings(names)
            box.append(selector)
            box.append(Gtk.Label(label='Восстановление под исходным именем. При конфликте имени или порта операция будет отменена.', wrap=True, xalign=0))
            button = Gtk.Button(label='Восстановить выбранный')
            def restore(*_):
                i = selector.get_selected()
                if i < len(names):
                    token = names[i]
                    window.close()
                    self.maintenance('restore', token)
            button.connect('clicked', restore)
            box.append(button)
        close = Gtk.Button(label='Закрыть'); close.connect('clicked', lambda *_: window.close()); box.append(close)
        window.present()

    def show_output(self, title, output):
        window, box = self.modal(title)
        window.set_default_size(850, 620)
        view = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text(output or 'Нет данных')
        scroll = Gtk.ScrolledWindow(vexpand=True,hexpand=True)
        scroll.set_child(view)
        box.append(scroll)
        close = Gtk.Button(label='Закрыть')
        close.connect('clicked',lambda *_: window.close())
        box.append(close)
        window.present()

    def launch(self, action, name):
        if action == 'start':
            self.remember_profile(name)
        if action in ('start', 'stop'):
            self.pending[name] = time.monotonic() + 8 if action == 'start' else float('inf')
        self.message.set_text(f'Операция {action}: {name}…')
        self.render()
        args = [b.V4 / 'downloads.sh', name] if action == 'downloads' else b.terminal_args(action, name)
        def execute():
            result = subprocess.run([str(x) for x in args], cwd=b.PROJECT, capture_output=True, text=True,
                                    timeout=None if action=='start' else 180)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f'{action}: код выхода {result.returncode}')
            return result.stdout.strip()
        def done(value, error):
            if action in ('start','stop'):
                self.pending.pop(name,None)
            if action in ('status','journal') and not error:
                self.show_output(action+': '+name,value)
            self.message.set_text(error or (f'{name}: сессия завершена' if action=='start' else 'Готово'))
            self.refresh()
            self.render()
            return GLib.SOURCE_REMOVE
        self.work(execute, done)

    def dns_dialog(self):
        window, box = self.modal('Каталог DNS-over-HTTPS')
        window.set_default_size(710, 540)
        cat=DNSCatalogue()
        dropdown=Gtk.DropDown.new_from_strings([])
        box.append(dropdown)
        grid=Gtk.Grid(column_spacing=12,row_spacing=10)
        box.append(grid)
        fields={}
        for i,(key,label) in enumerate((('name','Название'),('ip','IPv4 сервера'),('host','TLS-имя сервера'),('port','HTTPS порт'),('path','Путь DoH'))):
            grid.attach(Gtk.Label(label=label,xalign=0),0,i,1,1)
            fields[key]=Gtk.Entry(hexpand=True)
            grid.attach(fields[key],1,i,1,1)
        note=Gtk.Label(label='Встроенные записи защищены от изменения. При сохранении профиля копируется выбранная конфигурация DNS. Изменения каталога не влияют на существующие профили; выбери DNS заново в редакторе профиля.',wrap=True,xalign=0)
        box.append(note)
        msg=Gtk.Label(xalign=0,wrap=True,selectable=True);box.append(msg)
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END)
        box.append(row)
        save=Gtk.Button(label='Сохранить');delete=Gtk.Button(label='Удалить');check=Gtk.Button(label='Проверить через профиль');close=Gtk.Button(label='Закрыть')
        row.append(save);row.append(delete);row.append(check);row.append(close)
        save.add_css_class('suggested-action');delete.add_css_class('destructive-action')
        close.connect('clicked',lambda *_: window.close())
        names=[];items={};rebuilding=False
        def selected(*_):
            if rebuilding: return
            idx=dropdown.get_selected()
            name=names[idx] if idx<len(names) else None
            current=items.get(name,{'ip':'','host':'','port':443,'path':'/dns-query'})
            fields['name'].set_text(name or '')
            for k,v in current.items(): fields[k].set_text(str(v))
            builtin=name in PRESETS
            for f in fields.values(): f.set_editable(not builtin)
            save.set_sensitive(not builtin);delete.set_sensitive(name is not None and not builtin)
        def refresh(name=None):
            nonlocal rebuilding
            try:
                fresh=cat.list()
                rebuilding=True;items.clear();items.update(fresh);names[:]=[None,*items]
                dropdown.set_model(Gtk.StringList.new(['Добавить новый DNS…',*items]))
                dropdown.set_selected(names.index(name) if name in names else 0)
            except Exception as exc:
                msg.set_text(str(exc));save.set_sensitive(False);delete.set_sensitive(False);return
            finally: rebuilding=False
            selected()
        def store(*_):
            try:
                idx=dropdown.get_selected(); old=names[idx]
                name=fields['name'].get_text().strip()
                dns={k:fields[k].get_text().strip() for k in ('ip','host','port','path')}
                dns['port']=int(dns['port']);cat.save(old,name,dns)
                refresh(name);msg.set_text('DNS сохранён. Назначь его в редакторе профиля.')
            except Exception as exc: msg.set_text(str(exc))
        def remove(*_):
            try:
                name=names[dropdown.get_selected()];cat.delete(name);refresh();msg.set_text('Запись удалена. Настройки существующих профилей сохранены.')
            except Exception as exc: msg.set_text(str(exc))
        def test(*_):
            profile=self.selected()
            try:
                name=names[dropdown.get_selected()]
                if not profile or name is None: raise ValueError('Выбери работающий профиль и сохранённый DNS')
                from dns_probe import probe
                dns=items[name]; profile_name=profile['name']
            except Exception as exc: msg.set_text(str(exc));return
            check.set_sensitive(False);msg.set_text('Проверка через активный gateway…')
            def done(value,error):
                msg.set_text(error or value);check.set_sensitive(True);return GLib.SOURCE_REMOVE
            self.work(lambda:probe(profile_name,dns),done)
        dropdown.connect('notify::selected',selected);save.connect('clicked',store);delete.connect('clicked',remove);check.connect('clicked',test)
        refresh();window.present()

    def create_dialog(self, *_):
        self.profile_dialog(None)

    def profile_dialog(self, existing):
        if self.creating:
            return
        window, box = self.modal('Редактировать профиль' if existing else 'Новый профиль')
        window.set_default_size(740,650)
        grid = Gtk.Grid(column_spacing=12, row_spacing=12)
        box.append(grid)
        fields = {}
        specs = [('name','Имя',''), ('timezone','Часовой пояс','America/New_York'),
                 ('locale','Локаль','en_US.UTF-8'), ('language','Язык Firefox','en-US')]
        for i, (key, label, default) in enumerate(specs):
            grid.attach(Gtk.Label(label=label, xalign=0), 0, i, 1, 1)
            fields[key] = Gtk.Entry(text=existing[key] if existing else default, hexpand=True)
            grid.attach(fields[key], 1, i, 1, 1)
        fields['name'].set_editable(not existing)
        used = {p['gateway'] for p in self.profiles.values()}
        gateway = Gtk.SpinButton.new_with_range(1101,1199,1)
        gateway.set_value(existing['gateway'] if existing else next((n for n in range(1103,1200) if n not in used and n not in (1196,1197)),1103))
        grid.attach(Gtk.Label(label='Gateway port',xalign=0),0,4,1,1); grid.attach(gateway,1,4,1,1)
        try:
            items=Catalogue().read()
        except Exception as exc:
            window.close(); self.message.set_text(str(exc)); return
        ids=list(items)
        labels=[f"{items[i]['name']} · {items[i]['kind']} · {items[i]['host']}:{items[i]['port']}" for i in ids]
        upstream=Gtk.DropDown.new_from_strings(['Выбрать прокси…']+labels)
        chosen=existing['upstream'] if existing else None
        if chosen in ids: upstream.set_selected(ids.index(chosen)+1)
        elif chosen:
            match=[i for i in ids if items[i]['host']=='127.0.0.1' and str(items[i]['port'])==chosen and items[i]['kind']=='SOCKS5' and not items[i]['auth']]
            if len(match)==1: upstream.set_selected(ids.index(match[0])+1)
        grid.attach(Gtk.Label(label='Прокси из каталога',xalign=0),0,5,1,1); grid.attach(upstream,1,5,1,1)
        try:
            dns_items=DNSCatalogue().list()
        except Exception as exc:
            window.close(); self.message.set_text(str(exc)); return
        chosen_dns=existing['dns'] if existing else PRESETS['Cloudflare']
        dns_values=list(dns_items.values()); dns_names=list(dns_items)
        if chosen_dns not in dns_values:
            dns_values.append(chosen_dns); dns_names.append('Текущий DNS профиля')
        dns_select=Gtk.DropDown.new_from_strings([f'{n} · {d["ip"]}' for n,d in zip(dns_names,dns_values)])
        dns_select.set_selected(dns_values.index(chosen_dns))
        grid.attach(Gtk.Label(label='DNS-over-HTTPS',xalign=0),0,6,1,1); grid.attach(dns_select,1,6,1,1)
        ip_select=Gtk.DropDown.new_from_strings(['IPv4 + IPv6 (Dual Stack)','Только IPv4'])
        ip_select.set_selected(1 if existing and existing['ip_mode']=='ipv4' else 0)
        grid.attach(Gtk.Label(label='Режим IP',xalign=0),0,7,1,1); grid.attach(ip_select,1,7,1,1)
        hint = Gtk.Label(label='Имя не изменяется. Для имени хоста прокси при запуске используется прямой bootstrap DoH Cloudflare; DNS сайтов — через прокси. HTTP/SOCKS5 без TLS не шифруют авторизацию.', xalign=0, wrap=True)
        box.append(hint)
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel = Gtk.Button(label='Отмена'); cancel.connect('clicked', lambda *_: window.close())
        save = Gtk.Button(label='Сохранить' if existing else 'Создать'); save.add_css_class('suggested-action')
        row.append(cancel); row.append(save); box.append(row)
        def accepted(*_):
            values = [fields[key].get_text().strip() for key in ('name','timezone','locale','language')]
            try:
                idx=upstream.get_selected()
                if not 1<=idx<=len(ids): raise ValueError('Выберите прокси из каталога')
                args = b.create_args(*values, gateway.get_value_as_int(), ids[idx-1], dns_values[dns_select.get_selected()], ('dual','ipv4')[ip_select.get_selected()])
                if values[1] not in available_timezones():
                    raise ValueError('Неизвестный часовой пояс')
            except (ValueError, IndexError) as exc:
                hint.set_text(str(exc)); return
            window.close()
            if existing:
                self.maintenance('edit', values[0], *args[4:]); return
            self.creating = True
            self.create_button.set_sensitive(False)
            self.message.set_text('Создание профиля…')
            def create():
                result = b.run(args, timeout=30)
                if result.returncode:
                    raise ValueError(result.stderr.strip() or result.stdout.strip())
                return result.stdout.strip()
            def finished(value, error):
                self.creating = False
                self.create_button.set_sensitive(True)
                self.message.set_text(error or value)
                self.refresh()
                return GLib.SOURCE_REMOVE
            self.work(create, finished)
        save.connect('clicked', accepted)
        window.present()


if __name__ == '__main__':
    os.umask(0o077)
    if os.getuid() == 0:
        raise SystemExit('Run as normal user')
    if not (b.V4 / 'profile.py').is_file():
        raise SystemExit('v4 backend not found; extract v5 into castom_firefox')
    try:
        import manage
        from rpc import call
        manage.patched()
        if call('ping').get('version')!='5.5': raise ValueError('Install v5.5 controller first')
        Catalogue().seed()
    except (OSError,ValueError) as e:
        raise SystemExit('ERROR: '+str(e))
    raise SystemExit(Manager().run(None))
