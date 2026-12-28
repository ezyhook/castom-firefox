#!/usr/bin/env python3

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import os
import sys
import subprocess
import threading
from pathlib import Path
from zoneinfo import available_timezones

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import desktop_entries
import manager_shell
import profile_dashboard
import ui_resources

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
                         flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.profiles = {}
        self.pending = {}
        self.scanning = False
        self.creating = False
        self.cloning = False
        self.rebuilding = False
        self.last_profile = ui_state.load()
        self.navigation = None
        self.synced_names = None
        self.controller_error = tr('Проверка системного контроллера…')

    def do_command_line(self, command_line):
        args = command_line.get_arguments()[1:]
        if args:
            if getattr(self,'section_locked',lambda:False)():
                print('Finish the current operation before switching profiles',file=sys.stderr)
                return 1
            if not (1 <= len(args) <= 2 and b.valid_name(args[0]) and
                    (len(args) == 1 or args[1] in ('edit','status','stop'))):
                print('Usage: manager.py [PROFILE [edit|status|stop]]', file=sys.stderr)
                return 2
            self.navigation = (args[0], args[1] if len(args) == 2 else None)
        self.activate()
        if args:
            self.stack.set_visible_child_name('profiles')
            self.refresh()
        return 0

    def sync_launchers(self, *_):
        if not self.require_controller():return
        try:
            count = desktop_entries.sync(force_refresh=True)
            self.synced_names = tuple(desktop_entries.profile_names(b.PROJECT))
            self.message.set_text(tr('Ярлыки обновлены: {1} профилей').format('', f'{count}', ''))
        except (OSError,ValueError) as exc:
            self.message.set_text(tr('Ошибка ярлыков: ') + str(exc))

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present()
            return
        self.window = Gtk.ApplicationWindow(application=self, title=manager_shell.APP_TITLE)
        self.dashboard = profile_dashboard.Dashboard(self, Gtk)
        manager_shell.build(self, self.dashboard.root, b, Gtk, GLib)
        self.window.present()
        self.render()
        self.refresh()
        GLib.timeout_add_seconds(4, self.refresh)
        GLib.timeout_add_seconds(2,self.auto_update_check)

    def auto_update_check(self):
        def check():
            import json
            p=subprocess.run(['/usr/bin/python3',str(b.PROJECT/'app/updates/updates.py'),'auto-check'],cwd=b.PROJECT,capture_output=True,text=True,timeout=160)
            return json.loads(p.stdout) if p.returncode==0 else {}
        def done(value,error):
            if not error and value and (value.get('firefox_update') or value.get('librewolf_update') or value.get('singbox_update')):
                self.stack.get_page(self.stack.get_child_by_name('updates')).set_needs_attention(True)
            return GLib.SOURCE_REMOVE
        self.work(check,done)
        return GLib.SOURCE_REMOVE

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
            manager_shell.controller_notice(self)
            self.work(lambda: profile_dashboard.manager_snapshot(b), self.on_snapshot)
        return GLib.SOURCE_CONTINUE

    def on_snapshot(self, result, error):
        self.scanning = False
        if error:
            self.controller_error = error
            manager_shell.controller_notice(self)
            self.errors.set_text(tr('Ошибка обновления: ') + error)
            self.profiles = {}
            self.rebuilding = True
            self.names = []; self.labels = []
            self.selector.set_model(Gtk.StringList.new([]))
            self.rebuilding = False
            self.render()
            return GLib.SOURCE_REMOVE
        self.controller_error, profiles, errors = result
        manager_shell.controller_notice(self)
        selected = self.selected_name()
        self.profiles = {p['name']: p for p in profiles}
        self.update_pending()
        self.rebuilding = True
        names = [p['name'] for p in profiles]
        labels = [p['name'] + ' — ' + {'active':tr('сеть активна'), 'inactive':tr('сеть выключена'),
                  'partial':tr('неполная сеть'), 'unknown':tr('нет данных')}[p['network']] for p in profiles]
        if names != self.names or labels != getattr(self, 'labels', []):
            self.names = names
            self.labels = labels
            self.selector.set_model(Gtk.StringList.new(labels))
            if names:
                target = ui_state.choose(names, selected, self.last_profile)
                self.selector.set_selected(names.index(target))
        self.rebuilding = False
        self.errors.set_text('\n'.join(errors))
        # Refresh only our installed desktop entries after profile changes.
        if not self.controller_error and desktop_entries.installed():
            try:
                current_names = tuple(desktop_entries.profile_names(b.PROJECT))
                if current_names != self.synced_names:
                    if desktop_entries.sync(only_installed=True) is not None:
                        self.synced_names = current_names
            except (OSError,ValueError) as exc:
                self.errors.set_text('\n'.join([*errors, tr('Ошибка ярлыков: ')+str(exc)]))
        navigation, self.navigation = self.navigation, None
        if navigation:
            name, action = navigation
            if name in self.names:
                self.selector.set_selected(self.names.index(name))
                self.remember_profile(name)
                self.render()
                if action == 'status':
                    self.launch('status', name)
                elif action and self.buttons[action].get_sensitive():
                    self.action(action)
                elif action:
                    self.message.set_text(tr('Действие недоступно для текущего состояния профиля'))
            else:
                self.message.set_text(tr('Профиль не найден: ')+name)
        self.render()
        return GLib.SOURCE_REMOVE

    def update_pending(self):
        # Start workers retain the session lock until Firefox exits. Release
        # only their UI transition when the controller confirms the browser is active.
        for name, pending in list(self.pending.items()):
            if pending[0]=='start' and profile_dashboard.browser_started(self.profiles.get(name,{}).get('live')):
                self.pending.pop(name)

    def remember_profile(self, name):
        if not name or name == self.last_profile:
            return
        try:
            ui_state.save(name)
        except (OSError, ValueError) as exc:
            self.message.set_text(tr('Не удалось сохранить выбор профиля: ') + str(exc))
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
        if self.rebuilding:return
        self._render_actions()
        self.dashboard.render()

    def _render_actions(self):
        if self.rebuilding:
            return
        p = self.selected()
        self.create_button.set_sensitive(not self.controller_error and not self.cloning and not self.creating)
        for button in self.buttons.values():
            button.set_sensitive(bool(p))
        if not p:
            for key,reason in manager_shell.action_reasons(None).items():
                self.buttons[key].set_tooltip_text(reason)
            self.detail.set_text(tr('Нет доступных профилей. Создай профиль или обнови список.'))
            self.state.set_text('')
            return
        self.detail.set_text(tr('Часовой пояс: {1}\nЛокаль: {3} · {5}\nПрокси: {7}    Gateway: 127.0.0.1:{9}\nDNS: {11} ({13}) · {15}\nDownloads: {17}/Downloads').format('', f"{p['timezone']}", '', f"{p['locale']}", '', f"{p['language']}", '', f"{p.get('proxy_label', p['upstream'])}", '', f"{p['gateway']}", '', f"{p['dns']['host']}", '', f"{p['dns']['ip']}", '', f"{p['ip_mode']}", '', f"{p['home']}", ''))
        dns, host, relay = p['services']
        session = {'held':tr('блокировка занята'), 'free':tr('блокировка свободна'),
                   'unknown':tr('нет данных')}[p['session']]
        self.state.set_text(tr('Службы: DNS {1} · Host {3} · NetNS {5}\nСессия: {7}').format('', f'{dns}', '', f'{host}', '', f'{relay}', '', f'{session}'))
        pending = p['name'] in self.pending
        if self.cloning:
            for button in self.buttons.values():button.set_sensitive(False)
            self.create_button.set_sensitive(False)
            return
        self.buttons['start'].set_sensitive(p.get('proxy_ready',False) and not pending and p['session'] == 'free' and p['network'] == 'inactive')
        self.buttons['stop'].set_sensitive(not pending and p['network'] != 'inactive')
        for action in ('edit', 'archive', 'delete', 'clone'):
            self.buttons[action].set_sensitive(not pending and p['session'] == 'free' and p['network'] == 'inactive')
        for key,reason in manager_shell.action_reasons(p,pending).items():
            self.buttons[key].set_tooltip_text(reason or None)
        clone_reason=manager_shell.clone_reason(self.profiles.values(),p,self.creating or bool(self.pending))
        self.buttons['clone'].set_sensitive(not clone_reason)
        self.buttons['clone'].set_tooltip_text(clone_reason or None)
        if self.controller_error:
            for key, button in self.buttons.items():
                if key != 'downloads':
                    button.set_sensitive(False)
                    button.set_tooltip_text(self.controller_error)

    def require_controller(self):
        if self.controller_error:
            self.message.set_text(tr('Системный контроллер недоступен: ') + self.controller_error)
            return False
        return True

    def action(self, action):
        if action != 'downloads' and not self.require_controller():
            return
        p = self.selected()
        if not p or self.cloning or not self.buttons[action].get_sensitive():
            return
        name = p['name']
        if action == 'clone':
            self.clone_dialog(name)
        elif action == 'edit':
            self.profile_dialog(p)
        elif action == 'archive':
            self.confirm(tr('Архивировать профиль ')+name+'?',
                         tr('Весь профиль и Downloads будут перемещены в архив. Восстановление возможно под тем же именем.'),
                         lambda: self.maintenance('archive', name))
        elif action == 'delete':
            self.confirm_delete(name)
        elif action == 'stop':
            self.confirm(tr('Отключить сеть профиля ')+name+'?',
                         tr('Firefox останется открытым без сети. Для восстановления закрой браузер и запусти снова.'),
                         lambda: self.launch('stop', name))
        else:
            self.launch(action, name)

    def clone_dialog(self, name):
        if not self.require_controller():return
        if self.cloning or not self.buttons['clone'].get_sensitive():return
        window, box = self.modal(tr('Клонировать профиль'))
        window.set_default_size(520, 340)
        box.append(Gtk.Label(label=tr('Исходный профиль: ')+name, xalign=0))
        box.append(Gtk.Label(label=tr('Новое имя (до 20 символов, a-z, 0-9, дефис)'), xalign=0, wrap=True))
        field=Gtk.Entry(text=name[:15]+'-copy');box.append(field)
        downloads=Gtk.CheckButton(label=tr('Включить скачанные файлы'),active=True);box.append(downloads)
        box.append(Gtk.Label(label=tr('Прокси, DNS, часовой пояс и язык сохраняются. Порт назначается автоматически. Кеши исключаются. Закрой все изолированные браузеры. Копия содержит авторизации и пароли сайтов.'),xalign=0,wrap=True))
        reason=Gtk.Label(xalign=0,wrap=True);box.append(reason)
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END)
        cancel=Gtk.Button(label=tr('Отмена'));cancel.connect('clicked',lambda *_:window.close());row.append(cancel)
        ok=Gtk.Button(label=tr('Клонировать'));ok.add_css_class('suggested-action');row.append(ok);box.append(row)
        def validate(*_):
            target=field.get_text()
            msg=(tr('Некорректное имя.') if not b.valid_name(target) else tr('Имя уже используется.') if target==name or target in self.profiles else tr('Прокси будет общим; файлы и сеть независимы.'))
            ok.set_sensitive(b.valid_name(target) and target!=name and target not in self.profiles);reason.set_text(msg)
        def run(*_):
            if not self.require_controller():
                reason.set_text(self.controller_error);return
            validate()
            if not ok.get_sensitive():return
            target=field.get_text();include=downloads.get_active();window.close();self.cloning=True;self.render()
            self.message.set_text(tr('Клонирование ')+name+'…')
            def execute():
                from clone_profile import clone
                return clone(name,target,include)
            def done(value,error):
                self.cloning=False
                self.message.set_text(tr('Ошибка клонирования: ')+error if error else tr('Создан профиль ')+value['name']+tr(' · порт ')+str(value['port']))
                if not error:self.navigation=(value['name'],None)
                self.render();self.refresh();return GLib.SOURCE_REMOVE
            self.work(execute,done)
        field.connect('changed',validate);ok.connect('clicked',run);validate();window.present()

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
        cancel = Gtk.Button(label=tr('Отмена'))
        cancel.connect('clicked', lambda *_: window.close())
        ok = Gtk.Button(label=tr('Подтвердить'))
        def accepted(*_):
            window.close()
            callback()
        ok.connect('clicked', accepted)
        row.append(cancel); row.append(ok); box.append(row)
        window.present()

    def confirm_delete(self, name, archived=False):
        if not self.require_controller():return
        window, box = self.modal(tr('Удалить безвозвратно'))
        window.set_default_size(660, 350)
        target = (tr('Архив: ') if archived else tr('Профиль: ')) + name
        box.append(Gtk.Label(label=target, xalign=0, wrap=True, selectable=True))
        box.append(Gtk.Label(label=tr('Будут удалены файлы этого профиля: cookies, история, пароли Firefox, расширения и Downloads. Восстановление через менеджер невозможно. Для сохранения данных используй «В архив». Независимые резервные копии и каталог прокси не удаляются.'), xalign=0, wrap=True))
        box.append(Gtk.Label(label=tr('Введи точное имя (для архива — полный ID), чтобы подтвердить:'), xalign=0, wrap=True))
        field = Gtk.Entry(hexpand=True)
        box.append(field)
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel = Gtk.Button(label=tr('Отмена'))
        cancel.connect('clicked', lambda *_: window.close())
        ok = Gtk.Button(label=tr('Удалить безвозвратно'), sensitive=False)
        ok.add_css_class('destructive-action')
        field.connect('changed', lambda *_: ok.set_sensitive(field.get_text() == name))
        def accepted(*_):
            if field.get_text() != name:
                return
            window.close()
            self.maintenance('delete-archive' if archived else 'delete', name, '--confirm', name)
        ok.connect('clicked', accepted)
        row.append(cancel); row.append(ok); box.append(row)
        window.present()

    def maintenance(self, action, name, *args):
        if not self.require_controller():return
        if name in self.pending or (action in ('restore','delete-archive') and self.archive_busy):
            return
        transition = ('maintenance', object())
        self.pending[name] = transition
        if action in ('restore','delete-archive'):
            self.archive_busy=True
            manager_shell.refresh_archives(self)
        self.render()
        self.message.set_text(tr('Операция ')+action+'…')
        def execute():
            args_list = ([sys.executable, Path(__file__).resolve().parent / 'profile_delete.py', action, name, *args]
                         if action in ('delete','delete-archive') else b.maintenance_args(action,name,*args))
            result = subprocess.run([str(x) for x in args_list], cwd=b.PROJECT,
                                    capture_output=True,text=True,timeout=None if action in ('delete','delete-archive') else 180)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip() or tr('Ошибка операции'))
            return result.stdout.strip()
        def done(value, error):
            if self.pending.get(name)==transition:
                self.pending.pop(name,None)
            self.message.set_text(error or value or tr('Готово'))
            self.refresh()
            self.render()
            if action in ('restore','delete-archive'):
                self.archive_busy=False
                manager_shell.refresh_archives(self)
            return GLib.SOURCE_REMOVE
        self.work(execute, done)

    def restore_dialog(self, *_):
        window, box = self.modal(tr('Архивы профилей'))
        names = b.archives()
        if not names:
            box.append(Gtk.Label(label=tr('Нет архивов.')))
        else:
            selector = Gtk.DropDown.new_from_strings(names)
            box.append(selector)
            box.append(Gtk.Label(label=tr('Восстановление под исходным именем. При конфликте имени или порта операция будет отменена.'), wrap=True, xalign=0))
            button = Gtk.Button(label=tr('Восстановить выбранный'))
            def restore(*_):
                i = selector.get_selected()
                if i < len(names):
                    token = names[i]
                    window.close()
                    self.maintenance('restore', token)
            button.connect('clicked', restore)
            box.append(button)
            remove = Gtk.Button(label=tr('Удалить выбранный архив безвозвратно'))
            remove.add_css_class('destructive-action')
            def delete_archive(*_):
                i = selector.get_selected()
                if i < len(names):
                    token = names[i]
                    window.close()
                    self.confirm_delete(token, archived=True)
            remove.connect('clicked', delete_archive)
            box.append(remove)
        close = Gtk.Button(label=tr('Закрыть')); close.connect('clicked', lambda *_: window.close()); box.append(close)
        window.present()

    def show_output(self, title, output):
        window, box = self.modal(title)
        window.set_default_size(850, 620)
        view = Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text(output or tr('Нет данных'))
        scroll = Gtk.ScrolledWindow(vexpand=True,hexpand=True)
        scroll.set_child(view)
        box.append(scroll)
        close = Gtk.Button(label=tr('Закрыть'))
        close.connect('clicked',lambda *_: window.close())
        box.append(close)
        window.present()

    def launch(self, action, name):
        if action != 'downloads' and not self.require_controller():return
        transition = None
        if action in ('start','stop'):
            if name in self.pending:
                return
            transition = (action, object())
            self.pending[name] = transition
        if action == 'start':
            self.remember_profile(name)
        self.message.set_text(tr('Операция {1}: {3}…').format('', f'{action}', '', f'{name}', ''))
        self.render()
        def execute():
            args = [sys.executable, Path(__file__).resolve().parent / 'desktop_action.py', 'downloads', name] if action == 'downloads' else b.terminal_args(action, name)
            result = subprocess.run([str(x) for x in args], cwd=b.PROJECT, capture_output=True, text=True,
                                    timeout=None if action=='start' else 180)
            if result.returncode:
                detail = result.stderr.strip() or result.stdout.strip()
                if action == 'start' and detail.startswith('ERROR: ip: curl: (28)'):
                    # The initial exit check can time out even when the local proxy is listening.
                    hint = tr('Тайм-аут проверки IP. Проверь прокси в разделе «Прокси».')
                    detail = f'{name} — {hint} {detail}'
                raise RuntimeError(detail or tr('{0}: код выхода {2}').format(f'{action}', '', f'{result.returncode}'))
            return result.stdout.strip()
        def done(value, error):
            # A completed session worker must not clear a newer stop or
            # maintenance transition for the same profile.
            if transition is not None and name in self.pending and self.pending[name]!=transition:
                return GLib.SOURCE_REMOVE
            if transition is not None and self.pending.get(name)==transition:
                self.pending.pop(name,None)
            if action in ('status','journal') and not error:
                self.show_output(action+': '+name,value)
            self.message.set_text(error or (tr('{0}: сессия завершена').format(f'{name}', '') if action=='start' else tr('Готово')))
            self.refresh()
            self.render()
            return GLib.SOURCE_REMOVE
        self.work(execute, done)

    def dns_dialog(self):
        window, box = self.modal(tr('Каталог DNS-over-HTTPS'))
        window.set_default_size(710, 540)
        self.build_dns(box, window)
        window.present()

    def build_dns(self, box, window=None):
        cat=DNSCatalogue()
        dropdown=Gtk.DropDown.new_from_strings([])
        box.append(dropdown)
        grid=Gtk.Grid(column_spacing=12,row_spacing=10)
        box.append(grid)
        fields={}
        for i,(key,label) in enumerate((('name',tr('Название')),('ip',tr('IPv4 сервера')),('host',tr('TLS-имя сервера')),('port',tr('HTTPS порт')),('path',tr('Путь DoH')))):
            grid.attach(Gtk.Label(label=label,xalign=0),0,i,1,1)
            fields[key]=Gtk.Entry(hexpand=True)
            grid.attach(fields[key],1,i,1,1)
        note=Gtk.Label(label=tr('Встроенные записи защищены от изменения. При сохранении профиля копируется выбранная конфигурация DNS. Изменения каталога не влияют на существующие профили; выбери DNS заново в редакторе профиля.'),wrap=True,xalign=0)
        box.append(note)
        msg=Gtk.Label(xalign=0,wrap=True,selectable=True);box.append(msg)
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END)
        box.append(row)
        save=Gtk.Button(label=tr('Сохранить'));delete=Gtk.Button(label=tr('Удалить'));check=Gtk.Button(label=tr('Проверить через профиль'));close=Gtk.Button(label=tr('Закрыть'))
        check.set_sensitive(not self.controller_error)
        if window is None:self.dns_check=check
        row.append(save);row.append(delete);row.append(check)
        if window is not None: row.append(close)
        save.add_css_class('suggested-action');delete.add_css_class('destructive-action')
        if window is not None: close.connect('clicked',lambda *_: window.close())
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
                dropdown.set_model(Gtk.StringList.new([tr('Добавить новый DNS…'),*items]))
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
                refresh(name);msg.set_text(tr('DNS сохранён. Назначь его в редакторе профиля.'))
            except Exception as exc: msg.set_text(str(exc))
        def remove(*_):
            try:
                name=names[dropdown.get_selected()];cat.delete(name);refresh();msg.set_text(tr('Запись удалена. Настройки существующих профилей сохранены.'))
            except Exception as exc: msg.set_text(str(exc))
        def test(*_):
            if not self.require_controller():return
            profile=self.selected()
            try:
                name=names[dropdown.get_selected()]
                if not profile or name is None: raise ValueError(tr('Выбери работающий профиль и сохранённый DNS'))
                from dns_probe import probe
                dns=items[name]; profile_name=profile['name']
            except Exception as exc: msg.set_text(str(exc));return
            check.set_sensitive(False);msg.set_text(tr('Проверка через активный gateway…'))
            if window is None: self.dns_busy=True
            def done(value,error):
                msg.set_text(error or value);check.set_sensitive(not self.controller_error)
                if window is None: self.dns_busy=False
                return GLib.SOURCE_REMOVE
            self.work(lambda:probe(profile_name,dns),done)
        dropdown.connect('notify::selected',selected);save.connect('clicked',store);delete.connect('clicked',remove);check.connect('clicked',test)
        refresh()

    def create_dialog(self, *_):
        self.profile_dialog(None)

    def profile_dialog(self, existing):
        if self.creating or not self.require_controller():
            return
        try:
            items=Catalogue().read()
        except Exception as exc:
            self.message.set_text(str(exc));return
        if not items:
            self.stack.set_visible_child_name('proxies')
            self.message.set_text(tr('Сначала добавь свой прокси, затем создай профиль.'))
            return
        window, box = self.modal(tr('Редактировать профиль') if existing else tr('Новый профиль'))
        window.set_default_size(740,690)
        grid = Gtk.Grid(column_spacing=12, row_spacing=12)
        box.append(grid)
        fields = {}
        specs = [('name',tr('Имя'),''), ('timezone',tr('Часовой пояс'),'America/New_York'),
                 ('locale',tr('Локаль'),'en_US.UTF-8'), ('language',tr('Язык браузера'),'en-US')]
        for i, (key, label, default) in enumerate(specs):
            grid.attach(Gtk.Label(label=label, xalign=0), 0, i, 1, 1)
            fields[key] = Gtk.Entry(text=existing[key] if existing else default, hexpand=True)
            grid.attach(fields[key], 1, i, 1, 1)
        fields['name'].set_editable(not existing)
        used = {p['gateway'] for p in self.profiles.values()}
        gateway = Gtk.SpinButton.new_with_range(1101,1199,1)
        gateway.set_value(existing['gateway'] if existing else next((n for n in range(1103,1200) if n not in used and n not in (1196,1197)),1103))
        grid.attach(Gtk.Label(label='Gateway port',xalign=0),0,4,1,1); grid.attach(gateway,1,4,1,1)
        ids=list(items)
        labels=[f"{items[i]['name']} · {items[i]['kind']} · {items[i]['host']}:{items[i]['port']}" for i in ids]
        upstream=Gtk.DropDown.new_from_strings([tr('Выбрать прокси…')]+labels)
        chosen=existing['upstream'] if existing else None
        if chosen in ids: upstream.set_selected(ids.index(chosen)+1)
        elif chosen:
            match=[i for i in ids if items[i]['host']=='127.0.0.1' and str(items[i]['port'])==chosen and items[i]['kind']=='SOCKS5' and not items[i]['auth']]
            if len(match)==1: upstream.set_selected(ids.index(match[0])+1)
        grid.attach(Gtk.Label(label=tr('Прокси из каталога'),xalign=0),0,5,1,1); grid.attach(upstream,1,5,1,1)
        try:
            dns_items=DNSCatalogue().list()
        except Exception as exc:
            window.close(); self.message.set_text(str(exc)); return
        chosen_dns=existing['dns'] if existing else PRESETS['Cloudflare']
        dns_values=list(dns_items.values()); dns_names=list(dns_items)
        if chosen_dns not in dns_values:
            dns_values.append(chosen_dns); dns_names.append(tr('Текущий DNS профиля'))
        dns_select=Gtk.DropDown.new_from_strings([f'{n} · {d["ip"]}' for n,d in zip(dns_names,dns_values)])
        dns_select.set_selected(dns_values.index(chosen_dns))
        grid.attach(Gtk.Label(label='DNS-over-HTTPS',xalign=0),0,6,1,1); grid.attach(dns_select,1,6,1,1)
        ip_select=Gtk.DropDown.new_from_strings(['IPv4 + IPv6 (Dual Stack)',tr('Только IPv4')])
        ip_select.set_selected(1 if existing and existing['ip_mode']=='ipv4' else 0)
        grid.attach(Gtk.Label(label=tr('Режим IP'),xalign=0),0,7,1,1); grid.attach(ip_select,1,7,1,1)
        audio = Gtk.CheckButton(label=tr('Разрешить звук'))
        audio.set_active(bool(existing and existing.get('audio',False)))
        grid.attach(audio,1,8,1,1)
        mode_select=Gtk.DropDown.new_from_strings(['SOCKS5','TUN (experimental)'])
        mode_select.set_selected(1 if existing and existing.get('network_mode')=='tun' else 0)
        grid.attach(Gtk.Label(label=tr('Режим сети'),xalign=0),0,9,1,1)
        grid.attach(mode_select,1,9,1,1)
        udp = Gtk.CheckButton(label='UDP over TCP v2 (IPv4, experimental)')
        udp.set_active(bool(existing and existing.get('udp_mode')=='uot-v2'))
        udp.set_tooltip_text('Requires TUN and a compatible SOCKS5 UoT v2 upstream. '
                             'Startup verifies STUN; no network fallback. HTTP/3 requires a separate opt-in; WebRTC stays disabled.')
        grid.attach(udp,1,10,1,1)
        http3=Gtk.CheckButton(label=tr('Разрешить HTTP/3 (экспериментально)'))
        http3.set_active(bool(existing and existing.get('http3') is True))
        http3.set_tooltip_text(tr('Требуется TUN с UDP over TCP v2. HTTP/3 не гарантирован; HTTP/2 остаётся доступен через защищённый путь. WebRTC выключен.'))
        grid.attach(http3,1,11,1,1)
        from browser_model import BROWSERS, browser_from_config, supports_browsers
        browser_keys=list(BROWSERS)
        browser_select=Gtk.DropDown.new_from_strings([BROWSERS[key].title for key in browser_keys])
        browser_select.set_factory(ui_resources.browser_factory(Gtk,browser_keys))
        browser_select.set_list_factory(ui_resources.browser_factory(Gtk,browser_keys))
        browser_select.set_selected(browser_keys.index(browser_from_config(existing or {}).key))
        browser_select.set_sensitive(not existing)
        grid.attach(Gtk.Label(label=tr('Браузер'),xalign=0),0,12,1,1)
        grid.attach(browser_select,1,12,1,1)
        browser_hint=Gtk.Label(xalign=0,wrap=True)
        grid.attach(browser_hint,1,13,1,1)
        def browser_changed(*_):
            wolf=browser_keys[browser_select.get_selected()]=='librewolf'
            browser_hint.set_text(tr('LibreWolf требует отдельной установки в Private Flatpak. RFP может показывать UTC и en-US сайтам.') if wolf else '')
        browser_select.connect('notify::selected',browser_changed)
        browser_changed()
        def http3_availability(*_):
            idx=upstream.get_selected()
            allowed=(mode_select.get_selected()==1 and udp.get_active()
                     and 1<=idx<=len(ids) and items[ids[idx-1]]['kind']=='SOCKS5')
            if not allowed:
                http3.set_active(False)
            http3.set_sensitive(allowed)
        def proxy_changed(*_):
            http3.set_active(False)
            http3_availability()
        mode_select.connect('notify::selected',http3_availability)
        udp.connect('toggled',http3_availability)
        upstream.connect('notify::selected',proxy_changed)
        http3_availability()
        audio_hint = Gtk.Label(label=tr('Доступ к звуковому серверу также может разрешить запись с микрофона. Включайте только для доверенного профиля.'), xalign=0, wrap=True)
        box.append(audio_hint)
        hint = Gtk.Label(label=tr('Имя не изменяется. Для имени хоста прокси при запуске используется прямой bootstrap DoH Cloudflare; DNS сайтов — через прокси. HTTP/SOCKS5 без TLS не шифруют авторизацию.'), xalign=0, wrap=True)
        box.append(hint)
        row = Gtk.Box(spacing=8, halign=Gtk.Align.END)
        cancel = Gtk.Button(label=tr('Отмена')); cancel.connect('clicked', lambda *_: window.close())
        save = Gtk.Button(label=tr('Сохранить') if existing else tr('Создать')); save.add_css_class('suggested-action')
        row.append(cancel); row.append(save); box.append(row)
        def accepted(*_):
            if not self.require_controller():
                hint.set_text(self.controller_error);return
            values = [fields[key].get_text().strip() for key in ('name','timezone','locale','language')]
            try:
                idx=upstream.get_selected()
                if not 1<=idx<=len(ids): raise ValueError(tr('Выберите прокси из каталога'))
                mode=('socks','tun')[mode_select.get_selected()]
                if mode=='tun':
                    from network_mode import supports_tun
                    if not supports_tun(manager_shell.read_json(b,'ping')):
                        raise ValueError('Controller does not support TUN network contract 1')
                if udp.get_active():
                    from network_mode import supports_udp
                    if mode!='tun' or items[ids[idx-1]]['kind']!='SOCKS5':
                        raise ValueError('UDP requires TUN and a SOCKS5 UoT v2 upstream')
                    if not supports_udp(manager_shell.read_json(b,'ping')):
                        raise ValueError('Controller does not support UDP contract 1')
                previous=existing.get('network_mode','socks') if existing else 'socks'
                requested=mode if mode!=previous or mode=='tun' else None
                if http3.get_active() and (mode!='tun' or not udp.get_active()):
                    raise ValueError('HTTP/3 requires TUN with UDP over TCP v2')
                browser=browser_keys[browser_select.get_selected()]
                if browser=='librewolf' and not supports_browsers(manager_shell.read_json(b,'ping')):
                    raise ValueError('Controller does not support LibreWolf browser contract 1')
                args = b.create_args(*values, gateway.get_value_as_int(), ids[idx-1], dns_values[dns_select.get_selected()], ('dual','ipv4')[ip_select.get_selected()], audio.get_active(),network_mode=requested,udp_mode='uot-v2' if udp.get_active() else 'off',http3=http3.get_active(),browser=None if existing else browser)
                if values[1] not in available_timezones():
                    raise ValueError(tr('Неизвестный часовой пояс'))
            except (ValueError, IndexError, OSError, subprocess.SubprocessError) as exc:
                hint.set_text(str(exc)); return
            window.close()
            if existing:
                self.maintenance('edit', values[0], *args[4:]); return
            self.creating = True
            self.create_button.set_sensitive(False)
            self.message.set_text(tr('Создание профиля…'))
            def create():
                result = b.run(args, timeout=60)
                if result.returncode:
                    raise ValueError(result.stderr.strip() or result.stdout.strip())
                return result.stdout.strip()
            def finished(value, error):
                self.creating = False
                self.create_button.set_sensitive(not self.controller_error)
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
    # Controller health is polled after opening the UI. Local diagnostics and
    # settings must remain reachable when the privileged service needs repair.
    raise SystemExit(Manager().run(sys.argv))
