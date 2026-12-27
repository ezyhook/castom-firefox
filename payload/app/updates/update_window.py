#!/usr/bin/env python3

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import os, threading
import gi
gi.require_version('Gtk','4.0')
from gi.repository import Gio, GLib, Gtk
import updates as u
import update_ui_backend as logic

class Panel:
    def __init__(self):
        self.busy=False;self.pending=False;self.data=None;self.kind='firefox';self.names=[];self.building=True
    def label(self,text='',css=None):
        w=Gtk.Label(label=text,xalign=0,wrap=True,selectable=True)
        if css:w.add_css_class(css)
        return w
    def build_page(self,parent):
        self.win=parent
        box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12)
        for s in ('top','bottom','start','end'):getattr(box,'set_margin_'+s)(16)
        box.append(self.label(tr('Обновления'),'title-1'));box.append(self.label(tr('Выбери компонент. Загрузки обновлений идут через сеть основной системы.'),'dim-label'))
        self.component=Gtk.DropDown.new_from_strings(['Firefox','LibreWolf','Sing-box','Flatpak']);box.append(self.component)
        self.details=self.label();box.append(self.details)
        self.notice=self.label();box.append(self.notice)
        self.testbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);self.testbox.append(self.label(tr('Профиль для защищённого теста')))
        self.selector=Gtk.DropDown.new_from_strings([]);self.testbox.append(self.selector);box.append(self.testbox)
        actions=Gtk.Box(spacing=8);box.append(actions);self.buttons={}
        for key,text in [('check',tr('Проверить')),('update',tr('Установить обновление')),('rollback',tr('Откатить')),('runtimes',tr('Все компоненты')),('cleanup',tr('Очистить'))]:
            b=Gtk.Button(label=text,hexpand=True);b.connect('clicked',lambda _,a=key:self.clicked(a));actions.append(b);self.buttons[key]=b
        self.buttons['update'].add_css_class('suggested-action')
        self.reason=self.label('','dim-label');box.append(self.reason)
        row=Gtk.Box(spacing=8);self.spinner=Gtk.Spinner();row.append(self.spinner);self.state=self.label(tr('Готово'));row.append(self.state);box.append(row)
        exp=Gtk.Expander(label=tr('Журнал операции'));self.expander=exp;box.append(exp)
        self.view=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR);scroll=Gtk.ScrolledWindow(min_content_height=180);scroll.set_child(self.view);exp.set_child(scroll)
        self.component.connect('notify::selected',self.changed);self.selector.connect('notify::selected',lambda *_:self.render())
        self.building=False;self.changed()
        page=Gtk.ScrolledWindow(hexpand=True,vexpand=True);page.set_policy(Gtk.PolicyType.NEVER,Gtk.PolicyType.AUTOMATIC);page.set_child(box);return page
    def selected_profile(self):
        i=self.selector.get_selected();return self.names[i-1] if 1<=i<=len(self.names) else None
    def changed(self,*_):
        if self.building or self.busy or self.pending:return
        i=self.component.get_selected()
        if i>=len(logic.COMPONENTS):return
        self.kind=logic.COMPONENTS[i];self.data=None;self.show('');self.expander.set_expanded(False)
        self.notice.set_text({'firefox':tr('Обновляется независимый Firefox. Перед обновлением создаётся проверенная зашифрованная копия изолированных профилей.'),'librewolf':tr('LibreWolf обновляется независимо от Firefox после создания проверенной зашифрованной копии.'),'singbox':tr('Обновляется только выделенный sing-box. Для регистрации и активации потребуется системная авторизация.'),'flatpak':tr('Обновление и очистка относятся только к отдельной установке Castom Firefox.')}[self.kind])
        self.names=logic.profiles() if self.kind=='singbox' and logic.ActivePaths(u.PROJECT).version==1 else []
        self.selector.set_model(Gtk.StringList.new([tr('Выбери профиль…'),*self.names]));self.selector.set_selected(0)
        self.render();self.run_action('status')
    def render(self):
        if self.building:return
        locked=self.busy or self.pending;update,rollback,why=logic.allowed(self.kind,self.data,self.selected_profile())
        self.component.set_sensitive(not locked);self.selector.set_sensitive(not locked);self.testbox.set_visible(self.kind=='singbox' and logic.ActivePaths(u.PROJECT).version==1)
        self.buttons['rollback'].set_visible(self.kind!='flatpak');self.buttons['runtimes'].set_visible(self.kind=='flatpak');self.buttons['cleanup'].set_visible(self.kind=='flatpak')
        cleanup_available=self.kind!='flatpak' or logic.terminal_prefix() is not None
        cleanup_reason='' if cleanup_available else tr('Очистка недоступна: для подтверждения Flatpak установи gnome-terminal, alacritty или xterm.')
        self.buttons['cleanup'].set_tooltip_text(cleanup_reason or None)
        for k,b in self.buttons.items():b.set_sensitive(not locked and (update if k=='update' else rollback if k=='rollback' else cleanup_available if k=='cleanup' else True))
        if cleanup_reason:why+='\n'+cleanup_reason
        self.reason.set_text(tr('Дождись завершения операции.') if locked else why)
        self.details.set_text('\n'.join(f'{tr(k)}: {v}' for k,v in (self.data or {}).get('rows',{}).items()) or tr('Сведения ещё не получены.'))
    def show(self,text):self.view.get_buffer().set_text(str(text))
    def progress(self,text):GLib.idle_add(self.state.set_text,text)
    def run_action(self,action,fn=None):
        if self.busy or self.pending:return
        kind=self.kind;self.busy=True;self.spinner.start();self.state.set_text(tr('Выполняется…'));self.render()
        if action in ('status','check'):self.data=None;self.render()
        if fn is None:fn=lambda:logic.check(kind,action=='check')
        def worker():
            try:
                value=fn();error=None
            except Exception as e:value=None;error=str(e)
            data=None
            if action not in ('status','check','runtimes'):
                try:data=logic.check(kind,False)
                except Exception:pass
            GLib.idle_add(self.finish,action,value,error,data)
        threading.Thread(target=worker,daemon=True).start()
    def finish(self,action,value,error,data):
        self.busy=False;self.spinner.stop();self.state.set_text(tr('Ошибка операции') if error else tr('Готово'))
        if action in ('status','check'):self.data=None if error else value
        elif action!='runtimes':self.data=data
        if error or action not in ('status','check'):
            self.show(error or value);self.expander.set_expanded(bool(error) or action=='runtimes')
        self.render();return GLib.SOURCE_REMOVE
    def confirm(self,text,fn,action,password=False):
        if self.busy or self.pending:return
        self.pending=True;self.render()
        w=Gtk.Window(title=tr('Подтвердить операцию'),transient_for=self.win,modal=True);w.set_default_size(520,-1)
        box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12)
        for s in ('top','bottom','start','end'):getattr(box,'set_margin_'+s)(16)
        box.append(self.label(text));pw=None
        if password:
            pw=Gtk.PasswordEntry(show_peek_icon=True,placeholder_text=tr('Пароль копии (12+ символов)'));box.append(pw)
            box.append(self.label(tr('Введи один раз. Проверь написание значком глаза.'),'dim-label'))
        row=Gtk.Box(spacing=8,halign=Gtk.Align.END);cancel=Gtk.Button(label=tr('Отмена'));ok=Gtk.Button(label=tr('Продолжить'));ok.add_css_class('suggested-action');row.append(cancel);row.append(ok);box.append(row);w.set_child(box)
        def valid(*_):
            if pw is None:return True
            p=pw.get_text();return 12<=len(p) and len(p.encode())<=512 and not any(c in p for c in '\n\r\x00')
        if pw is not None:pw.connect('changed',lambda *_:ok.set_sensitive(valid()));ok.set_sensitive(False)
        def close(*_):
            if pw is not None:pw.set_text('')
            self.pending=False;self.render();return False
        def accept(*_):
            if not valid():return
            secret=pw.get_text() if pw is not None else None
            close();w.destroy();self.run_action(action,lambda:fn(secret) if password else fn())
        w.connect('close-request',close);cancel.connect('clicked',lambda *_:w.close());ok.connect('clicked',accept);w.present()
    def clicked(self,action):
        if self.busy or self.pending:return
        update,rollback,_=logic.allowed(self.kind,self.data,self.selected_profile())
        if action=='check':self.run_action('check');return
        if action=='runtimes' and self.kind=='flatpak':self.run_action(action,logic.runtimes);return
        if action=='cleanup' and self.kind=='flatpak':
            if logic.terminal_prefix() is None:self.render();return
            self.confirm(tr('Закрой изолированные браузеры. Flatpak покажет предлагаемые удаления в отдельной установке и попросит подтверждение. Это может затронуть возможность отката.'),lambda:logic.flatpak_action('cleanup'),action);return
        if action=='rollback' and rollback:
            self.confirm(tr('Откатить компонент? Для Firefox старый браузер может быть несовместим с обновлёнными данными профилей. Закрой браузеры.'),logic.singbox_rollback if self.kind=='singbox' else lambda:logic.flatpak_action('rollback',self.kind),action);return
        if action!='update' or not update:return
        if self.kind in ('firefox','librewolf'):
            kind=self.kind
            path=logic.backup_path(kind)
            self.confirm(tr('Закрой все изолированные браузеры. Сначала будет создана и проверена зашифрованная копия:\n')+str(path)+tr('\nЗатем обновится выбранный независимый браузер.'),lambda pw:logic.backup_update(path,pw,kind),action,password=True)
        elif self.kind=='singbox':
            name=self.selected_profile();target=self.data['target']
            self.confirm(tr('Обновить выделенный sing-box до ')+target+tr('? Закрой все изолированные браузеры. Для административных этапов потребуется системная авторизация.')+(tr(' Пробный профиль: ')+name if name else tr(' Прокси для защищённого теста выбирается автоматически.')),lambda:logic.singbox_update(name,target,self.progress),action)
        else:self.confirm(tr('Обновить runtime отдельной установки? Закрой изолированные браузеры.'),lambda:logic.flatpak_action('runtime'),action)

class Window(Gtk.Application,Panel):
    def __init__(self):
        Gtk.Application.__init__(self,application_id='io.github.castomfirefox.Updates',flags=Gio.ApplicationFlags.NON_UNIQUE);Panel.__init__(self)
    def do_activate(self):
        if self.get_active_window():self.get_active_window().present();return
        win=Gtk.ApplicationWindow(application=self,title=tr('Castom Firefox — Обновления'));win.set_default_size(850,650);win.set_child(self.build_page(win));win.connect('close-request',lambda *_:self.busy or self.pending);win.present()
if __name__=='__main__':
    if os.getuid()==0:raise SystemExit('Run as normal user')
    Window().run([])
