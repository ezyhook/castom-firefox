#!/usr/bin/env python3

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "v5.6")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import os, sys, threading
from pathlib import Path
import gi
gi.require_version('Gtk','4.0')
from gi.repository import Gio, GLib, Gtk
import backup as b
import backup_ui as ui

INVALID = 2**32-1

class Panel:
    def __init__(self, update=False):
        self.initial_mode = 'backup-update' if update else 'create'
        self.mode = self.initial_mode
        self.busy = self.pending = self.building = False
        self.preview = None
        self.target_items = []
        self.new_archive = str(b.PROJECT/'backups'/ui.new_name('castom-', '.cfbackup'))
        self.read_archive = ''

    def label(self, text, css=None):
        w=Gtk.Label(label=text, xalign=0, wrap=True, max_width_chars=74)
        if css: w.add_css_class(css)
        return w

    def field(self, parent, label, widget, button=None):
        outer=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=4)
        outer.append(self.label(label))
        row=Gtk.Box(spacing=8); widget.set_hexpand(True); row.append(widget)
        if button: row.append(button)
        outer.append(row);parent.append(outer)
        return outer

    def build_page(self, parent):
        self.win = parent
        self.building=True
        outer=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=10)
        for side in ('top','bottom','start','end'):getattr(outer,'set_margin_'+side)(16)
        outer.append(self.label(tr('Резервные копии'),'title-1'))
        outer.append(self.label(tr('AES-256 · Zstandard · SHA256. Пароли прокси Keyring не входят в копию.'),'dim-label'))
        scroll=Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        outer.append(scroll)
        self.form=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=10,hexpand=True)
        scroll.set_child(self.form)
        self.mode_keys=list(ui.MODES)
        self.mode_select=Gtk.DropDown.new_from_strings([ui.MODES[k][0] for k in self.mode_keys]); self.mode_select.set_selected(self.mode_keys.index(self.mode))
        self.field(self.form,tr('1. Что нужно сделать?'),self.mode_select)
        self.help=self.label('','dim-label'); self.form.append(self.help)
        self.archive=Gtk.Entry(); self.pick=Gtk.Button(label=tr('Выбрать файл…'));self.pick.connect('clicked',lambda *_:self.choose('archive'))
        self.archive_label=self.label(''); self.form.append(self.archive_label)
        row=Gtk.Box(spacing=8); self.archive.set_hexpand(True);row.append(self.archive);row.append(self.pick);self.form.append(row)
        self.dest=Gtk.Entry(placeholder_text=tr('Новый каталог, которого ещё нет')); db=Gtk.Button(label=tr('Выбрать папку…')); db.connect('clicked',lambda *_:self.choose('dest'))
        self.destrow=self.field(self.form,tr('Куда распаковать (выбранная папка + новый каталог)'),self.dest,db)
        self.password=Gtk.PasswordEntry(show_peek_icon=True,placeholder_text=tr('Минимум 12 символов'))
        self.field(self.form,tr('2. Пароль резервной копии'),self.password)
        self.password_note=self.label('','dim-label');self.form.append(self.password_note)
        self.createbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6); self.form.append(self.createbox)
        self.createbox.append(self.label(tr('3. Что сохранить?'),'heading'))
        self.profiles={}; self.options={};self.profile_error=''
        try: names=[n for f,n,_ in b.names(b.PROJECT) if f=='profiles-v4']
        except Exception as e: names=[];self.profile_error=tr('Не удалось прочитать список профилей: ')+ui.error_text(e)
        if names:
            header=Gtk.Box(spacing=8); header.append(self.label(tr('Профили Firefox')))
            for label,active in [(tr('Все'),True),(tr('Ни одного'),False)]:
                btn=Gtk.Button(label=label);btn.connect('clicked',lambda _,a=active:self.select_profiles(a));header.append(btn)
            self.createbox.append(header)
            pbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=2)
            pscroll=Gtk.ScrolledWindow(min_content_height=60,max_content_height=140,propagate_natural_height=True,hscrollbar_policy=Gtk.PolicyType.NEVER);pscroll.set_child(pbox);self.createbox.append(pscroll)
            for name in names:
                c=Gtk.CheckButton(label=name,active=True);self.profiles[name]=c;pbox.append(c);c.connect('toggled',self.changed)
        else: self.createbox.append(self.label(self.profile_error or tr('Активных профилей в проекте нет.')))
        self.createbox.append(self.label(tr('Дополнительные данные')))
        for key,label in ui.OPTIONS:
            c=Gtk.CheckButton(label=label,active=True);self.options[key]=c;self.createbox.append(c);c.connect('toggled',self.changed)
        self.fullnote=self.label(tr('Полная копия: все профили, архивы, каталоги, настройки, исходники и Downloads. Кеши исключены.'),'dim-label');self.form.append(self.fullnote)
        self.readbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);self.form.append(self.readbox)
        self.preview_btn=Gtk.Button(label=tr('Прочитать содержимое'));self.preview_btn.connect('clicked',lambda *_:self.clicked(True));self.readbox.append(self.preview_btn)
        self.preview_note=self.label('','dim-label');self.readbox.append(self.preview_note)
        # Keep required restore fields outside the scrolling form, just above the action.
        self.restorebox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=4);outer.append(self.restorebox)
        self.target=Gtk.DropDown.new_from_strings([]); self.targetrow=self.field(self.restorebox,tr('3. Выбери профиль или архив из проверенной копии'),self.target)
        self.confirm=Gtk.Entry(placeholder_text=tr('Введи выбранное имя'));self.confirmrow=self.field(self.restorebox,tr('4. Подтверди выбранное имя'),self.confirm)
        outer.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
        buttons=Gtk.Box(spacing=10);self.go=Gtk.Button();self.go.add_css_class('suggested-action');self.go.set_hexpand(True);self.go.connect('clicked',lambda *_:self.clicked());buttons.append(self.go)
        self.spinner=Gtk.Spinner();buttons.append(self.spinner);outer.append(buttons)
        self.reason=self.label('','dim-label');outer.append(self.reason)
        self.state=self.label(tr('Выбери операцию и заполни поля.'));outer.append(self.state)
        self.view=Gtk.TextView(editable=False,monospace=False,wrap_mode=Gtk.WrapMode.WORD_CHAR,cursor_visible=False)
        results=Gtk.ScrolledWindow(min_content_height=65,max_content_height=95,propagate_natural_height=True,hscrollbar_policy=Gtk.PolicyType.NEVER);results.set_child(self.view);outer.append(results)
        self.mode_select.connect('notify::selected',self.mode_changed)
        self.target.connect('notify::selected',self.target_changed)
        self.archive.connect('changed',self.archive_changed)
        for w in (self.dest,self.password,self.confirm):w.connect('changed',self.changed)
        self.building=False;self.apply_mode()
        return outer

    def select_profiles(self,active):
        for w in self.profiles.values():w.set_active(active)

    def mode_changed(self,*_):
        if self.building:return
        idx=self.mode_select.get_selected()
        if idx>=len(self.mode_keys):return
        new=self.mode_keys[idx]
        if new==self.mode:return
        if self.mode in ui.CREATE:self.new_archive=self.archive.get_text()
        else:self.read_archive=self.archive.get_text()
        self.mode=new
        self.apply_mode()

    def apply_mode(self):
        self.building=True
        creating=self.mode in ui.CREATE
        self.help.set_text(ui.MODES[self.mode][1])
        self.archive_label.set_text(tr('Файл новой копии (не должен существовать)') if creating else tr('Существующий файл резервной копии (.cfbackup)'))
        self.pick.set_label(tr('Сохранить как…') if creating else tr('Открыть файл…'))
        if creating:
            if not self.new_archive or Path(self.new_archive).expanduser().exists(): self.new_archive=str(b.PROJECT/'backups'/ui.new_name('castom-','.cfbackup'))
            self.archive.set_text(self.new_archive)
        else:self.archive.set_text(self.read_archive)
        self.preview=None
        self.password.set_text('');self.confirm.set_text('')
        self.destrow.set_visible(self.mode=='extract')
        self.password_note.set_text(tr('Введи пароль один раз. Перед созданием проверь его через значок глаза: ошибочный пароль нельзя восстановить.') if creating else tr('Введи пароль один раз. Он будет очищен после операции.'))
        self.createbox.set_visible(self.mode=='create');self.fullnote.set_visible(self.mode=='backup-update')
        self.readbox.set_visible(self.mode in ui.PREVIEW)
        self.restorebox.set_visible(False)
        self.go.set_label(ui.MODES[self.mode][0]);self.state.set_text(tr('Заполни поля. Причина недоступности кнопки указана ниже неё.'))
        self.building=False;self.refresh()

    def archive_changed(self,*_):
        if self.building:return
        self.building=True;self.preview=None
        self.password.set_text('');self.confirm.set_text('')
        self.building=False;self.refresh()

    def changed(self,*_):
        if not self.building:self.refresh()

    def target_changed(self,*_):
        if self.building:return
        self.building=True;self.confirm.set_text('');self.building=False;self.refresh()

    def form_data(self):
        idx=self.target.get_selected()
        return {'archive':self.archive.get_text().strip(),'dest':self.dest.get_text().strip(),'password':self.password.get_text(), 'names':[n for n,w in self.profiles.items() if w.get_active()], 'options':{k:w.get_active() for k,w in self.options.items()},'target':self.target_items[idx] if idx<len(self.target_items) else '', 'confirm':self.confirm.get_text(), 'profile_error':self.profile_error}

    def refresh(self):
        if self.building:return
        self.building=True
        f=self.form_data(); fresh=False
        if self.mode not in ui.CREATE and self.preview:
            try:fresh=self.preview[0]==ui.fingerprint(f['archive'])
            except (OSError,ValueError):pass
        choices=[]
        if fresh:
            c=ui.contents(self.preview[1]);choices=c['profiles' if self.mode=='restore-profile' else 'archives'] if self.mode in ('restore-profile','restore-archive') else []
            self.preview_note.set_text(tr('Копия проверена: профилей {1}, архивов {3}. Каталоги: ').format('', f"{len(c['profiles'])}", '', f"{len(c['archives'])}", '')+(tr('есть') if c['catalogues'] else tr('нет'))+ (tr('. Выбери действие ниже.') if f['password'] else tr('. Введи пароль для новой операции.')))
        else:self.preview_note.set_text(tr('Введи пароль и прочитай содержимое. После проверки появится список доступных объектов.'))
        if choices!=self.target_items:
            self.target_items=choices;self.target.set_model(Gtk.StringList.new(choices));self.target.set_selected(INVALID);self.confirm.set_text('')
        show_targets=fresh and self.mode in ('restore-profile','restore-archive') and bool(choices)
        self.restorebox.set_visible(show_targets)
        self.building=False;f=self.form_data()
        locked=self.busy or self.pending
        self.form.set_sensitive(not locked);self.restorebox.set_sensitive(not locked)
        why=tr('Операция выполняется. Дождись результата.') if self.busy else (tr('Подтверди или отмени операцию в диалоге.') if self.pending else ui.validate(b,self.mode,f,self.preview))
        self.go.set_sensitive(not why)
        self.reason.set_text(why or tr('Всё готово. Нажми кнопку для выполнения.'))
        self.preview_btn.set_sensitive(not locked and not ui.validate(b,self.mode,f,self.preview,preview_only=True) if self.mode in ui.PREVIEW else False)

    def choose(self,kind):
        if self.busy or self.pending:return
        creating=self.mode in ui.CREATE
        action=Gtk.FileChooserAction.SELECT_FOLDER if kind=='dest' else (Gtk.FileChooserAction.SAVE if creating else Gtk.FileChooserAction.OPEN)
        dialog=Gtk.FileChooserNative.new(tr('Выбрать родительский каталог') if kind=='dest' else (tr('Новый файл копии') if creating else tr('Открыть резервную копию')),self.win,action,tr('Выбрать'),tr('Отмена'))
        default=b.PROJECT/'backups'
        try:
            if default.is_dir():dialog.set_current_folder(Gio.File.new_for_path(str(default)))
            if kind=='archive' and creating:dialog.set_current_name(Path(self.archive.get_text()).name)
            if kind=='archive' and not creating:
                filt=Gtk.FileFilter();filt.set_name(tr('Резервные копии (*.cfbackup)'));filt.add_pattern('*.cfbackup');dialog.add_filter(filt)
        except (ValueError,GLib.Error):pass
        self.pending=True;self.refresh()
        def done(d,response):
            try:
                if response==Gtk.ResponseType.ACCEPT:
                    file=d.get_file();p=file.get_path() if file else None
                    if p:
                        if kind=='dest':self.dest.set_text(str(Path(p)/ui.new_name('castom-extract-')))
                        else:
                            if creating and not p.endswith('.cfbackup'):p+='.cfbackup'
                            self.archive.set_text(p)
            finally:d.destroy();self.pending=False;self.refresh()
        dialog.connect('response',done);dialog.show()

    def clicked(self,preview=False):
        if self.busy or self.pending:return
        f=self.form_data();why=ui.validate(b,self.mode,f,self.preview,preview_only=preview)
        if why:self.reason.set_text(why);return
        action='preview' if preview else self.mode
        if action in ui.CONFIRM:
            text={'restore-profile':tr('Восстановить профиль ')+f['target']+tr('? Прежняя папка сохранится отдельно.'),'restore-archive':tr('Вернуть архив ')+f['target']+tr(' в раздел «Архивы»?'),'restore-catalogues':tr('Объединить каталоги? При конфликте изменения не вносятся.'),'backup-update':tr('Создать полную копию и обновить независимый Firefox Flatpak? Обычный Firefox не изменится.')}[action]
            self.pending=True;self.refresh()
            d=Gtk.MessageDialog(transient_for=self.win,modal=True,buttons=Gtk.ButtonsType.OK_CANCEL,text=text)
            def answer(w,response):
                w.destroy();self.pending=False
                if response==Gtk.ResponseType.OK:self.start(action,f)
                else:self.state.set_text(tr('Операция отменена. Данные не изменены.'));self.refresh()
            d.connect('response',answer);d.present()
        else:self.start(action,f)

    def start(self,action,f):
        if self.busy:return
        # Revalidate after confirmation, before launching any worker.
        why=ui.validate(b,self.mode,f,self.preview,preview_only=(action=='preview'))
        if why:self.state.set_text(why);self.refresh();return
        self.busy=True;self.building=True
        # A successful preview and its restore share one masked password in memory.
        # Never retain it after a final operation, a failed preview or a context change.
        if action!='preview':self.password.set_text('')
        self.building=False
        if action in ('preview','verify'):self.preview=None
        self.spinner.start();self.state.set_text(tr('Выполняется: ')+(tr('чтение и проверка копии') if action=='preview' else ui.MODES[action][0]));self.view.get_buffer().set_text(tr('Операция может занять время. Не закрывай окно.'));self.refresh()
        def worker():
            try:out,result=ui.execute(b,action,f);success=True
            except Exception as e:
                out=ui.error_text(e);result=None;success=False
                if action=='backup-update' and Path(f['archive']).expanduser().is_file():
                    out+=tr('\n\nФайл копии существует: ')+f['archive']+tr('; проверь его отдельно.')
            GLib.idle_add(self.finish,action,f['archive'],out,result,success)
        threading.Thread(target=worker,daemon=True).start()

    def finish(self,action,archive,out,result,success):
        self.busy=False;self.spinner.stop();self.view.get_buffer().set_text(out)
        if success and action in ('preview','verify'):self.preview=result
        if action in ui.RESTORE:self.preview=None
        if action!='preview' or not success:
            self.building=True;self.password.set_text('');self.building=False
        if not success and action=='preview':self.preview=None
        if success and action in ui.CREATE:
            self.read_archive=archive;self.new_archive=str(b.PROJECT/'backups'/ui.new_name('castom-','.cfbackup'))
            # The next create cannot accidentally overwrite this copy.
            self.building=True;self.archive.set_text(self.new_archive);self.building=False
        if success:
            self.state.set_text(tr('Готово. ')+(tr('Копия проверена. Выбери объект и подтверди действие; пароль повторять не нужно.') if action=='preview' else tr('Результат операции ниже. Пароль очищен.')))
        else:self.state.set_text(tr('Ошибка. Подробности ниже. Для повтора введи пароль заново.'))
        self.refresh();return GLib.SOURCE_REMOVE


class Window(Gtk.Application, Panel):
    def __init__(self, update=False):
        Gtk.Application.__init__(self,application_id='io.github.castomfirefox.Backups', flags=Gio.ApplicationFlags.NON_UNIQUE)
        Panel.__init__(self, update)

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present(); return
        win=Gtk.ApplicationWindow(application=self,title=tr('Castom Firefox — Резервные копии v5.8.4'))
        win.set_default_size(800,760)
        win.set_child(self.build_page(win))
        win.connect('close-request',lambda *_: self.busy or getattr(self,'pending',False))
        win.present()

if __name__=='__main__':
    os.umask(0o077)
    if os.getuid()==0:raise SystemExit('Run as normal user')
    Window('--update' in sys.argv[1:]).run([])
