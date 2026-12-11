#!/usr/bin/env python3

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import os,sys,threading
from pathlib import Path
import gi
gi.require_version('Gtk','4.0')
from gi.repository import Gtk,Gio,GLib
import transfer as t

PROXY_PLACEHOLDER=tr('Выберите прокси…')

class Panel:
    def __init__(self):
        self.busy=False;self.pending=False;self.building=True;self.preview=None;self.mode=0
        self.export_path=str(t.b.backup_root(t.PROJECT)/t.ui.new_name('profile-','.cfbackup'));self.import_path=''
        self.sources=[];self.proxy_ids=[None];self.local_names=[]
    def label(self,text):return Gtk.Label(label=text,xalign=0,wrap=True,max_width_chars=68)
    def field(self,box,title,w):box.append(self.label(title));box.append(w);return w
    def dropdown(self,items):return Gtk.DropDown.new_from_strings(items)
    def selected(self,widget,items):
        i=widget.get_selected();return items[i] if i<len(items) else None
    def build_page(self, parent):
        self.win = parent
        outer=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=9)
        for s in ('top','bottom','start','end'):getattr(outer,'set_margin_'+s)(14)
        title=self.label(tr('Перенос профилей'));title.add_css_class('title-1');outer.append(title)
        self.form=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=7); form_scroll=Gtk.ScrolledWindow(vexpand=True,hscrollbar_policy=Gtk.PolicyType.NEVER);form_scroll.set_child(self.form);outer.append(form_scroll)
        self.mode_select=self.field(self.form,tr('1. Операция'),self.dropdown([tr('Экспорт профиля'),tr('Импорт профиля')]))
        self.help=self.label('');self.form.append(self.help)
        self.path_label=self.label('');self.form.append(self.path_label)
        row=Gtk.Box(spacing=8);self.path=Gtk.Entry(hexpand=True);row.append(self.path);self.pick=Gtk.Button(label=tr('Выбрать файл…'));row.append(self.pick);self.form.append(row)
        self.password=self.field(self.form,tr('2. Пароль архива (один раз)'),Gtk.PasswordEntry(show_peek_icon=True,placeholder_text=tr('Минимум 12 символов')))
        self.exportbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);self.form.append(self.exportbox)
        self.local=self.field(self.exportbox,tr('3. Профиль для экспорта'),self.dropdown([]));self.downloads=Gtk.CheckButton(label=tr('Включить скачанные файлы'),active=True);self.exportbox.append(self.downloads)
        self.preview_button=Gtk.Button(label=tr('Проверить и прочитать архив'));self.form.append(self.preview_button)
        self.importbox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);self.form.append(self.importbox)
        self.source=self.field(self.importbox,tr('3. Профиль из проверенного архива'),self.dropdown([]))
        self.name=self.field(self.importbox,tr('4. Новое имя (a-z, 0-9, дефис, до 20 символов)'),Gtk.Entry(placeholder_text='us-copy'))
        self.proxy=self.field(self.importbox,tr('5. Прокси на этом компьютере (обязательно)'),self.dropdown([]))
        reload_button=Gtk.Button(label=tr('Обновить список прокси'));reload_button.connect('clicked',self.reload_proxies);self.importbox.append(reload_button)
        self.importbox.append(self.label(tr('Свободный порт назначается автоматически. DNS, язык и часовой пояс сохраняются. Существующие профили не заменяются.')))
        outer.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL));row=Gtk.Box(spacing=8);self.go=Gtk.Button(hexpand=True);self.go.add_css_class('suggested-action');row.append(self.go);self.spinner=Gtk.Spinner();row.append(self.spinner);outer.append(row)
        self.reason=self.label('');self.reason.add_css_class('dim-label');outer.append(self.reason)
        self.result=Gtk.TextView(editable=False,cursor_visible=False,wrap_mode=Gtk.WrapMode.WORD_CHAR);scroll=Gtk.ScrolledWindow(min_content_height=85,max_content_height=120,propagate_natural_height=True,hscrollbar_policy=Gtk.PolicyType.NEVER);scroll.set_child(self.result);outer.append(scroll)
        self.pick.connect('clicked',self.choose);self.go.connect('clicked',lambda *_:self.clicked());self.preview_button.connect('clicked',lambda *_:self.clicked(True))
        self.mode_select.connect('notify::selected',self.mode_changed);self.path.connect('changed',self.file_changed);self.source.connect('notify::selected',self.source_changed)
        for w,sig in ((self.password,'changed'),(self.name,'changed'),(self.proxy,'notify::selected'),(self.local,'notify::selected')):w.connect(sig,self.refresh)
        self.building=False;self.apply_mode()
        return outer
    def output(self,text):self.result.get_buffer().set_text(text)
    def reload_local(self):
        self.local_names=t.local_profiles();self.local.set_model(Gtk.StringList.new(self.local_names))
        if self.local_names:self.local.set_selected(0)
        self.reload_proxies()
    def reload_proxies(self,*_):
        try:cat=t.local_proxies()
        except Exception as e:
            self.proxy_ids=[None];self.proxy.set_model(Gtk.StringList.new([PROXY_PLACEHOLDER]));self.proxy.set_selected(0);self.output(t.ui.error_text(e));self.refresh();return
        self.proxy_ids=[None,*cat];self.proxy.set_model(Gtk.StringList.new([PROXY_PLACEHOLDER]+[f"{v['name']} — {v['kind']} {v['host']}:{v['port']}" for v in cat.values()]));self.proxy.set_selected(0);self.refresh()
    def clear_preview(self):
        self.preview=None;self.sources=[];self.source.set_model(Gtk.StringList.new([]));self.importbox.set_visible(False);self.name.set_text('')
    def apply_mode(self):
        self.building=True;self.clear_preview();self.password.set_text('');self.path.set_text(self.export_path if self.mode==0 else self.import_path)
        self.exportbox.set_visible(self.mode==0);self.preview_button.set_visible(self.mode==1);self.go.set_label(tr('Экспортировать профиль') if self.mode==0 else tr('Импортировать как новый профиль'))
        self.path_label.set_text(tr('Новый файл .cfbackup') if self.mode==0 else tr('Существующий файл .cfbackup'));self.pick.set_label(tr('Сохранить как…') if self.mode==0 else tr('Открыть файл…'))
        self.help.set_text(tr('Закрой изолированные браузеры. Сохранится один профиль без кешей, каталогов и паролей прокси. Проверь пароль через значок глаза.') if self.mode==0 else tr('Закрой изолированные браузеры. Сначала проверь архив; затем выбери профиль и местный прокси. Пароль повторять не нужно. Импортируй только собственные доверенные копии.'))
        try:self.reload_local();self.output(tr('Готово к работе.'))
        except Exception as e:self.output(t.ui.error_text(e))
        self.building=False;self.refresh()
    def mode_changed(self,*_):
        if self.building:return
        if self.mode==0:self.export_path=self.path.get_text()
        else:self.import_path=self.path.get_text()
        self.mode=self.mode_select.get_selected();self.apply_mode()
    def file_changed(self,*_):
        if self.building:return
        self.building=True;self.clear_preview();self.password.set_text('');self.building=False;self.refresh()
    def source_changed(self,*_):
        if self.building:return
        source=self.selected(self.source,self.sources)
        if source:
            # Keep source name when free; otherwise suggest a noncolliding copy.
            name=source
            if name in self.local_names:
                for i in range(1,100):
                    suffix='-copy' if i==1 else f'-copy{i}'
                    name=source[:20-len(suffix)]+suffix
                    if name not in self.local_names:break
            self.name.set_text(name)
        self.refresh()
    def why(self,preview=False):
        try:
            p=self.path.get_text();t.b.password_bytes(self.password.get_text())
            if self.mode==0:
                dest=t.b.safe_destination(p);t.b.need(dest.name.endswith('.cfbackup'),tr('Нужен файл .cfbackup'));t.b.need(self.selected(self.local,self.local_names),tr('Выбери профиль'))
            else:
                fp=t.ui.fingerprint(p)
                if not preview:
                    t.b.need(self.preview and self.preview[0]==fp,tr('Сначала проверь архив'))
                    t.b.need(self.selected(self.source,self.sources),tr('Выбери профиль из архива'));name=t.b.m.model().name_check(self.name.get_text())
                    t.b.need(name not in self.local_names,tr('Имя уже используется; выбери новое'));t.b.need(self.selected(self.proxy,self.proxy_ids),tr('Выбери местный прокси (создай его в разделе «Прокси», если список пуст)'))
            return ''
        except Exception as e:return t.ui.error_text(e)
    def refresh(self,*_):
        if self.building:return
        locked=self.busy or self.pending;self.form.set_sensitive(not locked)
        why=tr('Операция выполняется…') if self.busy else (tr('Ожидается выбор файла…') if self.pending else self.why())
        self.go.set_sensitive(not locked and not why);self.preview_button.set_sensitive(not locked and not self.why(True));self.reason.set_text(why or tr('Всё готово. Нажми кнопку операции.'))
    def choose(self,*_):
        if self.busy or self.pending:return
        self.pending=True;self.refresh();d=Gtk.FileChooserNative.new(tr('Выбрать файл'),self.win,Gtk.FileChooserAction.SAVE if self.mode==0 else Gtk.FileChooserAction.OPEN,tr('Выбрать'),tr('Отмена'))
        default=t.b.backup_root(t.PROJECT)
        if default.is_dir():d.set_current_folder(Gio.File.new_for_path(str(default)))
        if self.mode==0:d.set_current_name(Path(self.path.get_text()).name)
        else:
            filt=Gtk.FileFilter();filt.set_name(tr('Копии профилей (*.cfbackup)'));filt.add_pattern('*.cfbackup');d.add_filter(filt)
        def done(dialog,response):
            try:
                if response==Gtk.ResponseType.ACCEPT:
                    f=dialog.get_file();p=f.get_path() if f else None
                    if p:self.path.set_text(p if self.mode==1 or p.endswith('.cfbackup') else p+'.cfbackup')
            finally:dialog.destroy();self.pending=False;self.refresh()
        d.connect('response',done);d.show()
    def clicked(self,preview=False):
        if self.busy or self.pending or self.why(preview):return
        mode=self.mode;path=self.path.get_text();pw=self.password.get_text()
        if mode==0:
            name=self.selected(self.local,self.local_names);downloads=self.downloads.get_active();action=lambda:t.ui.report(t.export_profile(path,pw,name,downloads))
        elif preview:
            def action():
                fp=t.ui.fingerprint(path);manifest=t.inspect(path,pw);t.b.need(fp==t.ui.fingerprint(path),'Archive changed');return fp,manifest
        else:
            name=self.name.get_text();source=self.selected(self.source,self.sources);proxy=self.selected(self.proxy,self.proxy_ids);expected=self.preview[0]
            def action():
                result=t.import_profile(path,pw,source,name,proxy,expected=expected)
                return tr('Импортирован: {1}\nПорт: {3}\nПуть: {5}\n').format('', f"{result['name']}", '', f"{result['port']}", '', f"{result['path']}", '')+t.sync_launchers()+tr('\nПроверь запуск, DNS и расширения. Версия Firefox на новом ПК должна быть совместимой.')
        self.busy=True;self.spinner.start();self.output(tr('Выполняется проверка и обработка данных…'));self.refresh()
        def worker():
            try:result=action();GLib.idle_add(self.finish,mode,preview,result,None)
            except Exception as e:GLib.idle_add(self.finish,mode,preview,None,t.ui.error_text(e))
        threading.Thread(target=worker,daemon=True).start()
    def finish(self,mode,preview,result,error):
        self.busy=False;self.spinner.stop();self.building=True
        if error:
            self.clear_preview();self.password.set_text('');self.output(tr('Ошибка: ')+error+tr('\nПароль очищен.'))
        elif preview:
            self.preview=result;self.sources=t.profiles(result[1]);self.source.set_model(Gtk.StringList.new(self.sources));self.source.set_selected(0);self.proxy.set_selected(0);self.importbox.set_visible(True);self.output(tr('Копия проверена. Выбери профиль и прокси. Убедись, что версия Firefox здесь не старше исходной.\n')+t.ui.report(result[1]))
        else:
            self.clear_preview();self.password.set_text('');self.output(tr('Готово. Пароль очищен.\n')+result)
            if mode==0:self.path.set_text(str(t.b.backup_root(t.PROJECT)/t.ui.new_name('profile-','.cfbackup')))
            else:
                try:self.reload_local()
                except Exception:pass
        self.building=False
        if preview and not error:self.source_changed()
        self.refresh();return GLib.SOURCE_REMOVE


class Window(Gtk.Application, Panel):
    def __init__(self):
        Gtk.Application.__init__(self,application_id='io.github.castomfirefox.Transfer',flags=Gio.ApplicationFlags.NON_UNIQUE)
        Panel.__init__(self)

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present(); return
        win=Gtk.ApplicationWindow(application=self,title=tr('Castom Firefox — Перенос профилей v5.9.1'))
        win.set_default_size(710,650)
        win.set_child(self.build_page(win))
        win.connect('close-request',lambda *_: self.busy or getattr(self,'pending',False))
        win.present()

if __name__=='__main__':
    os.umask(0o077)
    if os.getuid()==0:raise SystemExit('Run as normal user')
    Window().run([])
