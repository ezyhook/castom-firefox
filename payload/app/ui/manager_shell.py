"""Main-window navigation and read-only diagnostics. No network changes."""

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr, LANGUAGE_CHOICES, LANGUAGE, load_choice, save_choice, resolve_language
import json
import importlib
import sys
import os
import tempfile
import subprocess
import appearance
import ui_resources
import window_layout
from pathlib import Path

APP_VERSION = (Path(__file__).resolve().parent.parent.parent / 'VERSION').read_text(encoding='ascii').strip()
APP_TITLE = 'Castom Firefox Manager'

SECTIONS = (
    ('profiles', tr('Профили')), ('proxies', tr('Прокси')), ('dns', 'DNS'),
    ('updates', tr('Обновления')), ('backups', tr('Резервные копии')),
    ('archives', tr('Архивы')),
    ('diagnostics', tr('Диагностика системы')), ('settings', tr('Настройки')), ('about', tr('О программе')),
)
TOOLS = {'proxies':'app/core/proxy_manager.py', 'updates':'app/updates/update_window.py',
         'backups':'app/storage/backup_window.py'}
HOOKS = {'cgroup_inet_ingress':'sd_fw_ingress', 'cgroup_inet_egress':'sd_fw_egress',
         'cgroup_inet4_connect':'cf_connect4', 'cgroup_inet6_connect':'cf_connect6',
         'cgroup_udp4_sendmsg':'cf_sendmsg4', 'cgroup_udp6_sendmsg':'cf_sendmsg6'}
DEFAULT = dict(page='profiles',width=1100,height=740,theme='system',window_mode='auto')


def state_path():
    from ui_state import state_path as profile_state
    return profile_state().with_name('layout-state.json')


def normalize(data):
    if not isinstance(data, dict): return dict(DEFAULT)
    return dict(page=data.get('page') if isinstance(data.get('page'),str) and data['page'] in dict(SECTIONS) else 'profiles',
                width=data.get('width') if type(data.get('width')) is int and 320<=data['width']<=3000 else DEFAULT['width'],
                height=data.get('height') if type(data.get('height')) is int and 240<=data['height']<=2200 else DEFAULT['height'], theme=appearance.normalize(data.get('theme')),
                window_mode=window_layout.normalize(data.get('window_mode')))


def load_layout(path=None):
    p=Path(path) if path is not None else state_path()
    try: return normalize(json.loads(p.read_text(encoding='utf-8')))
    except (OSError,ValueError): return dict(DEFAULT)


def save_layout(data,path=None):
    p=Path(path) if path is not None else state_path()
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if p.is_symlink(): raise ValueError('Unsafe layout file')
    fd,tmp=tempfile.mkstemp(prefix='.layout-',dir=p.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(normalize(data),f);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally: Path(tmp).unlink(missing_ok=True)


def tool_args(project,key,python='/usr/bin/python3'):
    if key not in TOOLS: raise ValueError('Unknown tool')
    return [python,str(Path(project)/TOOLS[key])]


def action_reasons(p,pending=False):
    if not p: return {k:tr('Сначала выбери профиль.') for k in ('start','stop','edit','archive','delete','clone','downloads','status','journal')}
    common = (tr('Дождись завершения текущей операции.') if pending else
              tr('Сначала закрой Firefox и дождись остановки сетевых служб.') if p.get('session')!='free' or p.get('network')!='inactive' else '')
    start = common or ('' if p.get('proxy_ready') else tr('Назначь прокси в редакторе профиля.'))
    return dict(start=start,stop=tr('Дождись завершения текущей операции.') if pending else tr('Сеть уже выключена.') if p.get('network')=='inactive' else '',
                edit=common,archive=common,delete=common,clone=common,downloads='',status='',journal='')


def clone_reason(profiles,selected,pending=False):
    if pending:return tr('Дождись завершения текущей операции.')
    if not selected:return tr('Сначала выбери профиль.')
    if not selected.get('proxy_ready'):return tr('Назначь прокси исходному профилю.')
    if any(p.get('session')!='free' or p.get('network')!='inactive' for p in profiles):return tr('Закрой все изолированные браузеры и дождись остановки сети.')
    return ''


def dns_label(value):
    if not isinstance(value,dict) or not value.get('host'): return tr('нет данных')
    return f"{value['host']} ({value.get('ip','?')})"


def hooks_exact(text):
    if not isinstance(text,str):return False
    pairs=[]
    for line in text.splitlines():
        cols=line.split()
        if len(cols)>=3 and cols[0].isdigit():pairs.append(tuple(cols[1:3]))
    # DynamicUser + PrivateDevices adds one known device-access filter.
    # Never accept missing, duplicate, or unexpected network hooks.
    expected_with_devices = dict(HOOKS, cgroup_device='sd_devices')
    return (len(pairs)==len(HOOKS) and dict(pairs)==HOOKS or
            len(pairs)==len(expected_with_devices) and dict(pairs)==expected_with_devices)


def read_json(backend,action,name=None):
    args=['/usr/bin/python3',backend.HERE/'client.py',action]
    if name is not None:args.append(name)
    p=backend.run(args,timeout=12)
    if p.returncode:raise ValueError(p.stderr.strip() or p.stdout.strip() or 'Controller request failed')
    data=json.loads(p.stdout)
    if not isinstance(data,dict):raise ValueError('Unexpected controller response')
    return data


def controller_error(backend):
    """The RPC client verifies UID, layout and project before reporting health."""
    try:
        if read_json(backend, 'ping').get('version') != '5.5':
            raise ValueError('Unsupported controller API')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return str(exc)
    return ''


def controller_notice(app):
    """Update persistent health UI without replacing an operation's message."""
    error = app.controller_error
    if not hasattr(app, 'controller_banner'):
        return
    app.controller_banner.set_visible(bool(error))
    app.controller_message.set_text(
        tr('Ограниченный режим. Запуск профилей и обслуживание отключены. ')
        + tr('Системный контроллер недоступен: ') + error if error else '')
    app.controller_retry.set_sensitive(not app.scanning)
    for key in ('updates', 'backups'):
        app.panel_hosts[key].set_sensitive(not error)
    if hasattr(app, 'dns_check'):
        app.dns_check.set_sensitive(not error and not getattr(app, 'dns_busy', False))
    if hasattr(app, 'archive_reload'):
        app.archive_reload()


def report(backend):
    """No internet requests, no starts/stops, no writes to profiles."""
    lines=[tr('Состояние приложения (локальная проверка, без запросов в интернет).')]
    controller_ready = False
    try:
        ping=read_json(backend,'ping')
        controller_ready = True
        lines.append(tr('Контроллер: API {1} · обновления {3}').format('', f"{ping.get('version', '?')}", '', f"{ping.get('updates', '?')}"))
    except Exception as e:lines.append(tr('Контроллер: ошибка — ')+str(e))
    try:profiles,errors=backend.snapshot(include_state=False)
    except Exception as e:return '\n'.join(lines+[tr('Список профилей: ошибка — ')+str(e)])
    lines.append(tr('Профилей: {1}').format('', f'{len(profiles)}'))
    for p in profiles:
        name=p['name'];lines.extend(['',f'=== {name} ===',tr('Конфигурация: порт {1} · {3}').format('', f"{p['gateway']}", '', f"{p['ip_mode']}"),
            tr('DNS в конфигурации: ')+dns_label(p.get('dns')),
            tr('Прокси назначен: ')+(tr('да') if p.get('proxy_ready') else tr('нет'))])
        if not controller_ready:
            lines.append(tr('Состояние служб недоступно; показана локальная конфигурация.'))
            continue
        try:s=read_json(backend,'status',name)
        except Exception as e:lines.append(tr('Состояние контроллера: ошибка — ')+str(e));continue
        services=s.get('services',{})
        lines.append(tr('Службы: ')+', '.join(f'{k}={services.get(k,"unknown")}' for k in ('dns','relay-host','relay-netns','tun','browser') if k in services))
        if s.get('managed'):
            lines.append(tr('Режим сети')+': '+str(s.get('network_mode','socks')).upper())
            lines.extend([tr('DNS активного шлюза: ')+dns_label(s.get('dns')),
                tr('DNS совпадает с конфигурацией: ')+(tr('да') if s.get('dns')==p.get('dns') else tr('НЕТ / нет данных')),
                tr('IP-режим шлюза: ')+str(s.get('ip_mode',tr('нет данных'))),
                tr('Порт шлюза: ')+str(s.get('gateway',tr('нет данных'))),
                'NetNS: '+str(s.get('namespace',tr('нет данных'))),
                tr('Внешний IP при запуске (не новый тест): ')+str(s.get('external_ip_at_start',tr('нет данных'))),
                tr('Шесть ожидаемых BPF-hook: ')+('PASS' if hooks_exact(s.get('bpf')) else tr('НЕ ПОДТВЕРЖДЕНЫ'))])
        else:lines.append(tr('Управляемого активного шлюза нет; DNS и BPF в сети не проверялись.'))
    if errors:lines.extend(['',tr('Ошибки чтения профилей:'),*errors])
    lines.extend(['',tr('Примечание: совпадение настроек и BPF-hook не является проверкой утечек DNS.')])
    return '\n'.join(lines)


def configured_probe(backend,name):
    """Probe exactly the DNS reported by an active gateway, through its SOCKS."""
    from dns_probe import probe
    s=read_json(backend,'status',name)
    if not s.get('managed') or s.get('services',{}).get('dns')!='active' or not hooks_exact(s.get('bpf')):
        raise ValueError(tr('Запусти профиль с проверенным шлюзом.'))
    dns=s.get('dns')
    if not isinstance(dns,dict):raise ValueError(tr('Нет данных DNS активного шлюза.'))
    return probe(name,dns)+tr('\nЭто тест доступности DoH через SOCKS, а не наблюдение всех DNS-запросов Firefox.')


# These are ordinary Python controllers; only the main manager owns a Gtk.Application.
PANEL_MODULES={'proxies':('app/core','proxy_manager'), 'updates':('app/updates','update_window'),
               'backups':('app/storage','backup_window')}
EMBEDDED=(*PANEL_MODULES,'dns','archives')

def panel_locked(panel):
    return bool(panel and (getattr(panel,'busy',False) or getattr(panel,'pending',False)))

def clear_secret(panel):
    if panel is not None and hasattr(panel,'password'):
        panel.password.set_text('')
        panel.preview=None


def make_panel(project,key,update=False):
    version,module=PANEL_MODULES[key]
    path=str(Path(project)/version)
    if path not in sys.path:sys.path.insert(0,path)
    cls=importlib.import_module(module).Panel
    return cls(update=update) if key=='backups' else cls()


def refresh_archives(app):
    # The archive page may not have been visited yet.
    if not hasattr(app,'archive_reload'):return
    app.archive_reload()


def build_archives(app,box,backend,Gtk):
    title=Gtk.Label(label=tr('Архивы профилей'),xalign=0);title.add_css_class('title-1');box.append(title)
    box.append(Gtk.Label(label=tr('Восстановление под исходным именем. При конфликте имени или порта операция отменяется.'),wrap=True,xalign=0))
    selector=Gtk.DropDown.new_from_strings([]);box.append(selector)
    detail=Gtk.Label(xalign=0,wrap=True,selectable=True);box.append(detail)
    restore=Gtk.Button(label=tr('Восстановить выбранный'));restore.add_css_class('suggested-action');box.append(restore)
    delete=Gtk.Button(label=tr('Удалить выбранный архив безвозвратно'));delete.add_css_class('destructive-action');box.append(delete)
    refresh=Gtk.Button(label=tr('Обновить список'));box.append(refresh)
    names=[]
    def selected():
        i=selector.get_selected();return names[i] if i<len(names) else None
    def render(*_):
        busy=getattr(app,'archive_busy',False)
        locked=busy or bool(app.controller_error)
        restore.set_sensitive(bool(selected()) and not locked);delete.set_sensitive(bool(selected()) and not locked)
        refresh.set_sensitive(not busy);selector.set_sensitive(not busy)
        detail.set_text(tr('Выполняется операция…') if busy else selected() or tr('Нет архивов.'))
    def reload(*_):
        try:
            old=selected();names[:]=backend.archives();selector.set_model(Gtk.StringList.new(names))
            if names:selector.set_selected(names.index(old) if old in names else 0)
            render()
        except Exception as e:
            names.clear();selector.set_model(Gtk.StringList.new([]));render();detail.set_text(tr('Ошибка: ')+str(e))
    def do_restore(*_):
        name=selected()
        if name and not getattr(app,'archive_busy',False):
            app.confirm(tr('Восстановить архив?'),name,lambda:app.maintenance('restore',name))
    def do_delete(*_):
        name=selected()
        if name and not getattr(app,'archive_busy',False):app.confirm_delete(name,archived=True)
    selector.connect('notify::selected',render);refresh.connect('clicked',reload);restore.connect('clicked',do_restore);delete.connect('clicked',do_delete)
    app.archive_reload=reload;app.archive_selector=selector;app.archive_restore=restore;app.archive_delete=delete
    reload()


def installed_components(backend):
    """Local queries only; independent failures never hide the manager version."""
    def query(args, pattern=None):
        import re
        try:
            p=backend.run(args,timeout=8)
            if p.returncode: return None
            text=p.stdout.strip()
            if pattern:
                match=re.search(pattern,text,re.M)
                return match.group(1) if match else None
            return text if text and len(text)<=256 and not any(ord(c)<32 for c in text) else None
        except (OSError,ValueError,RuntimeError,TimeoutError):return None
        except subprocess.TimeoutExpired:return None
    fp=['/usr/bin/python3','-I',str(Path(__file__).resolve().parent.parent/'core/private-flatpak.py')]
    result={
        'firefox':query([*fp,'list','--user','--app','--columns=application,arch,branch,version'],r'^org\.mozilla\.firefox[ \t]+x86_64[ \t]+stable[ \t]+([^\s]+)[ \t]*$'),
        'librewolf':query([*fp,'list','--user','--app','--columns=application,arch,branch,version'],r'^io\.gitlab\.librewolf-community[ \t]+x86_64[ \t]+stable[ \t]+([^\s]+)[ \t]*$'),
        'runtime':query([*fp,'info','--user','--show-runtime','app/org.mozilla.firefox/x86_64/stable']),
        'singbox':None,
    }
    try:
        import importlib.util
        path=Path(__file__).resolve().parent.parent/'updates/offline_sandbox.py'
        spec=importlib.util.spec_from_file_location('cf_about_offline_sandbox',path)
        sandbox=importlib.util.module_from_spec(spec);spec.loader.exec_module(sandbox)
        result['singbox']=sandbox.version(Path('/var/cache/castom-firefoxd/trusted/bin/sing-box'))
    except (OSError,ValueError,RuntimeError,ImportError):pass
    try:
        data=read_json(backend,'ping')
        result['controller']='API '+str(data['version']) + (' / '+str(data['updates']) if data.get('updates') else '')
    except (OSError,ValueError,KeyError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):result['controller']=None
    return result


def build_about(app,box,backend,Gtk,GLib):
    from gi.repository import Pango
    header=Gtk.Box(spacing=16)
    header.append(ui_resources.image(Gtk,ui_resources.MANAGER_ICON,ui_resources.ABOUT_ICON_SIZE))
    titles=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=4)
    name=Gtk.Label(label='Castom Firefox Manager',xalign=0);name.add_css_class('title-2');titles.append(name)
    app.about_version=Gtk.Label(label=tr('Версия приложения: ') + APP_VERSION,xalign=0,selectable=True)
    titles.append(app.about_version);header.append(titles);box.append(header)
    labels={}
    for key,label in (('firefox','Firefox Flatpak'),('librewolf','LibreWolf Flatpak'),('singbox','Sing-box'),('runtime','Runtime'),('controller',tr('Системный контроллер'))):
        row=Gtk.Box(spacing=12)
        if key in ui_resources.BROWSER_ICONS:
            row.append(ui_resources.image(Gtk,ui_resources.BROWSER_ICONS[key],ui_resources.COMPONENT_ICON_SIZE))
        row.append(Gtk.Label(label=label,xalign=0))
        value=Gtk.Label(label='—',xalign=1,hexpand=True,selectable=True)
        value.set_ellipsize(Pango.EllipsizeMode.END);value.set_max_width_chars(40)
        row.append(value);box.append(row);labels[key]=value
    app.about_values=labels
    refresh=Gtk.Button(label=tr('Обновить сведения'),halign=Gtk.Align.START);box.append(refresh);app.about_refresh=refresh
    def load(*_):
        if not refresh.get_sensitive():return
        refresh.set_sensitive(False)
        for value in labels.values():value.set_text('…');value.set_tooltip_text(None)
        def done(data,error):
            for key,value in labels.items():
                text=(data or {}).get(key) or tr('Недоступно')
                value.set_text(text);value.set_tooltip_text(text)
            refresh.set_sensitive(True)
            return GLib.SOURCE_REMOVE
        app.work(lambda:installed_components(backend),done)
    refresh.connect('clicked',load)
    app.about_load=load


def build(app,profile_page,backend,Gtk,GLib):
    """Build real embedded pages. Only confirmation/file chooser dialogs are windows."""
    app.layout=load_layout()
    app.window_mode_at_start=app.layout['window_mode']
    app.initial_window_size=window_layout.configure(app.window,app.layout)
    appearance.apply(Gtk.Settings.get_default(),app.layout['theme'])
    shell=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=8)
    app.controller_banner=Gtk.Box(spacing=12)
    for side in ('top','bottom','start','end'):
        getattr(app.controller_banner,'set_margin_'+side)(12)
    app.controller_message=Gtk.Label(xalign=0,wrap=True,selectable=True,hexpand=True)
    app.controller_message.add_css_class('warning')
    app.controller_retry=Gtk.Button(label=tr('Повторить проверку'),valign=Gtk.Align.CENTER)
    app.controller_retry.connect('clicked',lambda *_:app.refresh())
    app.controller_banner.append(app.controller_message)
    app.controller_banner.append(app.controller_retry)
    shell.append(app.controller_banner)
    content=Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL,spacing=0,vexpand=True)
    shell.append(content)
    app.stack=Gtk.Stack(hexpand=True,vexpand=True,hhomogeneous=False,vhomogeneous=False)
    sidebar_host=Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
    content.append(sidebar_host);content.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL));content.append(app.stack)
    app.section_buttons={};app.panel_hosts={};app.active_panel=None;app.active_page=None;app.archive_busy=False;app.dns_busy=False
    def page(key,widget):
        scroll=Gtk.ScrolledWindow(hexpand=True,vexpand=True)
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC if key=='profiles' else Gtk.PolicyType.NEVER,Gtk.PolicyType.AUTOMATIC);scroll.set_child(widget)
        app.stack.add_titled(scroll,key,dict(SECTIONS)[key])
    def section(key,desc):
        box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=14)
        for side in ('top','bottom','start','end'):getattr(box,'set_margin_'+side)(20)
        title=Gtk.Label(label=dict(SECTIONS)[key],xalign=0,wrap=True);title.add_css_class('title-1');box.append(title)
        box.append(Gtk.Label(label=desc,xalign=0,wrap=True))
        page(key,box);return box
    def button(box,key,label,callback):
        btn=Gtk.Button(label=label,halign=Gtk.Align.START);btn.connect('clicked',callback);box.append(btn);app.section_buttons[key]=btn;return btn
    page('profiles',profile_page)
    # Register actual content hosts in sidebar order; lazily mount each tool on entry.
    for key in ('proxies','dns','updates','backups','archives'):
        host=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,hexpand=True,vexpand=True)
        app.panel_hosts[key]=host
        if key in ('backups','updates'):
            app.stack.add_titled(host,key,dict(SECTIONS)[key])
        else:page(key,host)
    box=section('diagnostics',tr('Локальное состояние всех профилей, контроллера и BPF. Для сетевого теста открой конкретный профиль.'))
    view=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
    view.get_buffer().set_text(tr('Нажми «Проверить состояние».'))
    def job(fn):
        if getattr(app,'diag_busy',False):return
        app.diag_busy=True;app.section_buttons['report'].set_sensitive(False)
        view.get_buffer().set_text(tr('Выполняется проверка…'))
        def done(value,error):
            app.diag_busy=False;app.section_buttons['report'].set_sensitive(True)
            view.get_buffer().set_text((tr('Ошибка: ')+error) if error else value);return GLib.SOURCE_REMOVE
        app.work(fn,done)
    button(box,'report',tr('Проверить состояние'),lambda *_:job(lambda:report(backend)))
    scroll=Gtk.ScrolledWindow(vexpand=True,min_content_height=300);scroll.set_child(view);box.append(scroll)
    app.diagnostic_view=view
    box=section('settings',tr('Обновление ярлыков и параметры главного окна. Системные настройки GNOME/Hyprland не изменяются.'))
    heading=Gtk.Label(label=tr('Оформление'),xalign=0);heading.add_css_class('title-2');box.append(heading)
    theme=Gtk.DropDown.new_from_strings(appearance.LABELS);theme.set_selected(appearance.THEMES.index(app.layout['theme']));box.append(theme);app.theme_selector=theme
    def change_theme(*_):
        index=theme.get_selected()
        if index>=len(appearance.THEMES):return
        app.layout['theme']=appearance.THEMES[index]
        try:appearance.apply(Gtk.Settings.get_default(),app.layout['theme']);remember();app.message.set_text(tr('Оформление сохранено.'))
        except (OSError,ValueError) as e:app.message.set_text(str(e))
    theme.connect('notify::selected',change_theme)
    language_heading=Gtk.Label(label=tr('Язык интерфейса'),xalign=0);language_heading.add_css_class('title-2');box.append(language_heading)
    language=Gtk.DropDown.new_from_strings([label for _,label in LANGUAGE_CHOICES]);language.set_selected([key for key,_ in LANGUAGE_CHOICES].index(load_choice()));box.append(language);app.language_selector=language
    box.append(Gtk.Label(label=tr('Выбор языка сохраняется автоматически. Языки Firefox и системные настройки не меняются.'),wrap=True,xalign=0))
    language_notice=Gtk.Label(wrap=True,xalign=0);language_notice.add_css_class('dim-label');box.append(language_notice);app.language_notice=language_notice
    saved_choice=load_choice();changing=False
    def show_language_notice():
        pending=resolve_language(saved_choice)!=LANGUAGE
        language_notice.set_text(tr('Язык сохранён. Закрой и заново открой менеджер.') if pending else '')
        language_notice.set_visible(pending)
    def change_language(*_):
        nonlocal saved_choice,changing
        index=language.get_selected()
        if changing or index>=len(LANGUAGE_CHOICES):return
        choice=LANGUAGE_CHOICES[index][0]
        if choice==saved_choice:return
        try:
            save_choice(choice)
        except (OSError,ValueError) as e:
            changing=True
            try:language.set_selected([key for key,_ in LANGUAGE_CHOICES].index(saved_choice))
            finally:changing=False
            app.message.set_text(str(e));return
        saved_choice=choice
        show_language_notice()
    show_language_notice()
    language.connect('notify::selected',change_language)
    heading=Gtk.Label(label=tr('Размер окна'),xalign=0);heading.add_css_class('title-2');box.append(heading)
    modes=Gtk.DropDown.new_from_strings([tr(x) for x in window_layout.LABELS]);modes.set_selected(window_layout.MODES.index(app.layout['window_mode']));box.append(modes);app.window_mode_selector=modes
    box.append(Gtk.Label(label=tr('Автоматический — компактное фиксированное окно. Свободный — ручное изменение размера. Развёрнутый — вся доступная область экрана.'),wrap=True,xalign=0))
    size_notice=Gtk.Label(wrap=True,xalign=0);size_notice.add_css_class('dim-label');box.append(size_notice);app.window_mode_notice=size_notice
    app.reset_window_dimensions=False
    updating_mode=False
    def show_size_notice():
        pending=(app.layout['window_mode']!=app.window_mode_at_start or app.reset_window_dimensions)
        size_notice.set_text(tr('Размер окна сохранён. Закрой и заново открой менеджер.') if pending else '')
        size_notice.set_visible(pending)
    def change_mode(*_):
        nonlocal updating_mode
        index=modes.get_selected()
        if updating_mode or index>=len(window_layout.MODES):return
        choice=window_layout.MODES[index]
        if choice==app.layout['window_mode']:return
        old=app.layout.copy();app.layout['window_mode']=choice
        try:persist()
        except (OSError,ValueError) as e:
            app.layout=old;updating_mode=True
            try:modes.set_selected(window_layout.MODES.index(old['window_mode']))
            finally:updating_mode=False
            app.message.set_text(str(e));return
        show_size_notice()
    modes.connect('notify::selected',change_mode);show_size_notice()
    button(box,'launchers',tr('Обновить ярлыки'),app.sync_launchers)
    def reset(*_):
        nonlocal updating_mode
        old=app.layout.copy();old_reset=app.reset_window_dimensions
        app.layout.update(width=DEFAULT['width'],height=DEFAULT['height'],window_mode='auto')
        app.reset_window_dimensions=True
        try:persist(page='profiles')
        except (OSError,ValueError) as e:
            app.layout=old;app.reset_window_dimensions=old_reset;app.message.set_text(str(e));return
        updating_mode=True
        try:modes.set_selected(0)
        finally:updating_mode=False
        show_size_notice();app.stack.set_visible_child_name('profiles');app.message.set_text(tr('Настройки окна сброшены. Перезапусти менеджер.'))
    button(box,'reset',tr('Сбросить расположение окна'),reset)
    heading=Gtk.Label(label=tr('Обновления'),xalign=0);heading.add_css_class('title-2');box.append(heading)
    try:
        path=str(backend.PROJECT/'app/updates')
        if path not in sys.path:sys.path.insert(0,path)
        updates=importlib.import_module('updates')
        auto=Gtk.CheckButton(label=tr('Проверять обновления при запуске'),active=updates.auto_enabled())
        def save_auto(widget):
            try:updates.set_auto(widget.get_active());app.message.set_text(tr('Настройки обновлений сохранены.'))
            except (OSError,ValueError) as e:app.message.set_text(str(e))
        auto.connect('toggled',save_auto);box.append(auto)
        box.append(Gtk.Label(label=tr('Установка только вручную. Sing-box: стабильные релизы, предыдущий бинарник сохраняется. Firefox: проверенная зашифрованная копия обязательна.'),wrap=True,xalign=0))
    except Exception as e:box.append(Gtk.Label(label=tr('Настройки обновлений недоступны: ')+str(e),wrap=True,xalign=0))
    box=section('about',tr('Локальные сведения о программе и установленных компонентах.'))
    build_about(app,box,backend,Gtk,GLib)
    # Status is always visible, independent of the current section.
    from gi.repository import Pango
    app.message.set_wrap(False);app.message.set_single_line_mode(True);app.message.set_ellipsize(Pango.EllipsizeMode.END);app.message.set_max_width_chars(65)
    app.message.connect('notify::label',lambda label,*_:label.set_tooltip_text(label.get_text() or None))
    app.message.set_margin_start(16);app.message.set_margin_end(16);app.message.set_margin_bottom(10);shell.append(app.message)
    app.window.set_child(shell)
    controller_notice(app)
    changing=False
    backup_update=False
    def persist(page=None):
        data=dict(app.layout,page=page or app.stack.get_visible_child_name())
        data=window_layout.record_manual_size(data,app.window,app.window_mode_at_start,app.reset_window_dimensions)
        save_layout(data);app.layout=normalize(data)
    def remember(*_):
        try:persist()
        except (OSError,ValueError) as e:app.message.set_text(tr('Не удалось сохранить вид окна: ')+str(e))
    def locked():
        return (getattr(app,'profile_check_busy',False) or getattr(app,'cloning',False) or panel_locked(app.active_panel) or app.archive_busy or app.dns_busy or getattr(app,'diag_busy',False)
                or any(w.get_visible() and w.get_transient_for()==app.window for w in Gtk.Window.list_toplevels()))
    app.section_locked=locked
    def leave():
        clear_secret(app.active_panel)
        if app.active_page in app.panel_hosts:
            host=app.panel_hosts[app.active_page]
            while host.get_first_child() is not None:host.remove(host.get_first_child())
        if app.active_page=='archives' and hasattr(app,'archive_reload'):del app.archive_reload
        if app.active_page=='dns' and hasattr(app,'dns_check'):del app.dns_check
        app.active_panel=None
    def request_backup_update():
        nonlocal backup_update
        if locked():return
        backup_update=True
        app.stack.set_visible_child_name('backups')
    def show(*_):
        nonlocal changing,backup_update
        if changing:return
        key=app.stack.get_visible_child_name()
        if key==app.active_page:return
        if locked() and app.active_page:
            changing=True
            try:app.stack.set_visible_child_name(app.active_page)
            finally:changing=False
            app.message.set_text(tr('Дождись завершения операции или закрой диалог.'));return
        leave();app.active_page=key;app.message.set_text('')
        if key in app.panel_hosts:
            host=app.panel_hosts[key]
            try:
                if key in PANEL_MODULES:
                    panel=make_panel(backend.PROJECT,key,update=backup_update and key=='backups')
                    if key=='updates':
                        panel.open_backup_update=request_backup_update
                        app.stack.get_page(host).set_needs_attention(False)
                    widget=panel.build_page(app.window);widget.set_vexpand(True);host.append(widget);app.active_panel=panel
                else:
                    box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12)
                    for side in ('top','bottom','start','end'):getattr(box,'set_margin_'+side)(16)
                    host.append(box)
                    if key=='dns':
                        heading=Gtk.Label(label=tr('Каталог DNS-over-HTTPS'),xalign=0);heading.add_css_class('title-1');box.append(heading)
                        app.build_dns(box)
                    else:build_archives(app,box,backend,Gtk)
            except Exception as e:
                host.append(Gtk.Label(label=tr('Не удалось открыть раздел: ')+str(e),wrap=True,xalign=0))
                app.message.set_text(tr('Ошибка загрузки раздела. Переключись и открой его повторно.'))
        if key=='about':app.about_load()
        backup_update=False
        remember()
    app.stack.connect('notify::visible-child-name',show)
    app.sidebar=appearance.sidebar(app,Gtk,SECTIONS);sidebar_host.append(app.sidebar)
    app.stack.set_visible_child_name('profiles' if app.navigation else app.layout['page'])
    show()
    def closing(*_):
        if locked():
            app.message.set_text(tr('Дождись завершения операции перед закрытием менеджера.'));return True
        clear_secret(app.active_panel);remember();return False
    app.window.connect('close-request',closing)
