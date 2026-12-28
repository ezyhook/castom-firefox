"""Read-only dashboard and profile-scoped, explicitly requested network checks."""
import ipaddress
from cf_i18n import tr
import manager_shell as shell
from browser_model import browser_from_config
import ui_resources

PARTS=('dns','relay-host','relay-netns','browser')
STATES={
    'closed':('Закрыт','media-playback-stop-symbolic','dim-label'),
    'starting':('Запускается','content-loading-symbolic','dim-label'),
    'stopping':('Отключение сети…','content-loading-symbolic','dim-label'),
    'active':('Активен','security-high-symbolic','success'),
    'offline':('Без сети','network-offline-symbolic','warning'),
    'unknown':('Требует внимания','dialog-warning-symbolic','warning'),
}

def mode_ok(status):
    if not isinstance(status,dict) or not isinstance(status.get('services'),dict):
        return False
    from network_mode import udp_mode
    try:
        udp=udp_mode(status)
    except ValueError:
        return False
    if udp!='off' and status.get('udp_verified_at_start') is not True:
        return False
    if status.get('network_mode','socks')=='tun':
        return (status['services'].get('tun')=='active' and type(status.get('tun_uid')) is int
                and status['tun_uid']>0 and status['tun_uid']!=status.get('gateway_uid'))
    return status.get('network_mode','socks')=='socks' and status['services'].get('tun','inactive')=='inactive'


def verified(status):
    return (isinstance(status,dict) and status.get('managed') is True
            and status.get('browser_present') is True
            and isinstance(status.get('services'),dict)
            and all(status['services'].get(k)=='active' for k in PARTS)
            and mode_ok(status) and shell.hooks_exact(status.get('bpf')))

def engine_matches(profile, status):
    if not isinstance(status,dict): return False
    try:
        expected=browser_from_config(profile).key
        if browser_from_config(status).key!=expected: return False
        return (expected=='firefox' and 'browser' not in status
                or status.get('browser_verified_at_start') is True)
    except ValueError:
        return False


def browser_started(status):
    return (isinstance(status,dict) and status.get('browser_present') is True
            and isinstance(status.get('services'),dict)
            and status['services'].get('browser')=='active')


def state(p,pending=None):
    if not p:return 'unknown'
    if pending:
        if pending[0]!='start':return 'stopping'
        if not verified(p.get('live')):return 'starting'
    s=p.get('live')
    if not isinstance(s,dict) or not isinstance(s.get('services'),dict):return 'unknown'
    services=s['services']
    if verified(s) and engine_matches(p,s) and p.get('network')=='active' and s.get('dns')==p.get('dns') and s.get('ip_mode')==p.get('ip_mode') and s.get('gateway')==p.get('gateway') and s.get('network_mode','socks')==p.get('network_mode','socks') and s.get('udp_mode','off')==p.get('udp_mode','off'):return 'active'
    if services.get('tun','inactive')=='inactive' and all(services.get(k)=='inactive' for k in PARTS) and s.get('browser_present') is False and s.get('managed') is False and not s.get('pids') and p.get('session')=='free':return 'closed'
    if s.get('browser_present') is True and services.get('browser')=='active' and all(services.get(k)=='inactive' for k in PARTS[:3]) and services.get('tun','inactive')=='inactive':return 'offline'
    return 'unknown'

def snapshot(backend, controller_error=''):
    profiles,errors=backend.snapshot(include_state=False)
    for p in profiles:
        # One authoritative status per profile, including the existing full BPF
        # check. Never infer idle from a failed RPC or a stale GUI snapshot.
        try:
            if controller_error:
                raise ValueError(controller_error)
            live=shell.read_json(backend,'status',p['name'])
            services=live['services']
            if not isinstance(services,dict) or any(not isinstance(services.get(k),str) for k in PARTS):
                raise ValueError('Incomplete service state')
            if type(live.get('browser_present')) is not bool or type(live.get('managed')) is not bool or not isinstance(live.get('pids'),list):
                raise ValueError('Incomplete session state')
            states=[services[k] for k in PARTS[:3]]
            session=backend.session_state(p['name'])
            if live['browser_present'] or services['browser'] not in ('inactive','failed'):
                session='unknown' if services['browser']=='unknown' else 'held'
            elif live['managed'] or live['pids']:
                session='held'
            network_states=states+[services.get('tun','unknown')] if live.get('network_mode')=='tun' else states
            if live.get('network_mode','socks')=='socks' and services.get('tun','inactive')!='inactive':
                network_states=states+['unknown']
            p.update(live=live,services=states,network=backend.network_state(network_states),session=session)
        except Exception as e:
            p.update(live=None,live_error=str(e),services=['unknown']*3,network='unknown',session='unknown')
    return profiles,errors


def manager_snapshot(backend):
    """Keep local profiles visible during controller outages; retry every refresh."""
    controller_error = shell.controller_error(backend)
    try:
        profiles, errors = snapshot(backend, controller_error)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        profiles, errors = [], [str(exc)]
    return controller_error, profiles, errors

def facts(p):
    s=p.get('live') or {}; safe=verified(s) and engine_matches(p,s)
    return [
        (tr('IP при запуске'),str(s.get('external_ip_at_start') or '—') if safe else '—'),
        ('BPF',tr('6/6 подтверждены') if safe else tr('Не подтверждены')),
        (tr('DNS в конфигурации'),shell.dns_label(p.get('dns'))),
        (tr('DNS активного шлюза'),shell.dns_label(s.get('dns')) if safe else '—'),
        (tr('IP-режим'),str(p.get('ip_mode','—'))+' · '+str(p.get('network_mode','socks')).upper()),
        (tr('IP-режим шлюза'),str(s.get('ip_mode','—')) if safe else '—'),
        ('UDP / HTTP/3',('UoT v2 · ' + ('H3 opt-in' if p.get('http3') is True else 'H3 off') + (' · IPv4 · verified at start' if safe and s.get('udp_mode')=='uot-v2'
                                      and s.get('udp_verified_at_start') is True else ''))
                if p.get('udp_mode')=='uot-v2' else 'Off · H3 off'),
        (tr('Прокси'),str(p.get('proxy_label',p.get('upstream','—')))),
        ('Gateway',f"127.0.0.1:{p.get('gateway','—')}"),
        (tr('Часовой пояс'),str(p.get('timezone','—'))),
        (tr('Локаль'),str(p.get('locale','—'))),
        (tr('Язык браузера'),str(p.get('language','—'))),
        ('NetNS',str(s.get('namespace') or '—') if safe else '—'),
    ]

def ip_results(result,mode):
    text=result.stdout.splitlines()
    current='—'
    # The existing probe prints a single IPv4 immediately after its gateway line.
    if len(text)>1 and text[0].startswith('GATEWAY='):
        try:current=str(ipaddress.IPv4Address(text[1].strip()))
        except ipaddress.AddressValueError:pass
    if mode=='ipv4' and result.returncode==0 and text.count('PASS: SOCKS rejected IPv6 destination')==2:
        ipv6=tr('Оба теста отклонены SOCKS')
    elif mode=='dual' and text.count('PASS: IPv6 available'):
        ipv6=tr('Доступен в тесте')
    else:ipv6=tr('Не подтверждён')
    return [(tr('Внешний IPv4 (тест)'),current),(tr('IPv6 (тест)'),ipv6)]

def network_check(backend,name):
    status=shell.read_json(backend,'status',name)
    if not verified(status):raise ValueError(tr('Запусти профиль с проверенным шлюзом.'))
    result=backend.run(['/usr/bin/bash',backend.HERE/'check-ip-mode.sh',name],timeout=85)
    lines=[('NetNS',str(status.get('namespace') or '—')),(tr('DNS активного шлюза'),shell.dns_label(status.get('dns'))),(tr('BPF перед проверкой'),tr('6/6 подтверждены')),
           (tr('Проверка IP'),tr('Завершена; см. отчёт') if not result.returncode else tr('Ошибка или неполный результат')),*ip_results(result,status.get('ip_mode'))]
    if status.get('network_mode')=='tun':
        lines.insert(0,(tr('Проверяемый транспорт'),'SOCKS gateway (TUN verified at start)'))
    raw=[result.stdout.strip(),result.stderr.strip()]
    try:
        raw.append(shell.configured_probe(backend,name));lines.append((tr('Доступность DoH'),tr('Подтверждена')))
    except Exception as exc:
        raw.append(str(exc));lines.append((tr('Доступность DoH'),tr('Не подтверждена')))
    return lines,'\n'.join(x for x in raw if x)

class Dashboard:
    def __init__(self,app,Gtk):
        self.app=app;self.Gtk=Gtk;self.rows={};self.syncing=False
        root=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=16)
        for side in ('top','bottom','start','end'):getattr(root,'set_margin_'+side)(18)
        self.root=root
        header=Gtk.Box(spacing=8);root.append(header)
        title=Gtk.Label(label=tr('Профили браузеров'),xalign=0,hexpand=True);title.add_css_class('title-1');header.append(title)
        refresh=Gtk.Button.new_from_icon_name('view-refresh-symbolic');refresh.set_tooltip_text(tr('Обновить'));refresh.connect('clicked',lambda *_:app.refresh());header.append(refresh)
        app.create_button=Gtk.Button(label=tr('Создать профиль'));app.create_button.add_css_class('suggested-action');app.create_button.connect('clicked',app.create_dialog);header.append(app.create_button)
        # Preserve the existing selection API for desktop actions and saved selection.
        # Only the list is visible; no hidden widget is added to the window.
        app.selector=Gtk.DropDown.new_from_strings([]);app.names=[];app.selector.connect('notify::selected',app.on_selection_changed)
        # The shell already provides one page-level vertical scroller.
        # No nested scrollers or height-for-width wrapping in these columns.
        from gi.repository import Pango
        self.Pango=Pango
        self.columns=Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL,spacing=18)
        root.append(self.columns)
        left=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=8,hexpand=False);left.set_size_request(205,-1);self.columns.append(left);self.left=left
        self.count=self.compact_label(22);self.count.add_css_class('dim-label');left.append(self.count)
        self.list=Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE);self.list.add_css_class('boxed-list');self.list.connect('row-selected',self.select)
        left.append(self.list)
        right=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12);right.set_size_request(350,-1);right.set_hexpand(True);self.columns.append(right);self.right=right
        heading=Gtk.Box(spacing=8);right.append(heading)
        self.title_icon=ui_resources.image(Gtk,ui_resources.PROFILE_ICON,ui_resources.HEADING_ICON_SIZE);heading.append(self.title_icon)
        self.title=self.compact_label(20);self.title.set_hexpand(True);self.title.add_css_class('title-1');heading.append(self.title)
        self.menu=Gtk.MenuButton(icon_name='view-more-symbolic');self.menu.set_tooltip_text(tr('Действия профиля'));heading.append(self.menu)
        menu=Gtk.Popover();mb=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=4)
        for side in ('top','bottom','start','end'):getattr(mb,'set_margin_'+side)(8)
        menu.set_child(mb);self.menu.set_popover(menu)
        self.state=self.compact_label(20);right.append(self.state)
        self.values=[]
        for offset in (0,4,8):
            grid=Gtk.Grid(column_homogeneous=True,column_spacing=8,row_spacing=8);right.append(grid)
            for i in range(4):
                cell=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=3);cell.add_css_class('card');cell.set_hexpand(True)
                for side in ('top','bottom','start','end'):getattr(cell,'set_margin_'+side)(2)
                key=self.compact_label(16);key.add_css_class('dim-label');val=self.compact_label(16,selectable=True);val.add_css_class('heading');cell.append(key);cell.append(val);self.values.append((key,val));grid.attach(cell,i%2,i//2,1,1)
        self.note=self.compact_label(32);self.note.add_css_class('dim-label');right.append(self.note)
        app.buttons={}
        def button(action,label,where,callback=None):
            btn=Gtk.Button(label=tr(label),hexpand=True);btn.connect('clicked',callback or (lambda *_:app.action(action)));where.append(btn);app.buttons[action]=btn;return btn
        self.start=button('start','Запустить Firefox',right);self.start.add_css_class('suggested-action')
        self.stop=button('stop','Отключить сеть',right)
        quick=Gtk.Box(spacing=6,homogeneous=True);right.append(quick)
        button('edit','Редактировать',quick);button('downloads','Открыть Downloads',quick)
        quick2=Gtk.Box(spacing=6,homogeneous=True);right.append(quick2)
        button('status','Проверить сеть',quick2,lambda *_:self.check());button('journal','Журнал профиля',quick2)
        for act,label in [('clone','Клонировать профиль'),('archive','В архив'),('delete','Удалить профиль')]:
            def selected(*_,act=act):menu.popdown();app.action(act)
            btn=button(act,label,mb,selected)
            if act=='delete':btn.add_css_class('destructive-action')
        # Existing error/status labels retain their update paths, but do not compete with the dashboard.
        app.detail=Gtk.Label();app.state=Gtk.Label()
        app.message=Gtk.Label(xalign=0,wrap=True,selectable=True)
        app.errors=Gtk.Label(xalign=0,wrap=True,selectable=True)
        self.errors_exp=Gtk.Expander(label=tr('Ошибки чтения профилей:'));self.errors_exp.set_child(app.errors);root.append(self.errors_exp)

    def compact_label(self,chars,selectable=False):
        # Equal width/min-natural character requests, bounded single-line text.
        # Full values remain selectable and available as plain-text tooltips.
        return self.Gtk.Label(xalign=0,wrap=False,single_line_mode=True,
                              ellipsize=self.Pango.EllipsizeMode.END,
                              width_chars=chars,max_width_chars=chars,selectable=selectable)

    @staticmethod
    def display(label,text):
        text=str(text);label.set_text(text);label.set_tooltip_text(text or None)

    def select(self,_list,row):
        if self.syncing or row is None:return
        name=row.profile_name
        if name in self.app.names:self.app.selector.set_selected(self.app.names.index(name))

    def render(self):
        a=self.app;G=self.Gtk;self.syncing=True
        try:
            if list(self.rows)!=a.names:
                for row,*_ in self.rows.values():self.list.remove(row)
                self.rows={}
                for name in a.names:
                    row=G.ListBoxRow();row.profile_name=name;line=G.Box(spacing=8)
                    for side in ('top','bottom','start','end'):getattr(line,'set_margin_'+side)(8)
                    browser_image=ui_resources.image(G,ui_resources.browser_icon(a.profiles[name]),ui_resources.ROW_ICON_SIZE)
                    line.append(browser_image)
                    labels=G.Box(orientation=G.Orientation.VERTICAL,spacing=2,hexpand=True)
                    name_label=G.Label(xalign=0,wrap=True);labels.append(name_label)
                    status=G.Label(xalign=0,wrap=True);labels.append(status);line.append(labels)
                    image=G.Image();line.append(image);row.set_child(line);self.list.append(row)
                    self.rows[name]=(row,status,image,browser_image,name_label)
            active=0
            for name,(row,label,image,browser_image,name_label) in self.rows.items():
                profile=a.profiles[name]
                ui_resources.set_image(browser_image,ui_resources.browser_icon(profile),ui_resources.ROW_ICON_SIZE)
                self.display(name_label,name+' · '+browser_from_config(profile).title)
                code=state(a.profiles.get(name),a.pending.get(name));active+=code=='active';text,icon,css=STATES[code];self.display(label,tr(text));image.set_from_icon_name(icon)
                for c in ('success','warning','dim-label'):label.remove_css_class(c);image.remove_css_class(c)
                label.add_css_class(css);image.add_css_class(css)
            self.display(self.count,tr('Профилей: {count} · активных: {active}').format(count=len(a.profiles),active=active))
            p=a.selected();name=a.selected_name()
            if name in self.rows:self.list.select_row(self.rows[name][0])
            self.title_icon.set_visible(bool(p))
            if p: ui_resources.set_image(self.title_icon,ui_resources.browser_icon(p),ui_resources.HEADING_ICON_SIZE)
            self.display(self.title,(name+' · '+browser_from_config(p).title) if p else tr('Нет доступных профилей'))
            self.menu.set_sensitive(bool(p) and not a.cloning)
            code=state(p,a.pending.get(name)) if p else 'unknown';self.display(self.state,tr(STATES[code][0]) if p else tr('Создай профиль или обнови список.'))
            for c in ('success','warning','dim-label'):self.state.remove_css_class(c)
            self.state.add_css_class(STATES[code][2])
            data=facts(p) if p else [('', '')]*len(self.values)
            for i,(key,val) in enumerate(self.values):
                label,value=data[i];self.display(key,label);self.display(val,value);key.get_parent().set_visible(bool(p))
            self.display(self.note,str(p.get('live_error','')) if p and p.get('live_error') else tr('IP при запуске не является новым сетевым тестом.') if p else '')
            self.start.set_label(tr('Запустить браузер')+' · '+browser_from_config(p).title if p else tr('Запустить браузер'))
            self.start.set_visible(code in ('closed','starting') or not p or (p and p.get('network')=='inactive'))
            self.stop.set_visible(bool(p) and p.get('network')!='inactive')
            if code!='closed':self.start.set_sensitive(False)
            if not p or not verified(p.get('live')) or not engine_matches(p,p.get('live')) or getattr(a,'profile_check_busy',False):
                a.buttons['status'].set_sensitive(False);a.buttons['status'].set_tooltip_text(tr('Запусти профиль с проверенным шлюзом.'))
            else:a.buttons['status'].set_tooltip_text(tr('Проверка IP и DoH через защищённый шлюз.'))
            idle=bool(p) and not a.cloning and not a.creating and not a.pending and all(x.get('session')=='free' and x.get('network')=='inactive' for x in a.profiles.values())
            self.errors_exp.set_visible(bool(a.errors.get_text()))
        finally:self.syncing=False

    def check(self):
        a=self.app;name=a.selected_name()
        if not name or not a.buttons['status'].get_sensitive() or getattr(a,'profile_check_busy',False):return
        from gi.repository import GLib
        import backend
        a.profile_check_busy=True;a.render();a.message.set_text(tr('Выполняется проверка…'))
        def done(value,error):
            a.profile_check_busy=False;a.render();a.message.set_text(str(error) if error else tr('Готово'))
            if not error:
                lines,raw=value
                # The report clearly separates verified hook state and external tests.
                self.show_report(name,lines,raw)
            return GLib.SOURCE_REMOVE
        a.work(lambda:network_check(backend,name),done)

    def show_report(self,name,lines,raw):
        G=self.Gtk;window,box=self.app.modal(tr('Проверка сети')+' — '+name)
        window.set_default_size(700,460)
        for k,v in lines:
            row=G.Box(spacing=10);row.append(G.Label(label=k,xalign=0,wrap=True,hexpand=True));row.append(G.Label(label=v,xalign=1,wrap=True));box.append(row)
        box.append(G.Label(label=tr('Примечание: совпадение настроек и BPF-hook не является проверкой утечек DNS.'),wrap=True,xalign=0))
        exp=G.Expander(label=tr('Технический отчёт'));view=G.TextView(editable=False,monospace=True,wrap_mode=G.WrapMode.WORD_CHAR);view.get_buffer().set_text(raw);scroll=G.ScrolledWindow(min_content_height=180,vexpand=True);scroll.set_child(view);exp.set_child(scroll);box.append(exp)
        close=G.Button(label=tr('Закрыть'));close.connect('clicked',lambda *_:window.close());box.append(close);window.present()
