"""Component-specific update workflow with legacy and protected runtime administration."""

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
import datetime, hashlib, ipaddress, json, os, re, shutil, subprocess, sys, uuid
from pathlib import Path
import updates as u
from project_paths import ActivePaths
from update_guard import guard

from browser_model import BROWSERS, browser_spec

COMPONENTS=('firefox','librewolf','singbox','flatpak')

def version(text):
    m=re.search(r'^\s*Version:\s*(.+)$',text,re.M)
    return m.group(1).strip() if m else tr('не указана')

def previous_firefox(f, browser='firefox'):
    try:
        old=u.read_browser_rollback(browser,f)
        if isinstance(old,dict) and old.get('installation')=='castom-firefox-private' and old['ref']==f['ref'] and old['origin']==f['origin'] and u.HEX.fullmatch(old['commit']):
            return old['commit']
    except (OSError,ValueError,TypeError,KeyError):pass
    return None

def remote_commit(origin,ref):
    digest=u.command('/usr/bin/flatpak','remote-info','--user','--show-commit',origin,ref,timeout=90)
    u.need(u.HEX.fullmatch(digest),tr('Некорректный удалённый commit'))
    return digest

def newer(current,available):
    return bool(u.VERSION.fullmatch(current) and u.VERSION.fullmatch(available) and tuple(map(int,available.split('.')))>tuple(map(int,current.split('.'))))

def component_info(kind,online=False):
    u.need(kind in COMPONENTS,tr('Неизвестный компонент'))
    if kind in BROWSERS:
        if kind=='librewolf' and kind not in u.installed_browsers():
            return dict(rows={'Установленная версия':tr('не установлен')},
                        update=False,rollback=False,checked=False,ready=False)
        f=u.browser_info(kind); prev=previous_firefox(f,kind)
        installed=version(u.command('/usr/bin/flatpak','info','--user',f['ref']))
        rows={'Установленная версия':installed,'Commit':f['commit'],'Runtime':f['runtime'],'Предыдущий commit':prev or tr('нет')}
        d=dict(rows=rows,update=False,rollback=bool(prev and prev!=f['commit']),checked=online)
        if online:
            remote=remote_commit(f['origin'],f['ref']);rows['Доступный commit']=remote
            # Display a version if Flathub exposes it, but commit remains authoritative.
            try:rows['Доступная версия']=version(u.command('/usr/bin/flatpak','remote-info','--user',f['origin'],f['ref'],timeout=90))
            except Exception:rows['Доступная версия']=tr('не указана')
            d['update']=remote!=f['commit']
        return d
    if kind=='singbox':
        active,previous,_,_=u.singbox_paths()
        try:u.require_update_controller();ready=True
        except (OSError,ValueError):ready=False
        current=u.sb_version(active) if ready else tr('не установлен')
        old=u.sb_version(previous) if ready and previous.is_file() else None
        rows={'Установленная версия':current,'Резервная версия':old or tr('нет'),'Путь':str(active) if ready else '—','Канал':'Stable · Linux amd64'}
        d=dict(rows=rows,update=False,rollback=bool(old),checked=online,ready=ready)
        if ActivePaths(u.PROJECT).version==2:
            from proxies import Catalogue
            d['proxy_configured']=bool(Catalogue().read())
        if online and ready:
            a=u.latest();rows['Доступная версия']=a['version'];d['update']=newer(current,a['version']);d['target']=a['version']
        return d
    refs=u.runtime_refs()
    u.need(refs,'No private browser runtimes')
    rows={}; available=False
    for ref in refs:
        origin=u.command('/usr/bin/flatpak','info','--user','--show-origin',ref)
        u.need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*',origin),tr('Некорректный remote'))
        commit=u.command('/usr/bin/flatpak','info','--user','--show-commit',ref)
        u.need(u.HEX.fullmatch(commit),tr('Некорректный runtime commit'))
        rows[ref]=commit+' · '+origin
        if online:
            remote=remote_commit(origin,ref)
            rows[ref+' (remote)']=remote
            available=available or remote!=commit
    d=dict(rows=rows,update=available,rollback=False,checked=online)
    return d

def check(kind,online=False):
    with u.operation():return component_info(kind,online)

def profiles():
    from backend import valid_name
    return sorted(p.parent.name for p in ActivePaths(u.PROJECT).directory('profiles').glob('*/config.json') if valid_name(p.parent.name))

def backup_path(browser='firefox'):
    return ActivePaths(u.PROJECT).directory('backups')/('before-'+browser_spec(browser).key+'-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]+'.cfbackup')

def backup_update(path,password,browser='firefox'):
    sys.path.insert(0,str(u.PROJECT/'app/storage'))
    import backup
    backup.password_bytes(password)
    result=backup.backup_then_update(path,password,browser)
    return tr('Проверенная резервная копия: ')+str(path)+"\n"+str(result)

def terminal_prefix():
    # Only explicit terminal implementations whose child lifetime can be awaited.
    for exe,flags in (('/usr/bin/gnome-terminal',['--wait','--']),('/usr/bin/alacritty',['-e']),('/usr/bin/xterm',['-e'])):
        if os.access(exe,os.X_OK):return [exe,*flags]
    return None

def terminal_args(args):
    prefix=terminal_prefix()
    if prefix is None:
        raise ValueError(tr('Нужен gnome-terminal, alacritty или xterm для системной авторизации / подтверждения Flatpak.'))
    return [*prefix,*map(str,args)]

def terminal(args):
    # No shell interpolation, no password in argv or environment. Native sudo prompt.
    r=subprocess.run(terminal_args(args),cwd=u.PROJECT,check=False)
    u.need(r.returncode==0,tr('Операция в терминале отменена или завершилась ошибкой'))

def admin(action,*args):
    u.require_update_controller();_,_,_,helper=u.singbox_paths()
    runtime = ActivePaths(u.PROJECT).version==2
    u.need(action in ('stage','activate','rollback') or runtime and action=='activate-uot',tr('Неизвестная административная операция'))
    if action=='stage' or action in ('activate','activate-uot') and runtime:u.need(len(args)==1 and u.HEX.fullmatch(args[0]),tr('Некорректная SHA256'))
    else:u.need(not args,tr('Лишние аргументы'))
    if ActivePaths(u.PROJECT).version==2:
        u.need(helper=='/var/cache/castom-firefoxd/trusted/controller/admin.py','Unexpected protected helper')
        u.need(os.access('/usr/bin/pkexec',os.X_OK),'Polkit (pkexec) is required')
        result=subprocess.run(['/usr/bin/pkexec','--disable-internal-agent',helper,action,*args],
                              cwd='/',stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=300)
        u.need(result.returncode==0,'Authorization or administration failed: '+(result.stderr.strip()[-2000:] or str(result.returncode)))
        return
    terminal(['/usr/bin/sudo','/usr/bin/python3','-I','-B',helper,action,*args])

def digest(path):
    u.need(path.is_file() and not path.is_symlink(),tr('Отсутствует ожидаемый бинарник: ')+str(path))
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def trial_confirmed(result, layout, *, uot=False):
    # The protected runtime tests both paths. Only the legacy helper tests the gateway alone.
    prefix = {1: 'PASS: protected candidate gateway; all six BPF filters; EXTERNAL_IP=',
              2: 'PASS: protected candidate SOCKS and TUN; all required BPF filters; EXTERNAL_IP='}.get(layout)
    if uot:
        prefix = u.UOT_TRIAL_PREFIX if layout==2 else None
    if not prefix or not isinstance(result, str) or not result.startswith(prefix):
        return False
    try:
        ipaddress.IPv4Address(result[len(prefix):].partition('\n')[0])
    except ValueError:
        return False
    return True


def singbox_update(name,target,progress=lambda _:None):
    if ActivePaths(u.PROJECT).version==2:
        u.need(name is None,'Automatic test does not accept a profile')
        from proxies import Catalogue
        u.need(Catalogue().read(),tr('Сначала добавь прокси для защищённого теста обновления.'))
    else:
        u.need(name in profiles(),tr('Выбери профиль для защищённого теста'))
    with u.operation(),guard(exclusive=True):
        u.all_idle();u.require_update_controller();active,previous,candidate,_=u.singbox_paths()
        layout=ActivePaths(u.PROJECT)
        u.need(newer(u.sb_version(active),target),tr('Новой стабильной версии нет'))
        progress(tr('Загрузка и проверка конфигураций…'));log=u.prepare()
        meta=json.loads((u.stage_dir()/'manifest.json').read_text());sha=meta['binary_sha256']
        u.need(meta['version']==target and u.HEX.fullmatch(sha),tr('Релиз изменился. Проверь обновления повторно.'))
        staged=layout.directory('bin')/sha if layout.version==2 else u.stage_dir()/'sing-box'
        u.need(digest(staged)==sha,tr('Кандидат изменён'))
        original=digest(active)
        progress(tr('Авторизация: установка кандидата…'));admin('stage',sha)
        u.need(digest(candidate)==sha,tr('Регистрация кандидата не подтверждена'))
        progress(tr('Защищённый сетевой тест…'));tested=u.trial(name)
        uot=layout.version==2 and bool(u.udp_trial_proxies())
        u.need(trial_confirmed(tested,layout.version,uot=uot),tr('Защищённый тест не подтверждён'))
        u.need(digest(candidate)==sha and digest(active)==original,tr('Бинарник изменился во время теста'))
        progress(tr('Авторизация: активация кандидата…'))
        admin('activate-uot' if uot else 'activate',*([sha] if layout.version==2 else []))
        u.need(digest(active)==sha and digest(previous)==original and not candidate.exists(),tr('Активация не подтверждена; проверь состояние'))
        return log.split('\nRun explicitly:')[0]+'\n'+tested.split('\nTo activate:')[0]+tr('\nPASS: новая версия активирована, предыдущая сохранена.')

def singbox_rollback():
    with u.operation(),guard(exclusive=True):
        u.all_idle();u.require_update_controller();active,previous,_,_=u.singbox_paths()
        current,old=digest(active),digest(previous)
        admin('rollback')
        u.need(digest(active)==old and digest(previous)==current,tr('Откат не подтверждён'))
        return tr('PASS: предыдущий sing-box восстановлен.')

def flatpak_action(action,browser='firefox'):
    with u.operation(),guard(exclusive=True):
        if action=='cleanup':
            u.all_idle(flatpak=True,all_apps=True)
            # Native Flatpak transaction displays proposed removals and prompts before deleting.
            before=u.installed_browsers()
            for key in before: u.browser_info(key)
            terminal(u.flatpak_args('uninstall','--user','--unused'))
            u.need(u.installed_browsers()==before,'Installed browser set changed during cleanup')
            for key in before: u.browser_info(key)
            return tr('Диалог очистки Flatpak завершён. Проверь список компонентов; операция могла быть отменена.')
        u.need(action in ('runtime','rollback'),tr('Неизвестная операция Flatpak'))
        return u.flatpak_update(action,browser=browser)

def runtimes():
    with u.operation():return u.command('/usr/bin/flatpak','list','--user','--runtime','--columns=application,arch,branch,version,size')

def allowed(kind,data,profile=None):
    if not data:return False,False,tr('Сначала получи состояние компонента.')
    ok=bool(data.get('checked') and data.get('update'))
    reason=tr('Обновление доступно.') if ok else tr('Обновления не требуются.') if data.get('checked') else tr('Проверь наличие обновлений.')
    if kind=='librewolf' and data.get('ready') is False:
        return False,False,tr('LibreWolf требует отдельной установки в Private Flatpak.')
    if kind=='singbox' and not data.get('ready'):ok=False;reason=tr('Нужны выделенный sing-box и доступный системный контроллер.')
    elif kind=='singbox' and ok and ActivePaths(u.PROJECT).version==1 and not profile:ok=False;reason=tr('Выбери профиль для защищённого теста.')
    elif kind=='singbox' and ok and data.get('proxy_configured') is False:ok=False;reason=tr('Сначала добавь прокси для защищённого теста обновления.')
    return ok,bool(data.get('rollback')),reason
