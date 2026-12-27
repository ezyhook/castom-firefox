"""Pure form policy and backend dispatch for the GTK backup window."""

import sys as _cf_sys
from pathlib import Path as _CfPath
_cf_i18n_path = str(_CfPath(__file__).resolve().parent.parent / "ui")
if _cf_i18n_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_i18n_path)
from cf_i18n import tr
_cf_core_path = str(_CfPath(__file__).resolve().parent.parent / "core")
if _cf_core_path not in _cf_sys.path: _cf_sys.path.insert(0, _cf_core_path)
from project_paths import WIRE_PROFILES, WIRE_ARCHIVES, WIRE_PROXIES, WIRE_DNS
from pathlib import Path, PurePosixPath
from datetime import datetime
import os
import stat

MODES = {
    'create': (tr('Создать резервную копию'), tr('Выбери, что сохранить, укажи новый файл и придумай пароль. Все изолированные браузеры должны быть закрыты.')),
    'verify': (tr('Проверить резервную копию'), tr('Выбери существующий файл .cfbackup и введи его пароль. Проверка не изменяет данные.')),
    'extract': (tr('Распаковать в отдельный каталог'), tr('Укажи новый каталог на зашифрованном диске. Рабочие профили не меняются; распакованные файлы не зашифрованы архивом.')),
    'restore-profile': (tr('Восстановить профиль'), tr('Сначала прочитай копию, затем выбери профиль. Существующий профиль будет сохранён отдельно. Закрой все изолированные браузеры.')),
    'restore-archive': (tr('Восстановить архив профиля'), tr('Сначала прочитай копию, затем выбери архив. Он вернётся в раздел «Архивы», а не в список активных профилей.')),
    'restore-catalogues': (tr('Объединить каталоги прокси и DNS'), tr('Выбери копию и введи пароль. Целостность проверяется перед объединением. Новые записи будут добавлены; при конфликте операция отменяется. Пароли Keyring не восстанавливаются.')),
    'backup-update': (tr('Полная копия + обновление Firefox'), tr('Будут сохранены все наши профили и каталоги. Только после проверки копии начнётся обновление независимого Firefox Flatpak.')),
}
CREATE = {'create', 'backup-update'}
RESTORE = {'restore-profile', 'restore-archive', 'restore-catalogues'}
PREVIEW = {'restore-profile', 'restore-archive'}
CONFIRM = {'restore-profile', 'restore-archive', 'restore-catalogues', 'backup-update'}
OPTIONS = [('archives', tr('Архивированные профили')), ('catalogues', tr('Каталоги прокси и DNS')), ('settings', tr('Настройки менеджера')), ('code', tr('Исходники (для справки)')), ('downloads', tr('Скачанные файлы')), ('cache', tr('Исключить кеши'))]


def new_name(prefix, suffix=''):
    return prefix + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + suffix


def fingerprint(path):
    p = Path(path).expanduser().absolute()
    p = p.parent.resolve(strict=True) / p.name
    s = p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid():
        raise ValueError(tr('Выбери обычный файл архива, принадлежащий тебе (не ссылку).'))
    return (str(p), s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def contents(manifest):
    entries = manifest['entries']
    profiles, archives = set(), set()
    for key in entries:
        parts = PurePosixPath(key).parts
        if len(parts) >= 2:
            if parts[0] == WIRE_PROFILES: profiles.add(parts[1])
            elif parts[0] == WIRE_ARCHIVES: archives.add(parts[1])
    return {'profiles': sorted(profiles), 'archives': sorted(archives),
            'catalogues': any(k in entries for k in (WIRE_PROXIES+'/catalog.json', WIRE_DNS+'/catalog.json'))}


def report(manifest):
    c = contents(manifest); e = manifest['entries']
    total = sum(v.get('size', 0) for v in e.values())
    return '\n'.join([
        tr('Дата создания (UTC): ') + manifest['created'],
        tr('Исходный проект: ') + manifest['project'],
        tr('Файлов: {1} · {3} МиБ до сжатия').format('', f"{sum((v['type'] == 'file' for v in e.values()))}", '', f'{total / 1024 ** 2:.1f}', ''),
        tr('Профили: ') + (', '.join(c['profiles']) or tr('нет')),
        tr('Архивы: ') + (', '.join(c['archives']) or tr('нет')),
        tr('Разделы: ') + ', '.join(sorted({k.split('/')[0] for k in e})),
        tr('Пароли прокси Keyring: не включены'),
        'Firefox commit: ' + str((manifest.get('components') or {}).get('firefox', {}).get('commit', tr('не записан'))),
        *(['LibreWolf commit: '+str(manifest['components']['librewolf']['commit'])]
          if 'librewolf' in (manifest.get('components') or {}) else []),
    ])


def error_text(exc):
    s = str(exc)
    if isinstance(exc, FileNotFoundError): return tr('Файл или родительский каталог не найден. Проверь путь.')
    if isinstance(exc, PermissionError): return tr('Нет прав доступа к выбранному файлу или каталогу.\n') + s
    if 'Close all isolated browsers first' in s: return tr('Сначала закрой все изолированные браузеры.\n') + s
    if 'Destination already exists' in s: return tr('Файл или каталог уже существует. Выбери новый путь.')
    if 'wrong password' in s or 'not a gzip' in s or 'empty file' in s or 'truncated header' in s or 'invalid header' in s:
        return tr('Не удалось прочитать копию: проверь пароль и целостность файла.\n') + s
    if 'Different installation' in s: return tr('Копия создана в другой установке. Используй распаковку, перенос пока не поддерживается.')
    if 'Catalogue conflict' in s: return tr('Конфликт записей каталога. Изменения не внесены.\n') + s
    return s or type(exc).__name__


def validate(b, mode, form, preview=None, preview_only=False):
    """Return first blocking reason or empty string; never invokes mutating backend."""
    archive = form['archive']
    if not archive: return tr('Укажи путь к файлу резервной копии.')
    try:
        if mode in CREATE:
            p = b.safe_destination(archive)
            if not p.name.endswith('.cfbackup'): return tr('Имя нового файла должно заканчиваться на .cfbackup.')
        else: fingerprint(archive)
    except (OSError, ValueError) as e: return error_text(e)
    try: b.password_bytes(form['password'])
    except ValueError: return tr('Введи пароль: минимум 12 символов, максимум 512 байт UTF-8.')
    if mode in CREATE:
        if mode == 'create' and form.get('profile_error'): return form['profile_error']
        if mode == 'create' and not (form['names'] or any(form['options'].get(k) for k in ('archives','catalogues','settings','code'))):
            return tr('Выбери хотя бы один профиль или раздел данных.')
    if preview_only: return ''
    if mode == 'extract':
        if not form['dest']: return tr('Укажи новый каталог для распаковки.')
        try: b.safe_destination(form['dest'])
        except (OSError, ValueError) as e: return error_text(e)
    if mode in PREVIEW:
        try: fresh = preview is not None and preview[0] == fingerprint(archive)
        except (ValueError, OSError): fresh = False
        if not fresh: return tr('Сначала нажми «Прочитать содержимое».')
        manifest = preview[1]
        if manifest['project'] != str(b.PROJECT) or manifest['uid'] != os.getuid(): return tr('Копия из другой установки. Доступна только распаковка.')
        c = contents(manifest)
        choices = c['profiles' if mode == 'restore-profile' else 'archives']
        if not choices: return tr('В этой копии нет профилей для выбранной операции.')
        if form['target'] not in choices: return tr('Выбери профиль или архив из списка.')
        if form['confirm'] != form['target']: return tr('В поле «4. Подтверди выбранное имя» введи: ') + form['target']
    return ''


def execute(b, mode, f):
    a,p = f['archive'],f['password']
    if mode == 'create':
        result = b.create(a,p,selected=f['names'],**f['options']); return tr('Копия создана и проверена:\n')+a+'\n\n'+report(result), result
    if mode in ('verify','preview'):
        before=fingerprint(a); result=b.read_snapshot(a,p)
        if before != fingerprint(a): raise ValueError(tr('Файл изменился при проверке. Повтори проверку.'))
        return tr('Целостность проверена.\n\n')+report(result), (before,result)
    if mode == 'extract': return tr('Распаковано в:\n')+f['dest']+'\n\n'+report(b.extract(a,p,f['dest'])), None
    if mode == 'restore-profile': return b.restore_profile(a,p,f['target'],f['confirm']),None
    if mode == 'restore-archive': return b.restore_archive(a,p,f['target'],f['confirm']),None
    if mode == 'restore-catalogues': return b.restore_catalogues(a,p,'MERGE'),None
    if mode == 'backup-update': return tr('Проверенная копия: ')+a+'\n\n'+str(b.backup_then_update(a,p)),None
    raise ValueError('Unknown action')
