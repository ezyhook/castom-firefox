"""Unprivileged proxy catalogue. No profile or daemon mutations."""
import contextlib
import functools
import fcntl
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from project_paths import ActivePaths, WIRE_PROFILES, WIRE_ARCHIVES

HERE = Path(__file__).resolve().parent
PATHS = ActivePaths(HERE.parent.parent)
ROOT = PATHS.directory('proxies')
KINDS = ('SOCKS5', 'HTTP', 'HTTPS')
ID = re.compile(r'[0-9a-f]{32}')
LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def clean(value, limit):
    return isinstance(value, str) and len(value) <= limit and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def endpoint(host):
    require(isinstance(host, str) and 0 < len(host) <= 253, 'Некорректный адрес прокси')
    try:
        return str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        pass
    # No URLs, credentials, IPv6 literals or ambiguous numeric hostnames.
    require(not re.fullmatch(r'[0-9.]+', host) and '.' in host and all(LABEL.fullmatch(s) for s in host.split('.')), 'Введите IPv4 или полное DNS-имя без схемы и порта')
    return host.lower()


def validate(name, kind, host, port, auth):
    require(clean(name, 80) and bool(name.strip()), 'Введите название (до 80 символов)')
    require(kind in KINDS, 'Неподдерживаемый протокол')
    require(type(port) is int and 1 <= port <= 65535, 'Некорректный порт')
    require(type(auth) is bool, 'Некорректный режим авторизации')
    return dict(name=name.strip(), kind=kind, host=endpoint(host), port=port, auth=auth)


def credentials(user, password, kind):
    require(clean(user, 255) and bool(user) and ':' not in user, 'Введите логин без двоеточия или управляющих символов')
    require(clean(password, 1024) and bool(password), 'Введите пароль без управляющих символов')
    if kind == 'SOCKS5':
        require(len(user.encode()) <= 255 and len(password.encode()) <= 255, 'SOCKS5: логин и пароль не более 255 байт')
    return {'user': user, 'password': password}


class Keyring:
    def __init__(self):
        import gi
        gi.require_version('Secret', '1')
        from gi.repository import Secret
        self.s = Secret
        self.schema = Secret.Schema.new('io.github.castomfirefox.Proxy', Secret.SchemaFlags.NONE,
                                        {'id': Secret.SchemaAttributeType.STRING})

    def put(self, key, value):
        try:
            ok = self.s.password_store_sync(self.schema, {'id': key}, self.s.COLLECTION_DEFAULT,
                                            'Castom Firefox proxy ' + key, json.dumps(value, ensure_ascii=False), None)
        except Exception:
            raise ValueError('Не удалось сохранить секрет в GNOME Keyring') from None
        require(ok, 'Хранилище не подтвердило запись секрета')

    def get(self, key):
        try:
            value = self.s.password_lookup_sync(self.schema, {'id': key}, None)
            result = json.loads(value) if value else None
        except Exception:
            raise ValueError('Не удалось прочитать секрет из GNOME Keyring') from None
        require(type(result) is dict and set(result) == {'user','password'}, 'Секрет не найден: укажите логин и пароль заново')
        return result

    def clear(self, key):
        try:
            self.s.password_clear_sync(self.schema, {'id': key}, None)
        except Exception:
            raise ValueError('Не удалось удалить старый секрет из GNOME Keyring') from None


def live_mutation(method):
    """Fence public live mutations, not internal offline snapshot operations."""
    @functools.wraps(method)
    def wrapped(self, *args, **kwargs):
        # Explicit alternate roots are used by offline snapshot validation.
        # Compare physical paths so an alias cannot bypass the live guard.
        if self.root.resolve() != ROOT.resolve():
            return method(self, *args, **kwargs)
        from update_guard import guard
        with guard(project=PATHS.project, expected_layout=PATHS.version):
            return method(self, *args, **kwargs)
    return wrapped


class CatalogueDurabilityError(ValueError):
    """Replacement may be visible, but its directory sync failed."""


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Catalogue:
    def __init__(self, root=ROOT, keyring=None):
        self.root = Path(root)
        self.keyring = keyring

    def keys(self):
        if self.keyring is None:
            self.keyring = Keyring()
        return self.keyring

    @contextlib.contextmanager
    def locked(self):
        self.root.mkdir(mode=0o700, exist_ok=True)
        info = self.root.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077, 'Небезопасные права каталога proxy-catalog (нужен 0700)')
        fd = os.open(self.root / 'catalog.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'rb+') as lock:
            info = os.fstat(lock.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o077, 'Небезопасный файл блокировки')
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def read(self):
        path = self.root / 'catalog.json'
        if not path.exists() and not path.is_symlink():
            return {}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r', encoding='utf-8') as f:
            info = os.fstat(f.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o077 and info.st_size <= 1024*1024, 'Небезопасный файл каталога')
            data = json.load(f)
        require(type(data) is dict and len(data) <= 200, 'Некорректный каталог')
        secret_ids = set()
        for ident, item in data.items():
            require(ID.fullmatch(ident) and type(item) is dict and set(item) == {'name','kind','host','port','auth','secret_id'}, 'Некорректная запись каталога')
            validate(*(item[k] for k in ('name','kind','host','port','auth')))
            require((item['auth'] and isinstance(item['secret_id'],str) and ID.fullmatch(item['secret_id'])) or (not item['auth'] and item['secret_id'] is None), 'Некорректная ссылка на секрет')
            if item['auth']:
                require(item['secret_id'] not in secret_ids,
                        'Одна ссылка Keyring используется несколькими прокси; исправьте каталог без удаления секретов')
                secret_ids.add(item['secret_id'])
        return data

    def write(self, data):
        fd, tmp = tempfile.mkstemp(prefix='.catalog-', dir=self.root)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write('\n'); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.root / 'catalog.json')
            try:
                # The catalogue must survive a crash before retiring the old
                # Keyring reference. File fsync alone does not persist rename.
                sync_directory(self.root)
            except OSError as exc:
                raise CatalogueDurabilityError(
                    'Каталог мог измениться, но запись на диск не подтверждена; '
                    'секреты сохранены, проверьте каталог перед повтором') from exc
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def list(self):
        with self.locked():
            return self.read()

    def assigned(self, ident):
        root = self.root.parent
        # A custom catalogue (backup extraction or tests) retains legacy wire paths.
        project = root.parent if root.name == 'data' and self.root.name == 'proxies' else root
        paths = ActivePaths(project)
        matches = []
        for key, folder in (('profiles', WIRE_PROFILES), ('archives', WIRE_ARCHIVES)):
            for path in paths.directory(key).glob('*/config.json'):
                try:
                    c = json.loads(path.read_text())
                except (OSError,ValueError) as e:
                    raise ValueError('Не удалось проверить ссылки на прокси') from e
                if c.get('proxy_id') == ident:
                    matches.append((folder,c['name']))
        return matches

    @live_mutation
    def save(self, ident, fields, user='', password=''):
        entry = validate(**fields)
        with self.locked():
            data = self.read()
            require(ident is None or ident in data, 'Запись больше не существует')
            old = data.get(ident)
            if old:
                from rpc import call
                for folder,name in self.assigned(ident):
                    if folder == WIRE_PROFILES:
                        call('idle',name=name)
            require(not any(k != ident and v['name'].casefold() == entry['name'].casefold() for k,v in data.items()), 'Название уже используется')
            require(old or len(data)<200, 'Достигнут лимит записей')
            ident = ident or uuid.uuid4().hex
            key = None
            fresh = False
            if entry['auth']:
                if user or password:
                    secret = credentials(user,password,entry['kind'])
                    key = uuid.uuid4().hex
                    self.keys().put(key, secret)
                    fresh = True
                else:
                    require(old and old['auth'] and all(old[k] == entry[k] for k in ('kind','host','port')), 'Для нового адреса/протокола введите логин и пароль заново')
                    key = old['secret_id']
                    secret = self.keys().get(key)
                    credentials(secret['user'],secret['password'],entry['kind'])
            entry['secret_id'] = key
            data[ident] = entry
            try:
                self.write(data)
            except CatalogueDurabilityError:
                # The new catalogue may already reference the new secret.
                # Preserve both references until publication is resolved.
                raise
            except Exception:
                if fresh:
                    self.keys().clear(key)
                raise
            warning = ''
            if old and old['secret_id'] and old['secret_id'] != key:
                try:
                    self.keys().clear(old['secret_id'])
                except ValueError:
                    warning = 'Запись сохранена, но старый секрет не удалён из Keyring: '+old['secret_id']
            return ident, warning

    @live_mutation
    def delete(self, ident):
        with self.locked():
            data = self.read()
            require(ident in data, 'Запись больше не существует')
            require(not self.assigned(ident), 'Прокси назначен профилю или архиву. Сначала измените назначение.')
            entry = data.pop(ident)
            self.write(data)
            if entry['secret_id']:
                try:
                    self.keys().clear(entry['secret_id'])
                except ValueError:
                    return 'Запись удалена, но секрет остался в Keyring: '+entry['secret_id']
            return ''

    @live_mutation
    def seed(self):
        """Initialize an empty catalogue; never invent workstation proxy entries."""
        with self.locked():
            self.read()
            if (self.root / 'catalog.json').exists():
                return
            self.write({})

    def test(self, ident):
        with self.locked():
            data = self.read()
            require(ident in data, 'Запись больше не существует')
            item = data[ident]
            secret = self.keys().get(item['secret_id']) if item['auth'] else None
        return check_proxy(item, secret)


def quote(value):
    require(clean(value,4096), 'Недопустимый параметр curl')
    return '"' + value.replace('\\','\\\\').replace('"','\\"') + '"'


def curl_config(item, secret, url):
    v = validate(*(item[k] for k in ('name','kind','host','port','auth')))
    scheme = {'SOCKS5':'socks5h','HTTP':'http','HTTPS':'https'}[v['kind']]
    options = [('proxy',f'{scheme}://{v["host"]}:{v["port"]}'),('noproxy',''),('url',url),('proto','=https'),('connect-timeout','6'),('max-time','15'),('max-filesize','256')]
    if v['auth']:
        require(secret is not None, 'Не найден секрет')
        c = credentials(secret['user'],secret['password'],v['kind'])
        options.append(('proxy-user',c['user']+':'+c['password']))
    lines = [f'{k} = {quote(value)}' for k,value in options]
    lines += ['silent','fail']
    if v['kind'] != 'SOCKS5':
        lines += ['proxytunnel']
    return '\n'.join(lines)+'\n'


def check_proxy(item, secret):
    result = []
    for label, url in [('IPv4','https://api.ipify.org'),('IPv6','https://api6.ipify.org')]:
        config = curl_config(item,secret,url)
        begin = time.monotonic()
        # No proxy env, curlrc, argv credentials, redirects or TLS verification bypass.
        try:
            p = subprocess.run(['/usr/bin/curl','-q','--config','-'], input=config, text=True,
                               env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=18, check=False)
        except subprocess.TimeoutExpired:
            result.append(f'{label}: timeout'); continue
        except OSError:
            raise ValueError('Не удалось запустить /usr/bin/curl') from None
        elapsed = (time.monotonic()-begin)*1000
        if p.returncode:
            result.append(f'{label}: ошибка curl {p.returncode} ({elapsed:.0f} мс)'); continue
        try:
            ip = ipaddress.ip_address(p.stdout.strip())
            require(ip.version == int(label[-1]), 'Неожиданная версия IP')
        except ValueError:
            result.append(f'{label}: некорректный ответ'); continue
        result.append(f'{label}: {ip} ({elapsed:.0f} мс)')
    return '\n'.join(result)
