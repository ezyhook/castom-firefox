"""Reusable DoH catalogue; profiles keep independent validated snapshots."""
import contextlib
import functools
import fcntl
import json
import os
import stat
import tempfile
from pathlib import Path
from project_paths import ActivePaths
from dns_settings import PRESETS, validate_dns

PATHS = ActivePaths(Path(__file__).resolve().parent.parent.parent)
ROOT = PATHS.directory('dns')


def name_check(name):
    if not isinstance(name,str) or not name.strip() or len(name)>80 or any(ord(c)<32 or ord(c)==127 for c in name):
        raise ValueError('Некорректное название DNS')
    return name.strip()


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


class Catalogue:
    def __init__(self,root=ROOT):
        self.root=Path(root)

    def read(self):
        path=self.root/'catalog.json'
        if not path.exists() and not path.is_symlink(): return {}
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'r',encoding='utf-8') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_size>65536:
                raise ValueError('Unsafe DNS catalogue file')
            value=json.load(f)
        if type(value) is not dict or len(value)>100: raise ValueError('Invalid DNS catalogue')
        for name,dns in value.items():
            if name_check(name)!=name or name.casefold() in {k.casefold() for k in PRESETS}: raise ValueError('Invalid custom DNS name')
            validate_dns(dns)
        if len({k.casefold() for k in value})!=len(value): raise ValueError('Duplicate DNS names')
        return value

    def list(self):
        return {**{k:dict(v) for k,v in PRESETS.items()},**self.read()}

    @contextlib.contextmanager
    def locked(self):
        self.root.mkdir(mode=0o700,exist_ok=True)
        st=self.root.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077: raise ValueError('Unsafe DNS catalogue directory')
        fd=os.open(self.root/'catalog.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077: raise ValueError('Unsafe DNS catalogue lock')
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def write(self,data):
        fd,tmp=tempfile.mkstemp(prefix='.dns-',dir=self.root)
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as f:
                json.dump(data,f,ensure_ascii=False,indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,self.root/'catalog.json')
        finally:
            if os.path.exists(tmp): os.unlink(tmp)

    @live_mutation
    def save(self,old,name,dns):
        name=name_check(name); dns=validate_dns(dns)
        with self.locked():
            data=self.read()
            if old is not None and old not in data: raise ValueError('DNS запись отсутствует или встроена')
            if name.casefold() in {k.casefold() for k in (*PRESETS,*(k for k in data if k!=old))}: raise ValueError('Название уже используется')
            if old is not None: del data[old]
            if len(data)>=100: raise ValueError('DNS catalogue limit')
            data[name]=dns; self.write(data)

    @live_mutation
    def delete(self,name):
        with self.locked():
            data=self.read()
            if name not in data: raise ValueError('Нельзя удалить встроенный DNS')
            del data[name]; self.write(data)
