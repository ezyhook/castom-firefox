"""Application-only language choice; no change to process or system locale."""
import json
import os
import tempfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from project_paths import ActivePaths
from cf_messages import EN

LANGUAGE_CHOICES=(('system','System / Системный'),('ru','Русский'),('en','English'))
LANGUAGES={key for key,_ in LANGUAGE_CHOICES}

def state_path():
    return ActivePaths(Path(__file__).resolve().parent.parent.parent).setting('language.json')

def load_choice(path=None):
    p=Path(path) if path is not None else state_path()
    try:
        if p.is_symlink() or not p.is_file():return 'system'
        d=json.loads(p.read_text(encoding='utf-8'))
        key=d.get('language') if isinstance(d,dict) else None
        return key if isinstance(key,str) and key in LANGUAGES else 'system'
    except (OSError,ValueError):return 'system'

def resolve_language(choice,env=None):
    if choice in ('en','ru'):return choice
    env=os.environ if env is None else env
    # LC_ALL overrides LC_MESSAGES and LANG. LANGUAGE may supply a translation preference.
    loc=env.get('LC_ALL') or env.get('LC_MESSAGES') or env.get('LANG') or ''
    if loc in ('C','POSIX','C.UTF-8','C.utf8'):
        return 'en'
    preferred=(env.get('LANGUAGE') or loc).split(':')
    for value in preferred:
        lang=value.strip().lower().replace('-','_').split('.')[0].split('@')[0].split('_')[0]
        if lang in ('ru','en'):return lang
    return 'en'

def save_choice(choice,path=None):
    if not isinstance(choice,str) or choice not in LANGUAGES:raise ValueError('Invalid interface language')
    p=Path(path) if path is not None else state_path()
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if p.is_symlink():raise ValueError('Unsafe language preferences file')
    fd,tmp=tempfile.mkstemp(prefix='.language-',dir=p.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump({'language':choice},f);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:Path(tmp).unlink(missing_ok=True)

# A single immutable choice per GUI process keeps all pages consistent until restart.
LANGUAGE=resolve_language(load_choice())
def tr(message):
    return EN.get(message,message) if LANGUAGE=='en' else message
