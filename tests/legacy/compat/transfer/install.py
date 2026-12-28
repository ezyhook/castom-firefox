#!/usr/bin/env python3
"""Install the transfer menu and include v5.9 sources in future full backups."""
import hashlib,os,stat,tempfile,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent
EXPECTED='a8cb5f1d472f908131b8fdb284723afb3e9977c3d52083ccd6ce96f186a8f857'
MARKER=b'        header.append(backup_button)\n'
INSERT='''        transfer_button = Gtk.Button(label="Перенос")
        transfer_button.connect("clicked", lambda *_: subprocess.Popen(["/usr/bin/python3",str(b.PROJECT/"v5.9/transfer_window.py")],cwd=b.PROJECT))
        header.append(transfer_button)
'''.encode()
OLD_SOURCE=b"SOURCE=('v5.5','v5.6','v5.7','v5.8','bpf')"
NEW_SOURCE=b"SOURCE=('v5.5','v5.6','v5.7','v5.8','v5.9','bpf')"
def sha(data):return hashlib.sha256(data).hexdigest()
def transform(old):
    if old.count(MARKER)!=1:raise ValueError('Unexpected manager hook')
    return old.replace(MARKER,MARKER+INSERT).replace(b'Castom Firefox Manager v5.8',b'Castom Firefox Manager v5.9').replace('Профили Firefox · v5.8'.encode(),'Профили Firefox · v5.9'.encode())
def transform_backup(old):
    if old.count(OLD_SOURCE)!=1:raise ValueError('Unexpected backup source list')
    return old.replace(OLD_SOURCE,NEW_SOURCE)
NEW='5ed0244ff14e6f5ec02f2ef6c558beeedfb86c84ca2b080b2b562cd241d28255'
BACKUP_OLD='960d65e0627dbfb6cae51d36f3d2197abab48a0dffd8e3ee4aa8c9d9cdf9724e'
BACKUP_NEW='fbab5b0f931bbdc75cb40d62852ab4d274d415f6e136cda299aab1df5364c8d1'
FILES=[('v5.6/manager.py',EXPECTED,NEW,transform),('v5.8/backup.py',BACKUP_OLD,BACKUP_NEW,transform_backup)]
def atomic(p,data,mode):
    fd,tmp=tempfile.mkstemp(prefix='.cf59-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:Path(tmp).unlink(missing_ok=True)
def install(project=PROJECT):
    changes=[]
    for rel,expected,newhash,fn in FILES:
        p=project/rel;s=p.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or p.resolve()!=p:raise ValueError('Unsafe file: '+str(p))
        old=p.read_bytes()
        if sha(old)==newhash:continue
        if sha(old)!=expected:raise ValueError('Unknown local version; not modified: '+str(p))
        new=fn(old)
        if sha(new)!=newhash:raise ValueError('Patch hash mismatch')
        compile(new,str(p),'exec');changes.append((p,old,new,stat.S_IMODE(s.st_mode)))
    if not changes:print('PASS: v5.9 already installed');return
    root=project/'backups';root.mkdir(mode=0o700,exist_ok=True)
    if root.resolve()!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:raise ValueError('Unsafe backups directory (0700 required)')
    backup=Path(tempfile.mkdtemp(prefix='v59-ui-',dir=root));done=[]
    for p,old,new,mode in changes:atomic(backup/p.name,old,mode)
    try:
        for p,old,new,mode in changes:
            if p.is_symlink() or p.read_bytes()!=old:raise ValueError('Source changed during installation: '+str(p))
            atomic(p,new,mode);done.append((p,old,mode))
    except BaseException:
        for p,old,mode in reversed(done):atomic(p,old,mode)
        raise
    print('BACKUP:',backup);print('PASS: v5.9 transfer menu installed')
if __name__=='__main__':
    os.umask(0o077)
    if os.getuid()==0:raise SystemExit('Run as normal user')
    try:install()
    except (OSError,ValueError) as e:raise SystemExit('ERROR: '+str(e))
