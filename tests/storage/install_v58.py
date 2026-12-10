#!/usr/bin/env python3
"""Install the v5.8 user integration only; refuse unknown locally modified files."""
import hashlib,os,shutil,stat,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent

def transform_manager(old):
    marker=b'        header.append(updates_button)\n'
    insert='''        backup_button = Gtk.Button(label="Копии")
        backup_button.connect("clicked", lambda *_: subprocess.Popen(["/usr/bin/python3",str(b.PROJECT/"v5.8/backup_window.py")],cwd=b.PROJECT))
        header.append(backup_button)
'''.encode()
    if old.count(marker)!=1: raise ValueError('Unexpected manager hook')
    return old.replace(marker,marker+insert).replace(b'Castom Firefox Manager v5.7',b'Castom Firefox Manager v5.8').replace('Профили Firefox · v5.7'.encode(),'Профили Firefox · v5.8'.encode())

def transform_updates(old):
    a=b"        else:\n            from update_guard import guard\n"
    if old.count(a)!=1: raise ValueError('Unexpected update hook')
    return old.replace(a,b"        elif a.action=='firefox':\n            raise ValueError('Use v5.8/backup.py backup-update ARCHIVE.cfbackup to create a verified backup before updating Firefox')\n"+a)

def transform_window(old):
    a=b"        if action=='admin':\n"
    if old.count(a)!=1: raise ValueError('Unexpected update window hook')
    b=b"        if action=='firefox':\n            subprocess.Popen([sys.executable,str(u.PROJECT/'v5.8/backup_window.py'),'--update'],cwd=u.PROJECT); return\n"
    return old.replace(a,b+a).replace('Обновить Firefox'.encode(),'Резервная копия + обновление Firefox'.encode())

# Patched digests are computed from the actual v5.7 release, not learned from user's files.
FILES=[('v5.6/manager.py','6a4ea88acbe1be302563aeb39cdd046c5f5381ef96855e5341874f9c4786464d',transform_manager,'a8cb5f1d472f908131b8fdb284723afb3e9977c3d52083ccd6ce96f186a8f857'),('v5.7/updates.py','561764e9777e875f3f9a93297c1144ec53481406c1d8e336bba8911d47f4e1d0',transform_updates,'736ac07cadc4892bf22722a3b6426867d0140c9c1068a96f398a8151611155b4'),('v5.7/update_window.py','ab9f4292d60ed5389db00466a52174a9766d382634aa94b165720ed84234a645',transform_window,'a0f5ca54aa03c42c50adc5224a9edfd751b2027bb85578d8f4640c3ee04ae17c')]
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or p.resolve()!=p: raise ValueError('Unsafe file '+str(p))
    return p.read_bytes()
def replace(p,data,mode):
    fd,temp=tempfile.mkstemp(prefix='.cf58-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(temp,p)
    finally:Path(temp).unlink(missing_ok=True)
def patch(project=PROJECT):
    changes=[]
    for rel,expected,fn,newhash in FILES:
        p=project/rel;data=read(p)
        if sha(data)==newhash:continue
        if sha(data)!=expected:raise ValueError('Unknown local modification: '+str(p))
        new=fn(data)
        if sha(new)!=newhash:raise ValueError('Unexpected patch hash')
        compile(new,str(p),'exec');changes.append((p,data,new,p.stat().st_mode&0o777))
    if not changes:print('PASS: v5.8 already installed');return
    root=project/'backups';root.mkdir(mode=0o700,exist_ok=True)
    if root.resolve()!=root or root.stat().st_uid!=os.getuid():raise ValueError('Unsafe backups directory')
    backup=Path(tempfile.mkdtemp(prefix='v58-ui-',dir=root));done=[]
    for p,old,new,mode in changes:shutil.copy2(p,backup/p.name)
    try:
        for p,old,new,mode in changes:replace(p,new,mode);done.append((p,old,mode))
    except BaseException:
        for p,old,mode in reversed(done):replace(p,old,mode)
        raise
    print('BACKUP:',backup);print('PASS: v5.8 backup menu installed')
if __name__=='__main__':
    if os.getuid()==0:raise SystemExit('Run as normal user')
    try:patch()
    except (OSError,ValueError) as e:raise SystemExit('ERROR: '+str(e))
