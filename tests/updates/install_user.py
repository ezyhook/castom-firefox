#!/usr/bin/env python3
"""Hash-checked patch; no system changes."""
import hashlib,os,shutil,stat,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROJECT=HERE.parent
MANAGER_HASH='33803c46ca07b7df6c587103fd63a9730adb45259bd1494ebeabfbc16fb7d7f0'
CLIENT_HASH='a2f7229951bef21c7f4e67afc3b5ce5014b79b518a07796fc88c475753dc86fa'

def sha(x): return hashlib.sha256(x).hexdigest()
def get(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or p.resolve()!=p: raise ValueError('Unsafe file: '+str(p))
    return p.read_bytes()
def replace(p,data,mode):
    fd,tmp=tempfile.mkstemp(prefix='.cf57-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally: Path(tmp).unlink(missing_ok=True)
def patch(project=PROJECT):
    manager=project/'v5.6/manager.py'; client=project/'v5.5/client.py'
    old=get(manager); c=get(client); guard=project/'v5.5/update_guard.py'; data=(HERE/'update_guard.py').read_bytes()
    a=b'        header.append(launcher_button)\n        root.append(header)'; new=b'        header.append(launcher_button)\n        updates_button = Gtk.Button(label="'+ 'Обновления'.encode()+b'")\n        updates_button.connect("clicked", lambda *_: subprocess.Popen(["/usr/bin/python3",str(b.PROJECT/"v5.7/update_window.py")],cwd=b.PROJECT))\n        header.append(updates_button)\n        self.updates_button=updates_button\n        root.append(header)'
    ca=b"    if a.action=='start':\n        start(a.name)"; cn=b"    if a.action=='start':\n        from update_guard import guard\n        with guard(): start(a.name)"
    changes=[]
    for p,original,expected,find,rep in ((manager,old,MANAGER_HASH,a,new),(client,c,CLIENT_HASH,ca,cn)):
        if rep in original and original.count(rep)==1: continue
        if sha(original)!=expected or original.count(find)!=1: raise ValueError('Unknown locally modified file: '+str(p))
        result=original.replace(find,rep,1)
        if p==manager:
            result=result.replace(b'Castom Firefox Manager v5.6.2',b'Castom Firefox Manager v5.7').replace('Профили Firefox · v5.6.2'.encode(),'Профили Firefox · v5.7'.encode())
            marker=b'        GLib.timeout_add_seconds(4, self.refresh)'
            if result.count(marker)!=1: raise ValueError('Unexpected manager refresh hook')
            result=result.replace(marker,marker+b'\n        GLib.timeout_add_seconds(2,self.auto_update_check)',1)
            method='''    def auto_update_check(self):
        def check():
            import json
            p=subprocess.run(['/usr/bin/python3',str(b.PROJECT/'v5.7/updates.py'),'auto-check'],cwd=b.PROJECT,capture_output=True,text=True,timeout=160)
            return json.loads(p.stdout) if p.returncode==0 else {}
        def done(value,error):
            if not error and value and (value.get('firefox_update') or value.get('singbox_update')):
                self.updates_button.set_label('Обновления •')
            return GLib.SOURCE_REMOVE
        self.work(check,done)
        return GLib.SOURCE_REMOVE

'''.encode()
            result=result.replace(b'    def work(self, fn, done):',method+b'    def work(self, fn, done):',1)
        changes.append((p,result,p.stat().st_mode&0o777))
    if guard.exists() or guard.is_symlink():
        if get(guard)!=data: raise ValueError('Existing update_guard.py differs')
    else: changes.append((guard,data,0o600))
    if not changes: print('PASS: v5.7 user integration already installed');return
    backups=project/'backups'; backups.mkdir(mode=0o700,exist_ok=True)
    if backups.resolve()!=backups: raise ValueError('Unsafe backups directory')
    backup=Path(tempfile.mkdtemp(prefix='v57-ui-',dir=backups))
    for p,content,mode in changes:
        if p.exists(): shutil.copy2(p,backup/p.name)
        compile(content,str(p),'exec')
    for p,content,mode in changes: replace(p,content,mode)
    print('BACKUP:',backup);print('PASS: v5.7 update menu installed')
if __name__=='__main__':
    if os.getuid()==0: raise SystemExit('Run as normal user')
    try: patch()
    except (OSError,ValueError) as e: raise SystemExit('ERROR: '+str(e))
