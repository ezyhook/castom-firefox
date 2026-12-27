#!/usr/bin/env python3
"""Local offline clone, no archive or password, independent files and gateway."""
import os, sys, stat, shutil, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'transfer'))
import transfer as t
b=t.b


def identity(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def copy_tree(src,dst,rel,downloads,counters):
    b.path_ok(rel)
    if b.omit(rel,True,downloads):return
    counters[0]+=1
    b.need(counters[0]<=b.MAX_FILES,'Too many files')
    st=src.lstat()
    b.need(st.st_uid==os.getuid() and src.resolve()==src,'Unsafe file or directory: '+str(src))
    if stat.S_ISDIR(st.st_mode):
        dst.mkdir(mode=0o700)
        for p in sorted(src.iterdir()):copy_tree(p,dst/p.name,rel+'/'+p.name,downloads,counters)
        b.need(identity(src.lstat())==identity(st),'Directory changed during clone: '+str(src))
    elif stat.S_ISREG(st.st_mode):
        counters[1]+=st.st_size
        b.need(counters[1]<=b.MAX_BYTES,'Clone size exceeds limit')
        fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno())
            b.need(stat.S_ISREG(a.st_mode) and identity(a)==identity(st),'Source changed: '+str(src))
            out=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600|(st.st_mode&0o100))
            with os.fdopen(out,'wb') as g:
                shutil.copyfileobj(f,g,1024*1024)
                b.need(g.tell()==st.st_size and identity(os.fstat(f.fileno()))==identity(a),'File changed during clone: '+str(src))
                g.flush();os.fsync(g.fileno())
        os.utime(dst,ns=(st.st_atime_ns,st.st_mtime_ns),follow_symlinks=False)
    else:raise ValueError('Special file refused: '+str(src))


def clone(original,name,downloads=True):
    b.need(os.getuid()!=0,'Run as normal user')
    model=b.m.model();model.name_check(original);model.name_check(name)
    b.need(original!=name,'Choose a different name')
    project=b.PROJECT;source=b.m.ROOT/original;final=b.m.ROOT/name
    with b.offline(extra=(name,)):
        b.need(not final.exists() and not final.is_symlink(),'Profile already exists; choose a different name')
        b.owned(source,stat.S_ISDIR);b.reject_mounts(source)
        c=b.m.verified_files(model,source,original)
        b.need('proxy_id' in c,'Assign a catalogue proxy to source first')
        c=dict(c,name=name);c.pop('audio',None);c.pop('udp_mode',None);c.pop('http3',None)  # New profile requires explicit permission.
        cat=t.Catalogue();entries=cat.read();proxy=c['proxy_id']
        b.need(proxy in entries,'Source proxy missing from catalogue')
        entry=entries[proxy]
        if entry['auth']:
            secret=cat.keys().get(entry['secret_id']);t.credentials(secret['user'],secret['password'],entry['kind']);del secret
        t.choose_port(model,c);b.m.validate_target(model,c)
        base=b.backup_root(project);base.mkdir(mode=0o700,exist_ok=True);b.owned(base,stat.S_ISDIR)
        b.need(not base.stat().st_mode&0o077,'backups must be private (0700)')
        stage=Path(tempfile.mkdtemp(prefix='.cf-clone-',dir=base))
        try:
            target=stage/'new';target.mkdir(mode=0o700)
            b.owned(source/'home',stat.S_ISDIR);b.owned(source/b.m.files_for(c)[2].rsplit('/',1)[0],stat.S_ISDIR)
            copy_tree(source/'home',target/'home',b.WIRE_PROFILES+'/'+original+'/home',downloads,[0,0])
            for sub in ('Downloads','.cache','.config','.local/share','.local/state'):
                (target/'home'/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
            b.m.atomic(target/'config.json',b.m.encoded(c));b.m.atomic(target/'sing-box-dns.json',b.m.encoded(model.gateway(c)))
            b.m.atomic(target/b.m.files_for(c)[2],model.preferences(c,final/'home').encode())
            b.sync_tree(target);b.rename2(target,final,1);b.m.syncdir(final.parent)
        finally:shutil.rmtree(stage)
    return dict(name=name,port=c['gateway_port'],proxy=proxy,path=str(final))
