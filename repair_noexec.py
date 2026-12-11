#!/usr/bin/env python3
"""Repair the RC4 noexec deployment in place without downloading or moving user data."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import installer
import runtime_stage
import trusted_runtime
import universal
from project_paths import ActivePaths, private_directory

OLD_PAYLOAD={'app/updates/updates.py':'2fa88b5a10dfabc1688363b314066154182c1e65d56d31c12201717ac37857b2','app/updates/update_ui_backend.py':'68bc8ecb41a15baedfe0621aec4eede97bd8398a1407f86afe617e5cf2a66fee','app/ui/manager_shell.py':'a127eda88f1266a6c38884c0998fa807eb5fb4d6b28849290ab7088fb253a066'}
OLD_SOURCES={'admin.py': 'b59e921e36c5365ea42a8f5c6f368e9c475f92ef394131f43355bb12b585aaf1', 'daemon.py': 'd47e6f8af1d72965142e5d53adb9c1978e01057750b81db1556d93858fdc70a3', 'dns-template.json': 'e52d3c9a1f690844ad498507bd9732edc9ff315240ef6f16d217de28ef341924', 'dns_settings.py': '841076166bec17c554f1af315b89775749649b88b8f2c37f09a324a700d5b99c', 'filter.c': '55e53c48242548d216f51ff857c462165b2b5263bdcb45de0e88bd4c2be7d790', 'start-gateway.py': '3619304a4c3da426df1d6fe9d9ad2860e2f4cd3b2d036ea5d52c7f26e5caf43e', 'bootstrap.py': '0900178523580e33dba33782af634b77a40de51c7595d1f9deaa9892ef106ffc'}


def repair(project):
    project=private_directory(project)
    need=installer.need
    h=installer.h
    need(os.getuid()!=0,'Run as desktop user')
    need(ActivePaths(project).version==2,'Expected RC4 layout 2')
    installer.rc2.verify_package()
    need((project/'VERSION').read_bytes()==b'6.0-rc4\n','Expected RC4 deployment')
    need(not os.statvfs('/var/cache').f_flag & os.ST_NOEXEC,'Executable cache filesystem is noexec')
    with h.lock():
        installer.rc2.idle(project)
        changes={}
        for rel,digest in installer.rc2.M['payload'].items():
            old=h.read_local(project/rel)
            need(old is not None,'Missing deployed source: '+rel)
            actual=h.digest(old[0])
            need(actual in (digest,OLD_PAYLOAD.get(rel)),'Unexpected deployed source: '+rel)
            if actual!=digest:changes[rel]=(old,(installer.HERE/'payload'/rel).read_bytes())
        pins=runtime_stage.root_setup().RUNTIME_PINS
        for name,digest in pins.items():
            rel='data/system/controller/'+name
            old=h.read_local(project/rel)
            need(old is not None,'Missing staged source: '+rel)
            actual=h.digest(old[0])
            need(actual in (digest,OLD_SOURCES[name]),'Unexpected staged source: '+rel)
            new=runtime_stage.source(name).read_bytes()
            need(h.digest(new)==digest,'Reviewed source pin mismatch: '+name)
            if actual!=digest:changes[rel]=(old,new)
        backup=Path(tempfile.mkdtemp(prefix='noexec-repair-',dir=ActivePaths(project).directory('install-state')))
        for rel,(old,new) in changes.items():
            target=backup/rel
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            h.write(target,old)
        print('BACKUP:',backup,flush=True)
        for rel,(old,new) in changes.items():
            h.write(project/rel,(new,old[1]))
        try:
            subprocess.run(universal.root_command('runtime-repair',project),check=True)
        except subprocess.CalledProcessError:
            # Restore user files only when systemd still selects the old unit.
            selected=installer.run('/usr/bin/systemctl','show','castom-firefoxd.service','-p','ExecStart','--value')
            if '/run/castom-firefoxd/trusted/controller/daemon.py' in selected:
                for rel,(old,new) in changes.items():h.write(project/rel,old)
                subprocess.run(universal.root_command('runtime-recover',project),check=False)
            else:
                print('REVIEW: controller selection changed; backups retained',file=sys.stderr)
            raise
    print('PASS: deployed application and controller repaired; data retained')


if __name__=='__main__':
    os.umask(0o077)
    try:
        installer.need(len(sys.argv)==2,'Usage: repair_noexec.py PROJECT')
        repair(installer.project_path(sys.argv[1]))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: '+str(exc))
