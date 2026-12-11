#!/usr/bin/env python3
"""Repair the Polkit caller check on an installed cache-based RC4."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import installer
import runtime_stage
import trusted_runtime as runtime
import universal
from project_paths import ActivePaths, private_directory


def repair(project):
    project=private_directory(project)
    need=installer.need
    h=installer.h
    need(os.getuid()!=0,'Run as desktop user')
    paths=ActivePaths(project)
    need(paths.version==2 and (project/'VERSION').read_bytes()==b'6.0-rc4\n','Expected installed RC4')
    installer.rc2.verify_package()
    setup=runtime_stage.root_setup()
    target=paths.directory('system')/'admin.py'
    source=runtime_stage.source('admin.py').read_bytes()
    need(h.digest(source)==setup.RUNTIME_PINS['admin.py'],'Admin source pin mismatch')
    with h.lock():
        installer.rc2.idle(project)
        before=h.read_local(target)
        need(before is not None and h.digest(before[0]) in
             (setup.PRE_UID_FIX_ADMIN_PIN,setup.RUNTIME_PINS['admin.py']),
             'Unknown installed administrator source')
        raw=Path('/etc/systemd/system/castom-firefoxd.service').read_bytes()
        encoded=[line.split(b'=',2)[2] for line in raw.splitlines()
                 if line.startswith(b'Environment=CF_TRUST=')]
        need(len(encoded)==1,'Expected one systemd authorization')
        record=runtime.validate_record(json.loads(base64.b64decode(encoded[0],validate=True)))
        code=Path(runtime.__file__).read_bytes()
        need(record['uid']==os.getuid() and record['project']==str(project)
             and raw==runtime.render_unit(record,code,setup.BOOTSTRAP_PIN),
             'Unexpected installed controller authorization')
        need(record['sources'] in (dict(setup.RUNTIME_PINS,**{'admin.py':setup.PRE_UID_FIX_ADMIN_PIN}),
                                    setup.RUNTIME_PINS),'Unknown controller revision')
        need(h.digest(before[0])==record['sources']['admin.py'],'Installed source differs from authorization')
        backup=Path(tempfile.mkdtemp(prefix='polkit-repair-',dir=paths.directory('install-state')))
        h.write(backup/'admin.py',before)
        print('BACKUP:',backup,flush=True)
        try:
            h.write(target,(source,before[1]))
            subprocess.run(universal.root_command('runtime-polkit-repair',project),check=True)
        except BaseException:
            if Path('/etc/systemd/system/castom-firefoxd.service').read_bytes()==raw:
                h.write(target,before)
                subprocess.run(universal.root_command('runtime-polkit-recover',project),check=False)
            else:
                print('REVIEW: controller authorization changed; backup retained',file=sys.stderr)
            raise
    print('PASS: Polkit caller verification repaired')


if __name__=='__main__':
    os.umask(0o077)
    try:
        installer.need(len(sys.argv)==2,'Usage: repair_polkit.py PROJECT')
        repair(installer.project_path(sys.argv[1]))
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: '+str(exc))
