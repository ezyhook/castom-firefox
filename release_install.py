"""Default clean RC4 installation; never migrate legacy user data."""
import os
from pathlib import Path
import subprocess

import installer
import universal
import fresh_install
import fresh_activate


def install(project,binary=None,digest=None,old=None,plan=False):
    project=Path(project)
    installer.need(project!=installer.HERE,'Choose a separate deployment directory')
    if old is not None:
        installer.need(old!=project and old!=installer.HERE,
                       'Choose a separate new project')
        installer.inspect(old)
    env=universal.environment()
    universal.preflight(env)
    print('RC4 PROJECT:',project)
    print('LEGACY PROJECT:',old or 'none')
    if plan:
        print('PLAN: fresh data/, private Firefox, shared sing-box, Polkit')
        return
    installer.need(not installer.dependencies(),'Install missing dependencies with --install-deps')
    installer.need(input('Prepare clean RC4 installation? Type INSTALL: ')=='INSTALL','Cancelled')
    if old is not None:
        installer.rc2.idle(old)
    record=fresh_install.prepare(project,binary,digest)
    if old is not None:
        installer.rc2.idle(old)
        installer.need(input('Remove verified old controller and launchers, keep old user data? Type REPLACE: ')=='REPLACE','Cancelled')
        subprocess.run(universal.root_command('remove-legacy',old),check=True)
        installer.desktop(old,'uninstall')
    fresh_activate.activate(project,record['active'])
    print('PASS: RC4 installed:',project)
    print('Start:',project/'castom-firefox')
