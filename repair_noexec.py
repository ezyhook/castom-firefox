#!/usr/bin/env python3
"""Route historical noexec repair without combining incompatible source revisions."""
import os
from pathlib import Path
import subprocess
import sys

import application_update
import installer

COMPATIBILITY_COMMIT = '402ef1214b192fb6a62d27417168d51ea9ff4b01'


def repair(project):
    installer.need(os.getuid() != 0, 'Run as desktop user')
    unit = Path('/etc/systemd/system/castom-firefoxd.service').read_bytes()
    installer.need(b'/run/castom-firefoxd/trusted/controller/daemon.py' not in unit,
        'This pre-noexec RC4 needs repair_noexec.py from the unmodified installer at commit '
        + COMPATIBILITY_COMMIT + ' first. Then run the current install.sh --upgrade. '
        'See README: Updating earlier RC4 installations. No files changed.')
    application_update.upgrade(project)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        installer.need(len(sys.argv) == 2, 'Usage: repair_noexec.py PROJECT')
        repair(installer.project_path(sys.argv[1]))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
