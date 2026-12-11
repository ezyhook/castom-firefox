#!/usr/bin/env python3
"""Compatibility entry point for the complete RC4 application update."""
import os
import subprocess
import sys

import application_update
import installer


def repair(project):
    application_update.upgrade(project)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        installer.need(len(sys.argv) == 2, 'Usage: repair_polkit.py PROJECT')
        repair(installer.project_path(sys.argv[1]))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
