"""Layout-2 installation, preparation resumption and existing-installation checks."""
import os
from pathlib import Path
import shlex
import subprocess

import installer
import universal
import fresh_install
import fresh_activate
import release_lifecycle as lifecycle
import runtime_stage


def install(project, binary=None, digest=None, old=None, plan=False):
    project = Path(project)
    installer.need(project != installer.HERE, 'Choose a separate deployment directory')
    installer.need(old is None,
                   '--replace-legacy is not supported by this release. Keep the legacy project; '
                   'RC2/RC3 controller replacement requires a separately reviewed transition.')
    installer.rc2.verify_package()
    info = lifecycle.inspect(project) if os.path.lexists(project) else None
    env = universal.environment()
    for name in ('distro', 'os_name', 'version_id', 'kernel', 'arch', 'desktop', 'session'):
        if name in env:
            print(name.upper() + ':', env[name])
    print('PROJECT:', project)
    print('DATA:', project/'data')
    print('SUPPORT: Ubuntu/GNOME/Wayland primary; Arch/Hyprland experimental')
    if binary is not None or digest is not None:
        universal.approved_binary(binary, digest)
    if plan:
        try:
            universal.preflight(env)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            print('UNMET:', exc)
        try:
            controller = universal.controller_state()
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            controller = 'unverified'
            print('UNVERIFIED:', exc)
        print('APPLICATION:', 'absent' if info is None else
              'current '+info['version'] if info['current'] else 'recognized older layout-2 release')
        print('CONTROLLER:', controller)
        if env['distro'] in installer.PKGS:
            missing = universal.missing_packages(env['distro'])
            print('MISSING PACKAGES:', ', '.join(missing) or 'none')
            for command in universal.commands_for(env['distro'], missing):
                print(shlex.join(command))
        if controller == 'existing':
            print('PLAN: verify project/UID binding; retain disabled state; sync desktop if active')
            print('Use --upgrade to update recognized layout-2 sources; no implicit upgrade')
        else:
            print('PLAN: prepare data/, private Firefox and shared sing-box; install controller; sync desktop')
            print('SING-BOX:', 'explicit verified binary' if binary else universal.ASSET_URL)
            if not binary:
                print('ARCHIVE SHA-256:', universal.ASSET_SHA256)
        universal.desktop_report(env)
        return
    universal.preflight(env)
    controller = universal.controller_state()
    if controller == 'existing':
        installer.need(info is not None,
                       'Controller already installed; select its project with --project')
        with installer.h.lock():
            installer.rc2.idle(project)
            info = lifecycle.inspect(project)
            state = lifecycle.verify_controller(project)
            if not info['current'] or state['sources'] != runtime_stage.root_setup().RUNTIME_PINS:
                print('PENDING: recognized older layout-2 release; run bash install.sh --upgrade --project', project)
                return
            installer.flatpak_verify(project)
            if state['active'] or state['enabled']:
                installer.desktop(project, 'sync')
            else:
                installer.verify_no_desktop(project)
                print('STATE: deactivated; use --reactivate to enable the controller and launchers')
        print('PASS: existing layout-2 installation verified')
        return
    if info is not None:
        installer.need(info['current'], 'Update the prepared application from its original package before activation')
    missing = universal.missing_packages(env['distro'])
    commands = universal.commands_for(env['distro'], missing)
    for command in commands:
        print(shlex.join(command), flush=True)
    installer.need(input('Install listed dependencies and prepare Castom Firefox? Type INSTALL: ') == 'INSTALL', 'Cancelled')
    for command in commands:
        subprocess.run(command, check=True)
    if commands and env['distro'] == 'arch':
        print('PENDING: Arch full upgrade completed. Reboot if needed, then rerun the same installer command.')
        raise SystemExit(75)
    installer.need(not installer.dependencies(), 'Resolve unmet capabilities before continuing')
    universal.desktop_report(env)
    universal.compile_probe()
    installer.need(universal.controller_state() == 'absent', 'Controller appeared during preparation')
    record = fresh_install.prepare(project, binary, digest)
    fresh_activate.activate(project, record['active'])
    print('PASS: Castom Firefox installed:', project)
    print('Start:', project/'castom-firefox')
