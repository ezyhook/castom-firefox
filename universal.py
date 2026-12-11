"""RC4 orchestration over the unchanged RC3 application payload."""
import os
import platform
import re
import shlex
import shutil
import stat
import sys
import subprocess
import tempfile
import tarfile
from pathlib import Path

import installer as stages
from project_paths import LEGACY_CONTROLLER_CONFIG, LEGACY_CONTROLLER_PIN

SERVICE = 'castom-firefoxd.service'
SYSTEM_PATHS = (stages.baseline.ROOT_LIB,
    Path('/usr/local/lib/castom-firefox'), LEGACY_CONTROLLER_CONFIG,
    Path('/etc/systemd/system/castom-firefoxd.service'),
    Path('/etc/systemd/system/castom-firefoxd.service.d'), Path('/run/castom-firefoxd'),
    Path('/var/cache/castom-firefoxd'),
    LEGACY_CONTROLLER_PIN, Path('/sys/fs/bpf/castom_firefoxd'),
    *(Path('/usr/local/lib/castom-firefoxd-v'+v) for v in ('52','54','55')))
SING_BOX_VERSION = '1.14.8'
ASSET_NAME = 'sing-box-'+SING_BOX_VERSION+'-linux-amd64.tar.gz'
ASSET_URL = 'https://github.com/SagerNet/sing-box/releases/download/v'+SING_BOX_VERSION+'/'+ASSET_NAME
# GitHub upstream immutable release asset digest (reviewed, not fetched at install time).
ASSET_SHA256 = '6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7'
ASSET_SIZE = 32060183
ASSET_MEMBER = 'sing-box-'+SING_BOX_VERSION+'-linux-amd64/sing-box'
MAX_BINARY = 150*1024*1024


def need(ok, message):
    stages.need(ok, message)


def environment():
    runtime = Path('/run/user') / str(os.getuid())
    display = os.environ.get('WAYLAND_DISPLAY', '')
    desktop = (os.environ.get('XDG_CURRENT_DESKTOP') or os.environ.get('XDG_SESSION_DESKTOP')
               or os.environ.get('DESKTOP_SESSION') or 'unknown')
    release={}
    for line in Path('/etc/os-release').read_text().splitlines():
        key,sep,value=line.partition('=')
        if sep and key in ('PRETTY_NAME','VERSION_ID'):
            fields=shlex.split(value)
            if len(fields)==1:release[key]=fields[0]
    return {'distro': stages.os_id(), 'os_name':release.get('PRETTY_NAME','unknown'),
            'version_id':release.get('VERSION_ID','rolling/unknown'), 'kernel':platform.release(), 'arch': platform.machine(),
            'desktop': desktop, 'session': os.environ.get('XDG_SESSION_TYPE', 'unknown'),
            'wayland': bool(os.environ.get('XDG_RUNTIME_DIR') == str(runtime)
                            and re.fullmatch(r'wayland-[0-9]{1,4}', display)
                            and (runtime/display).is_socket()),
            'bus': (runtime/'bus').is_socket()}


def preflight(env):
    need(env['distro'] in stages.PKGS, 'Only Ubuntu and Arch Linux are supported candidates')
    need(env['arch'] == 'x86_64', 'Only Linux x86_64 is supported')
    need(env['wayland'] and env['bus'] and env['session'] == 'wayland',
         'Run inside the normal Wayland desktop session with user D-Bus')
    need(sys.version_info>=(3,11),'Python >= 3.11 required')
    need(shutil.which('sudo', path=stages.PATH), 'sudo is required')
    match = re.match(r'systemd (\d+)', stages.run('/usr/bin/systemctl', '--version'))
    need(match and int(match.group(1)) >= 257, 'systemd >= 257 required; upgrade the host first')
    print('SYSTEMD:',match.group(1))
    for path, fs in (('/sys/fs/cgroup','cgroup2'), ('/sys/fs/bpf','bpf')):
        need(stages.run('/usr/bin/findmnt','-n','-o','FSTYPE','--mountpoint',path)==fs,
             fs+' must already be mounted; no kernel settings changed')


def controller_state():
    loaded = stages.run('/usr/bin/systemctl', 'show', SERVICE, '-p', 'LoadState', '--value')
    if loaded == 'loaded':
        return 'existing'
    need(loaded == 'not-found', 'Unexpected controller LoadState: '+loaded)
    # Do not silently overwrite an interrupted privileged installation.
    for path in SYSTEM_PATHS:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        except PermissionError as exc:
            # bpffs may be root-only; the existing root helper checks it before any privileged write.
            if path in (LEGACY_CONTROLLER_PIN,Path('/sys/fs/bpf/castom_firefoxd')):
                print('PENDING: privileged BPF path check deferred to root helper')
                continue
            raise ValueError('Cannot verify privileged path: '+str(path)) from exc
        raise ValueError('Existing privileged path requires manual review: '+str(path))
    return 'absent'


def classify(project, controller):
    if project==stages.HERE and not os.path.lexists(project/stages.MARK):
        # Never stage into a checkout when a controller already belongs elsewhere.
        need(controller=='absent','Controller already installed; select its actual project with --project')
        stages.checkout_pending(project)
        return 'fresh'
    if not os.path.lexists(project):
        need(controller == 'absent', 'Controller already installed; select its actual project with --project')
        stages.h.owned_dir(project.parent)
        return 'fresh'
    version, fresh = stages.inspect(project)
    if controller == 'existing':
        return ('finish' if fresh else 'installed') if version[0] == stages.NEW else 'legacy'
    need(fresh and version[0] == stages.NEW, 'Existing non-fresh project has no controller; manual recovery required')
    return 'resume'


def missing_packages(distro):
    """Query local package state; never refresh repositories during planning."""
    packages=[]
    for name in stages.PKGS[distro]:
        command=(['/usr/bin/dpkg-query','-W','-f=${db:Status-Status}',name] if distro=='ubuntu'
                 else ['/usr/bin/pacman','-Qq',name])
        result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              text=True,timeout=10,check=False)
        need(result.returncode in (0,1),'Package database query failed: '+name)
        expected='installed' if distro=='ubuntu' else name
        if result.returncode or result.stdout.strip()!=expected:packages.append(name)
    return packages


def commands_for(distro, packages):
    if not packages:return []
    commands=stages.package_plan(distro)
    commands[-1]=commands[-1][:-len(stages.PKGS[distro])]+list(packages)
    return commands


def report(env, project, action):
    print('CASTOM_FIREFOX - RC4 installer (RC3 application payload)')
    for name in ('distro','os_name','version_id','kernel','arch','desktop','session','wayland','bus'):
        if name in env:print(name.upper()+':', env[name])
    print('PROJECT:', project)
    print('ACTION:', action)
    print('Compositor configuration and security policies will not be modified.')
    if 'hyprland' in env['desktop'].lower():
        print('NOTE: Hyprland may require a separately configured Secret Service and directory handler.')
    if action in ('installed','legacy','finish'):print('Controller ownership will be verified before any desktop writes.')
    if action in ('installed','finish'):print('Verify ownership and resync manager/profile desktop integration.')
    if action in ('fresh','resume'):
        print('Package manager:', 'APT' if env['distro']=='ubuntu' else 'Pacman')
        if env['distro']=='arch':print('Arch package installation includes a full system upgrade.')


def desktop_report(env):
    """Report optional desktop capabilities without activating providers."""
    try:
        bus=['/usr/bin/gdbus','call','--session','--dest','org.freedesktop.DBus',
             '--object-path','/org/freedesktop/DBus','--method']
        owner=stages.run(*bus,'org.freedesktop.DBus.NameHasOwner','org.freedesktop.secrets')
        available=stages.run(*bus,'org.freedesktop.DBus.ListActivatableNames')
        if owner=='(true,)':print('PASS: Secret Service is running')
        elif re.search(r"['\"]org\.freedesktop\.secrets['\"]",available):
            print('PASS: Secret Service is D-Bus activatable (unlock may still be required)')
        else:
            print('WARN: no Secret Service provider; authenticated proxies require one.')
            print('REVIEW: configure a compatible keyring, e.g. gnome-keyring, for this desktop session.')
    except (OSError,ValueError,subprocess.SubprocessError):
        print('WARN: Secret Service activation not verified')
    try:
        locales=stages.run('/usr/bin/locale','-a').splitlines()
        normalized={name.lower().replace('-','') for name in locales}
        if 'en_us.utf8' not in normalized:
            print('WARN: en_US.UTF-8 not generated on host; review profile locales before launch.')
        else:print('PASS: host en_US.UTF-8 locale available')
    except (OSError,ValueError,subprocess.SubprocessError):print('WARN: host locales not verified')
    try:
        handler=stages.run('/usr/bin/xdg-mime','query','default','inode/directory')
        print('Directory handler:',handler or 'not configured (optional)')
    except (OSError,ValueError,subprocess.SubprocessError):print('WARN: directory handler not verified')
    print('Profile-specific Flatpak locales are still checked at browser launch.')


def approved_binary(path, digest):
    need(path and digest and re.fullmatch(r'[0-9a-f]{64}', digest),
         'Specify --binary and independently verified --sha256 together')
    p = Path(path).expanduser().resolve(strict=True)
    s = p.stat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid in (0, os.getuid()) and not s.st_mode & 0o022
         and 64 <= s.st_size <= MAX_BINARY, 'Unsafe sing-box input')
    need(stages.baseline.sha(p)==digest, 'Provided sing-box checksum mismatch')
    with p.open('rb') as binary:
        head=binary.read(64)
    need(head[:6]==b'\x7fELF\x02\x01' and head[18:20]==b'\x3e\x00','Expected Linux amd64 ELF')
    return p, digest


def extract_release(archive, directory):
    need(archive.stat().st_size==ASSET_SIZE and stages.baseline.sha(archive)==ASSET_SHA256,
         'Official sing-box archive size or SHA-256 mismatch')
    target=directory/'sing-box'
    with tarfile.open(archive, 'r:gz') as tar:
        members=[m for m in tar if m.name==ASSET_MEMBER]
        need(len(members)==1 and members[0].isreg() and 64<=members[0].size<=MAX_BINARY,
             'Expected exactly one regular sing-box executable')
        member=members[0]
        with tar.extractfile(member) as source, target.open('xb') as dest:
            shutil.copyfileobj(source,dest,1024*1024)
        need(target.stat().st_size==member.size,'Incomplete sing-box extraction')
    target.chmod(0o700)
    with target.open('rb') as binary:
        head=binary.read(64)
    need(head[:6]==b'\x7fELF\x02\x01' and head[18:20]==b'\x3e\x00','Expected Linux amd64 ELF')
    return approved_binary(target, stages.baseline.sha(target))


def download_release(directory):
    archive=directory/ASSET_NAME
    print('Download:',ASSET_URL,flush=True)
    subprocess.run(['/usr/bin/curl','-q','--proto','=https','--proto-redir','=https',
                    '--location','--max-redirs','5','--fail','--silent','--show-error',
                    '--connect-timeout','20','--max-time','180','--max-filesize',str(ASSET_SIZE),
                    '--output',str(archive),ASSET_URL],check=True)
    return extract_release(archive,directory)


def compile_probe():
    # Fail before privileged installation if the local toolchain lacks BPF support.
    includes=['-I/usr/include']
    if Path('/usr/include/x86_64-linux-gnu').is_dir():
        includes.append('-I/usr/include/x86_64-linux-gnu')
    with tempfile.TemporaryDirectory(prefix='cf-bpf-check-') as tmp:
        stages.run('/usr/bin/clang','-target','bpfel','-O2','-g','-Wall','-Wextra','-Werror',
                   *includes,'-c',stages.HERE/'payload/system/controller/filter.c',
                   '-o',Path(tmp)/'filter.o',timeout=90)
    print('PASS: unprivileged BPF compilation')


def root_command(*args):
    return ['/usr/bin/sudo','/usr/bin/python3','-I',str(stages.HERE/'system-setup.py'),*map(str,args)]


def install(project, binary=None, digest=None, plan=False):
    env=environment()
    print('Detected:',env['distro'],env['arch'],env['desktop'],env['session'],flush=True)
    preflight(env)
    controller=controller_state()
    action=classify(project,controller)
    report(env,project,action)
    if plan:
        if binary or digest:approved_binary(binary,digest)
        if action in ('fresh','resume'):
            print('sing-box source:', 'explicit verified binary' if binary or digest else ASSET_URL)
            if not (binary or digest):print('Pinned archive SHA-256:',ASSET_SHA256)
            problems=stages.dependencies()
            missing=missing_packages(env['distro'])
            print('Missing packages:', ', '.join(missing) or 'none')
            for command in commands_for(env['distro'],missing):print(' ',shlex.join(command))
            if problems and not missing:print('REVIEW: unmet capability checks cannot be repaired by reinstalling existing packages.')
        desktop_report(env)
        return
    if action in ('installed','legacy','finish'):
        # Never change an existing application just because the installer is newer.
        stages.live_check(project)
        subprocess.run(root_command('verify',project),check=True)
        print('PASS: existing deployment verified; no automatic upgrade performed')
        if action in ('installed','finish'):
            if action=='finish':
                need(input('Finish/sync desktop integration? Type INSTALL: ')=='INSTALL','Cancelled')
            with stages.h.lock():
                stages.rc2.idle(project)
                stages.inspect(project)
                subprocess.run(root_command('verify',project),check=True)
                stages.desktop(project,'sync')
            print('PASS: installation complete')
        if action=='legacy':print('Use the explicit --upgrade action for RC2 migration.')
        return
    use_release=binary is None and digest is None
    if not use_release:
        approved_binary(binary,digest)
    else:
        print('sing-box source:',ASSET_URL)
        print('Pinned archive SHA-256:',ASSET_SHA256)
    need(input('Proceed with installation? Type INSTALL: ')=='INSTALL','Cancelled')
    # Use the same session/update lock as RC3; never resume using a blind journal.
    # Revalidate actual files and controller state at the beginning of each run.
    with stages.h.lock():
        need(classify(project,controller_state())==action,'Installation state changed; run again')
        stages.rc2.idle(project)
        problems=stages.dependencies()
        missing=missing_packages(env['distro'])
        need(not problems or missing,'Unmet requirements with all planned packages installed: '+', '.join(problems))
        commands=commands_for(env['distro'],missing)
        if commands:
            for command in commands:print(shlex.join(command),flush=True)
            need(input('Install listed packages (Arch: full upgrade)? Type INSTALL: ')=='INSTALL','Cancelled')
            for command in commands:subprocess.run(command,check=True)
            if env['distro']=='arch':
                # A full upgrade can replace Python, libraries and the running kernel.
                print('PENDING: Arch full upgrade completed. Reboot if needed, then rerun the same installer command.')
                raise SystemExit(75)
        need(not stages.dependencies(),'Resolve missing requirements before continuing')
        desktop_report(env)
        compile_probe()
        need(controller_state()=='absent','Controller appeared during preparation')
        with tempfile.TemporaryDirectory(prefix='cf-sing-box-') as tmp:
            source=download_release(Path(tmp)) if use_release else approved_binary(binary,digest)
            if action=='fresh':stages.fresh(project)
            else:stages.inspect(project)
            stages.flatpak_install(project)
            p,sha=source
            # Same offline sandbox and pinned root sources as RC3; never execute as root.
            actual=stages.check_sing_box(project,p)
            need(actual==sha,'Sing-box changed after approval')
            command=root_command('install',project,p,sha)
            print(shlex.join(command),flush=True)
            need(input('Install the verified controller as root? Type INSTALL: ')=='INSTALL','Cancelled')
            subprocess.run(command,check=True)
            stages.desktop(project,'sync')
            stages.live_check(project)
            subprocess.run(root_command('verify',project),check=True)
            print('PASS: installation complete')
            print('Start:',project/'castom-firefox')
