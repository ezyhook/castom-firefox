#!/usr/bin/env python3
"""Install and maintain Castom Firefox; never operate on ordinary Firefox."""
import argparse, ctypes, importlib.util, json, os, platform, pwd, re, shlex, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
import helpers as h
import migrate as rc2
import check as baseline

HERE=Path(__file__).resolve().parent
OLD=b'6.0-rc2\n'; NEW=b'6.0-rc3\n'
MARK='fresh-install.json'
CHECKOUT_MARK='.cf6-checkout-staging.json'
from project_paths import LEGACY_DIRECTORIES, LEGACY_FLATPAK, LEGACY_BRIDGE
# Legacy staging only; new layout creation is handled separately.
DATA=tuple(LEGACY_DIRECTORIES[key] for key in ('profiles','archives','proxies','backups')) + (str(Path(LEGACY_DIRECTORIES['update-stage']).parent),)
TOOLS='bash python3 flatpak ostree rsync ip ss socat curl clang bpftool systemd-run systemctl findmnt setpriv prlimit bwrap gpg zstd xdg-open xdg-mime gdbus locale desktop-file-validate pkexec'.split()
PKGS={
 'ubuntu':'python3 python3-gi gir1.2-gtk-4.0 gir1.2-secret-1 flatpak ostree rsync bubblewrap socat iproute2 curl xdg-utils desktop-file-utils locales ca-certificates libglib2.0-bin util-linux linux-libc-dev libc6-dev clang bpftool gpg zstd pkexec'.split(),
 'arch':'python python-gobject gtk4 libsecret flatpak ostree rsync bubblewrap socat iproute2 curl xdg-utils desktop-file-utils glib2 glibc ca-certificates util-linux linux-api-headers clang llvm bpf gnupg zstd polkit'.split()}
PATH='/usr/sbin:/usr/bin:/sbin:/bin'

def need(ok,msg):h.need(ok,msg)
def os_id(path=Path('/etc/os-release')):
    for line in path.read_text().splitlines():
        if line.startswith('ID='):
            vals=shlex.split(line[3:]);return vals[0] if len(vals)==1 else ''
    return ''

def run(*args,env=None,timeout=15):
    return subprocess.run([str(x) for x in args],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True).stdout.strip()

def secret_service_check():
    # Ask the bus daemon only whether the service name has an owner.
    # Do not contact the credential service or log arbitrary command output.
    try:
        owner=run('/usr/bin/gdbus','call','--session',
                  '--dest','org.freedesktop.DBus',
                  '--object-path','/org/freedesktop/DBus',
                  '--method','org.freedesktop.DBus.NameHasOwner',
                  'org.freedesktop.secrets')
        if owner == '(true,)':
            print('Secret Service: (true,) (required for authenticated proxies; can be activated later)')
        elif owner == '(false,)':
            print('Secret Service: (false,) (required for authenticated proxies; can be activated later)')
        else:
            print('WARN: Secret Service not verified')
    except (OSError, subprocess.SubprocessError):
        print('WARN: Secret Service not verified')


def dependencies():
    issues=[]
    def test(label,fn):
        try: need(fn(),label);print('PASS:',label)
        except (ValueError,OSError,subprocess.SubprocessError) as e:issues.append(label);print('MISSING/UNVERIFIED:',label,str(e))
    distro=os_id(); print('OS:',distro,'DESKTOP:',os.environ.get('XDG_CURRENT_DESKTOP','unknown'))
    test('Ubuntu or Arch',lambda:distro in PKGS)
    test('x86_64',lambda:platform.machine()=='x86_64')
    for tool in TOOLS:test(tool,lambda t=tool:shutil.which(t,path=PATH))
    test('Python >= 3.11',lambda:sys.version_info>=(3,11))
    def systemd_version():
        match=re.match(r'systemd (\d+)',run('/usr/bin/systemctl','--version'))
        return match and int(match.group(1))>=257
    test('systemd >= 257 (PrivatePIDs)',systemd_version)
    test('cgroup v2',lambda:run('/usr/bin/findmnt','-n','-o','FSTYPE','--mountpoint','/sys/fs/cgroup')=='cgroup2')
    test('bpffs',lambda:run('/usr/bin/findmnt','-n','-o','FSTYPE','--mountpoint','/sys/fs/bpf')=='bpf')
    test('curl HTTP/2',lambda: 'HTTP2' in run('/usr/bin/curl','-V').split())
    test('GTK4 and Libsecret',lambda:run('/usr/bin/python3','-I','-c','import gi; gi.require_version("Gtk","4.0"); gi.require_version("Secret","1"); from gi.repository import Gtk,Secret; print("OK")')=='OK')
    runtime=Path('/run/user')/str(os.getuid()); display=os.environ.get('WAYLAND_DISPLAY','')
    test('Wayland socket',lambda:os.environ.get('XDG_RUNTIME_DIR')==str(runtime) and re.fullmatch(r'wayland-[0-9]{1,4}',display) and (runtime/display).is_socket())
    test('user session bus',lambda:(runtime/'bus').is_socket())
    secret_service_check()
    try: print('Directory handler:',run('/usr/bin/xdg-mime','query','default','inode/directory') or 'not configured')
    except (OSError,subprocess.SubprocessError):print('WARN: directory handler not verified')
    return issues

def package_plan(distro=None):
    distro=distro or os_id();need(distro in PKGS,'Unsupported distro')
    if distro=='ubuntu':return [['/usr/bin/sudo','/usr/bin/apt-get','update'],['/usr/bin/sudo','/usr/bin/apt-get','install',*PKGS[distro]]]
    return [['/usr/bin/sudo','/usr/bin/pacman','-Syu','--needed',*PKGS[distro]]]

def project_path(value):
    p=Path(value).expanduser().resolve()
    # The controller still requires a physical path in its restricted grammar.
    need(re.fullmatch(r'/[A-Za-z0-9_./-]+',str(p)) and p!=Path('/'),'Project requires a physical absolute path without spaces')
    return p


def default_project():
    """Use this checkout, or its verified live parent (legacy nested checkout)."""
    if any(os.path.lexists(HERE/name) for name in ('VERSION',MARK,CHECKOUT_MARK)):
        return HERE
    parent=HERE.parent
    version=h.read_local(parent/'VERSION')
    if version is not None and version[0] in (OLD,NEW):
        inspect(parent)
        return parent
    return HERE


def checkout_pending(project):
    """Recognize only this checkout and an exact, recoverable initial staging."""
    need(project==HERE,'Not the source checkout')
    h.owned_dir(project)
    marker=h.read_local(project/CHECKOUT_MARK)
    if marker is not None:
        need(json.loads(marker[0])=={'origin':'checkout-staging','uid':os.getuid()},'Invalid checkout staging marker')
    need(not os.path.lexists(project/MARK),'Checkout already staged')
    for source in sorted((HERE/'payload').iterdir()):
        target=project/source.name
        if not os.path.lexists(target):continue
        need(marker is not None,'Existing path; refusing to merge: '+str(target))
        if source.is_dir():
            need(rc2.entries(target)==rc2.entries(source),'Interrupted checkout source differs: '+str(target))
            for path in source.rglob('*'):
                if path.is_file() and path.stat().st_mode&0o100:
                    need((target/path.relative_to(source)).stat().st_mode&0o100,'Missing executable bit: '+str(target/path.relative_to(source)))
        else:
            value=h.read_local(target)
            expected=NEW if source.name=='VERSION' else source.read_bytes()
            need(value is not None and value[0]==expected,'Interrupted checkout source differs: '+str(target))
            need(not source.stat().st_mode&0o100 or value[1]&0o100,'Missing executable bit: '+str(target))
    for name in DATA:
        target=project/name
        if not os.path.lexists(target):continue
        need(marker is not None,'Existing data path; refusing to merge: '+str(target))
        h.owned_dir(target)
        need(not any(target.iterdir()),'Data present before initial staging completed: '+str(target))
    return True


def publish_no_replace(source,target):
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.renameat2(-100,os.fsencode(source),-100,os.fsencode(target),1):
        raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    h.syncdir(target.parent)


def fresh_checkout(project):
    """Stage a verified payload inside the chosen checkout; never replace files."""
    checkout_pending(project)
    if not os.path.lexists(project/CHECKOUT_MARK):
        h.write(project/CHECKOUT_MARK,(json.dumps({'origin':'checkout-staging','uid':os.getuid()}).encode()+b'\n',0o600))
    with tempfile.TemporaryDirectory(prefix='.cf6-checkout-',dir=project) as tmp:
        stage=Path(tmp)/'project';shutil.copytree(HERE/'payload',stage)
        for path in (stage,*stage.rglob('*')):
            path.chmod(0o700 if path.is_dir() or path.stat().st_mode&0o100 else 0o600)
        h.write(stage/'VERSION',(NEW,0o600))
        for name in DATA:(stage/name).mkdir(mode=0o700)
        inspect(stage)
        for path in sorted(stage.iterdir()):
            checkout_pending(project)
            target=project/path.name
            if not os.path.lexists(target):publish_no_replace(path,target)
        inspect(project)
        h.write(project/MARK,(json.dumps({'origin':'fresh','uid':os.getuid()}).encode()+b'\n',0o600))
        inspect(project)
        h.write(project/CHECKOUT_MARK,None)
    print('PASS: fresh application staged in checkout:',project)


def inspect(project):
    h.owned_dir(project)
    from project_paths import layout_version
    if layout_version(project)==2:
        import release_lifecycle
        release_lifecycle.inspect(project)
        return h.read_local(project/'VERSION'), True
    ver=h.read_local(project/'VERSION');need(ver is not None and ver[0] in (OLD,NEW),'Expected RC2 or RC3 VERSION')
    # Match one complete source revision, never a mixture of old/new hashes.
    # The layout-2 code is present for offline testing only; OneShot must not
    # activate it before the privileged runtime and data migration are ready.
    need(layout_version(project)==1,'Layout 2 migration is not enabled in this installer candidate')
    revisions=[rc2.M['payload'],rc2.M['legacy_payload'],*rc2.M.get('previous_payloads',[])]
    files={rel:h.read_local(project/rel) for rel in set().union(*revisions) if rel!='VERSION'}
    def matches(expected):
        return all(files[rel] is not None and h.digest(files[rel][0])==digest
                   for rel,digest in expected.items() if rel!='VERSION') and all(
                   files[rel] is None for rel in set(files)-set(expected))
    need(any(matches(revision) for revision in revisions),'Unexpected installed source revision (modified or mixed payload)')
    for rel,value in files.items():
        if value is None:continue
        source=HERE/'payload'/rel
        want_exec=source.exists() and source.stat().st_mode&0o100
        # RC2 preserved the old mode of this Python compatibility bridge.
        need(rel==LEGACY_BRIDGE or not want_exec or value[1]&0o100,'Missing executable bit: '+rel)
    marker=h.read_local(project/MARK)
    if marker is not None:
        need(json.loads(marker[0])=={'origin':'fresh','uid':os.getuid()},'Invalid fresh-install marker')
        need(ver[0]==NEW,'Fresh project cannot be rolled back to RC2')
    return ver,marker is not None

def fresh(project):
    if project==HERE:
        fresh_checkout(project);return
    h.owned_dir(project.parent)
    need(not os.path.lexists(project),'Target already exists; no files replaced')
    with tempfile.TemporaryDirectory(prefix='.cf6-rc3-',dir=project.parent) as tmp:
        stage=Path(tmp)/'project';shutil.copytree(HERE/'payload',stage)
        for p in (stage,*stage.rglob('*')):
            p.chmod(0o700 if p.is_dir() or p.stat().st_mode&0o100 else 0o600)
        h.write(stage/'VERSION',(NEW,0o600))
        for name in DATA:(stage/name).mkdir(mode=0o700)
        h.write(stage/MARK,(json.dumps({'origin':'fresh','uid':os.getuid()}).encode()+b'\n',0o600))
        h.write(stage/'README-install.txt',((HERE/'README.md').read_bytes(),0o600))
        inspect(stage)
        # Atomic no-replace publish: no merge with unrelated projects.
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.renameat2(-100,os.fsencode(stage),-100,os.fsencode(project),1):raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
        h.syncdir(project.parent)
    print('PASS: fresh application staged:',project)

def change(project,action):
    old,isfresh=inspect(project);need(not isfresh,'Fresh installation has no RC2 rollback')
    target=NEW if action=='upgrade' else OLD
    if old[0]==target:print('PASS: requested version already selected');return
    h.backup(project,{'VERSION':old})
    try:
        h.write(project/'VERSION',(target,old[1]))
        need(inspect(project)[0][0]==target,'Version change verification failed')
    except BaseException:
        h.write(project/'VERSION',old);raise
    print('PASS: version selected:',target.decode().strip())

def load_private(project):
    path=project/'app/core/private-flatpak.py'
    spec=importlib.util.spec_from_file_location('cf_private_install',path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

def flatpak_verify(project):
    mod=load_private(project);store,env=mod.store_env();mod.verify(store,env);print('PASS: independent Firefox and runtime:',store)

def flatpak_install(project):
    # Only for a known, verified application tree; never call default installation.
    inspect(project)
    home=Path(pwd.getpwuid(os.getuid()).pw_dir)
    store=home/LEGACY_FLATPAK
    need(store.resolve()==store,'Private store path contains symlink')
    xdg=Path(os.environ.get('XDG_DATA_HOME') or home/'.local/share')
    ordinary=(xdg/'flatpak').resolve();default=(home/'.local/share/flatpak').resolve()
    for p in (ordinary,default):need(not (p==store or p in store.parents or store in p.parents),'Private store overlaps ordinary store')
    new_store=not os.path.lexists(store)
    if new_store:store.mkdir(mode=0o700,parents=True)
    mod=load_private(project);store,env=mod.store_env()
    try:mod.verify(store,env);print('PASS: private Firefox already installed');return
    except (OSError,ValueError,subprocess.SubprocessError):pass
    env={**env,'LC_ALL':'C.UTF-8'}
    fp='/usr/bin/flatpak'
    remotes='' if new_store else run(fp,'remotes','--user','--columns=name,url',env=env)
    if remotes:
        need(all(line.split()==['flathub','https://dl.flathub.org/repo/'] or line.split()==['flathub','https://dl.flathub.org/repo'] for line in remotes.splitlines()),'Unrecognized private remote; refusing to modify')
    else:
        subprocess.run([fp,'remote-add','--user','--if-not-exists','flathub','https://dl.flathub.org/repo/flathub.flatpakrepo'],env=env,check=True)
    subprocess.run([fp,'install','--user','flathub',mod.REF],env=env,check=True)
    mod.verify(store,env);print('PASS: independent Flatpak installed')

def live_check(project):
    for name,digest in rc2.M['live_root'].items():
        state,msg=baseline.compare(baseline.ROOT_LIB/name,digest,0,True);need(state=='PASS','Root source differs: '+name+' '+msg)
    baseline.safe_regular(baseline.ROOT_LIB/'filter.o',0,True)
    baseline.ping()
    exe=baseline.command('/usr/bin/systemctl','show','castom-firefoxd.service','-p','ExecStart','--value')
    need(str(baseline.ROOT_LIB/'daemon.py') in exe,'Unexpected controller service path')
    flatpak_verify(project)

def desktop_module(project):
    source=project/'app/ui/desktop_entries.py'
    spec=importlib.util.spec_from_file_location('cf_desktop_verify',source)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod


def verify_no_desktop(project, wanted=()):
    """Independently verify owned entries are absent; retain foreign entries."""
    import release_lifecycle
    mod=desktop_module(project)
    apps=mod.data_home()/'applications'
    if not os.path.lexists(apps):
        return
    st=apps.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o022,
         'Unsafe applications directory: '+str(apps))
    # XDG_DATA_HOME or an ancestor of it may be a legitimate user symlink.
    # Resolve the directory, never the launcher itself.
    apps=apps.resolve()
    marker=mod.owner(project).encode()
    profiles=(mod.profile_entry_paths(apps) if hasattr(mod,'profile_entry_paths')
              else apps.glob(mod.PREFIX+'*.desktop'))
    for path in [apps/(mod.APP+'.desktop'),*profiles]:
        if path.name in wanted:
            continue
        value=release_lifecycle.read_source(path)
        need(value is None or marker not in value[0].splitlines(),
             'Owned desktop entry remains: '+str(path))


def verify_desktop(project):
    # Inspect the exact files generated by the verified live launcher module,
    # not the checkout's payload paths or a hard-coded XDG directory.
    source=project/'app/ui/desktop_entries.py'
    mod=desktop_module(project)
    base=mod.data_home();apps=base/'applications';marker=mod.owner(project)
    canonical=project/'app/ui/desktop_action.py'
    command=shlex.split(mod.command(project,'manager'))
    need(len(command)==3 and command[0]=='/usr/bin/python3' and command[2]=='manager','Unexpected manager command')
    target=Path(command[1])
    need(target in (canonical,project/LEGACY_BRIDGE),'Unexpected launcher target')
    for path in (target,canonical,project/'app/ui/manager.py',project/'app/core/client.py'):
        baseline.safe_regular(path,os.getuid())
    if hasattr(mod,'wanted_entries'):
        wanted=mod.wanted_entries(project,base)
    else:
        # Exact older payloads may still use the unqualified profile IDs.
        wanted={mod.APP+'.desktop':mod.entry(project,base=base)}
        wanted.update({mod.PREFIX+n+'.desktop':mod.entry(project,n,base) for n in mod.profile_names(project)})
    for name,expected in wanted.items():
        path=apps/name
        need(mod.read_owned(path,marker),'Missing desktop entry: '+str(path))
        need(path.read_bytes()==expected.encode(),'Unexpected desktop entry contents: '+str(path))
        print('PASS: desktop entry:',path)
    verify_no_desktop(project, wanted)
    for icon in (mod.icons_for(project) if hasattr(mod, 'icons_for') else mod.ICONS):
        path=mod.icon_path(base,icon);st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid(),'Unsafe desktop icon: '+str(path))
        need(path.read_bytes()==(source.parent/'icons'/(icon+'.png')).read_bytes(),'Unexpected desktop icon contents: '+str(path))
        print('PASS: desktop icon:',path)
    print('PASS: launcher target:',target)
    print('PASS: manager and',len(wanted)-1,'profile launcher paths verified')
    return len(wanted)-1

def desktop(project,action,*,allow_pending=False):
    if allow_pending:
        import release_lifecycle
        release_lifecycle.inspect(project,allow_pending=True)
    else:inspect(project)
    subprocess.run(['/usr/bin/python3','-B',project/'app/ui/desktop_entries.py',action],check=True)
    if action=='sync':verify_desktop(project)
    elif action=='uninstall':verify_no_desktop(project)

def check_sing_box(project,binary):
    inspect(project);flatpak_verify(project)
    spec=importlib.util.spec_from_file_location('cf_offline',project/'app/updates/offline_sandbox.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    before=baseline.sha(binary);print('PASS: sandboxed sing-box version:',mod.version(binary))
    mod.run(binary,'check',project/'system/controller/dns-template.json');print('PASS: offline template check')
    need(before==baseline.sha(binary),'Binary changed during check')
    return before

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--installer-version',action='version',version='Castom Firefox installer 6.1.1 (application 6.1.1)')
    g=p.add_mutually_exclusive_group(required=False)
    for opt in ('plan','data-plan','install','prepare-fresh','activate-fresh','check','upgrade','recover','rollback','fresh','flatpak','install-librewolf','desktop','remove-launchers','deactivate','reactivate','dependencies','install-deps','test','test-universal','regression','prepare-sing-box'):
        g.add_argument('--'+opt,dest='action',action='store_const',const=opt)
    p.add_argument('--replace-legacy', metavar='OLD_PROJECT');p.add_argument('--project');p.add_argument('--binary');p.add_argument('--sha256');a=p.parse_args()
    a.action=a.action or 'install'
    need(os.getuid()!=0,'Run as normal desktop user; use system-setup.py for explicit root operations');os.umask(0o077)
    rc2.verify_package()
    if a.action in ('test','test-universal','regression'):
        tests={'test':'test_installer.py','test-universal':'test_universal.py','regression':'test_current.py'}
        target=HERE/tests[a.action]
        need(target.is_file(),'Development tests are in the source checkout; run python3 -B run_tests.py there')
        os.execv(sys.executable,[sys.executable,'-B',str(target)])
    if a.action=='dependencies':
        for command in package_plan():print(shlex.join(command))
        return
    if a.action=='install-deps':
        commands=package_plan()
        for command in commands:print(shlex.join(command),flush=True)
        need(input('Install listed packages (Arch: full system upgrade)? Type INSTALL: ')=='INSTALL','Cancelled')
        for command in commands:subprocess.run(command,check=True)
        if os_id()=='arch':
            print('PENDING: Arch full upgrade completed. Reboot if needed, then rerun the installer.')
            raise SystemExit(75)
        return
    import release_lifecycle
    project=project_path(a.project if a.project is not None else release_lifecycle.default_project())
    need(a.replace_legacy is None or a.action in ('plan','install'),
         '--replace-legacy is only meaningful with --plan or --install')
    if a.action=='activate-fresh':
        import fresh_activate
        need(a.project is not None and a.sha256 is not None and a.binary is None,
             '--activate-fresh requires --project and --sha256, not --binary')
        project=project_path(a.project)
        need(input('Activate prepared layout-2 deployment? Type ACTIVATE: ')=='ACTIVATE','Cancelled')
        fresh_activate.activate(project,a.sha256)
        return
    if a.action in ('prepare-fresh','fresh'):
        import fresh_install
        need(input('Prepare separate layout-2 deployment? Type PREPARE: ')=='PREPARE','Cancelled')
        fresh_install.prepare(project,a.binary,a.sha256)
        return
    if a.action in ('plan','install'):
        import release_install
        release_install.install(project,a.binary,a.sha256,
                                old=project_path(a.replace_legacy) if a.replace_legacy else None,
                                plan=a.action=='plan');return
    if a.action=='recover':
        import application_update
        application_update.recover(project);return
    if a.action=='data-plan':
        import data_layout
        need(data_layout.report(project),'Data inventory requires review; no files changed');return
    if a.action=='check':
        problems=dependencies()
        from project_paths import layout_version
        if project.exists() and layout_version(project)==2:
            release_lifecycle.check(project)
            need(not problems,'Missing or unverified requirements: '+', '.join(problems))
            return
        if project==HERE and not os.path.lexists(project/MARK) and (os.path.lexists(project/CHECKOUT_MARK) or not os.path.lexists(project/'VERSION')):
            checkout_pending(project);print('PENDING: fresh checkout deployment:',project)
        elif project.exists():
            v,isfresh=inspect(project);print('STATE:',v[0].decode().strip(),'FRESH:',isfresh)
            if baseline.ROOT_LIB.exists():live_check(project);print('PASS: controller and private deployment')
            else:print('PENDING: fresh controller installation')
        else:print('PENDING: fresh target does not exist:',project)
        need(not problems,'Missing or unverified requirements: '+', '.join(problems));print('PASS: read-only installer check');return
    from project_paths import layout_version
    if project.exists() and layout_version(project)==2:
        if a.action=='upgrade':
            import application_update
            application_update.upgrade(project);return
        if a.action in ('deactivate','reactivate'):
            release_lifecycle.control(project,a.action=='reactivate');return
        if a.action=='rollback':
            raise ValueError('Use --recover for an interrupted application update; component rollback is in Manager > Updates')
        if a.action=='prepare-sing-box':
            raise ValueError('Manage installed sing-box through Manager > Updates; --prepare-sing-box is a legacy action')
        if a.action in ('desktop','remove-launchers'):
            with h.lock():
                rc2.idle(project);release_lifecycle.inspect(project)
                if a.action=='desktop':
                    state=release_lifecycle.verify_controller(project)
                    need(state['active'] or state['enabled'],
                         'Controller deactivated; use --reactivate to restore launchers')
                desktop(project,'sync' if a.action=='desktop' else 'uninstall')
            return
        if a.action=='install-librewolf':
            need(a.binary is None and a.sha256 is None,
                 'Optional browser does not accept a custom binary')
            import fresh_flatpak
            with h.lock():
                rc2.idle(project)
                release_lifecycle.inspect(project,current=True)
                fresh_flatpak.install(project,browser='librewolf')
                print('PASS: independent LibreWolf prepared; select LibreWolf when creating a new profile')
            return
        if a.action=='flatpak':
            import fresh_flatpak
            with h.lock():
                rc2.idle(project);inspect(project);fresh_flatpak.install(project)
            return
    if a.action=='install-librewolf':
        raise ValueError('Optional browser requires the current layout-2 deployment')
    if a.action=='prepare-sing-box':
        need(a.binary,'Specify --binary /absolute/path/to/trusted/sing-box')
        binary=Path(a.binary).resolve(strict=True)
        digest=check_sing_box(project,binary)
        print('SHA256:',digest);print('Use explicit sudo command:');print(shlex.join(['sudo','/usr/bin/python3','-I',str(HERE/'system-setup.py'),'install',str(project),str(binary),digest]));return
    with h.lock():
        rc2.idle(project)
        if a.action in ('upgrade','rollback'):
            inspect(project);live_check(project);rc2.idle(project);change(project,a.action)
        elif a.action=='flatpak':flatpak_install(project)
        elif a.action in ('deactivate','reactivate'):
            inspect(project)
            word='DEACTIVATE' if a.action=='deactivate' else 'REACTIVATE'
            need(input(f'{word} Castom Firefox controller and launchers, keep all data? Type {word}: ')==word,'Cancelled')
            subprocess.run(['/usr/bin/sudo','/usr/bin/python3','-I',str(HERE/'system-setup.py'),'disable' if a.action=='deactivate' else 'enable',str(project)],check=True)
            desktop(project,'uninstall' if a.action=='deactivate' else 'sync')
        elif a.action in ('desktop','remove-launchers'):desktop(project,'sync' if a.action=='desktop' else 'uninstall')

if __name__=='__main__':
    try:main()
    except (KeyboardInterrupt,EOFError):raise SystemExit('CANCELLED: rerun the installer to inspect actual state')
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:raise SystemExit('ERROR: '+str(e))
