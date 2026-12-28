#!/usr/bin/env python3
"""One interactive 6.1.1 candidate qualification; never publishes a release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

CHECKOUT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CHECKOUT))
from experiments.udp import check_managed as live
from experiments.udp import check_fault as fault
from browser_model import browser_from_config
from network_mode import check_active_status, network_mode

VERSION = '6.1.1'
CACHE = Path('/var/cache/castom-firefoxd/trusted')
NAME = re.compile(r'[a-z][a-z0-9-]{0,19}')
REFS = ('firefox', 'librewolf')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, timeout=60, capture=False):
    result = subprocess.run([str(x) for x in args], check=True, timeout=timeout,
                            text=True, stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else None


def confirm(message, word='YES'):
    print('\n' + message, flush=True)
    require(input(f'Type {word} to continue: ').strip() == word,
            'Operator did not confirm; acceptance not completed')


def sha(path):
    require(path.is_file() and not path.is_symlink(), 'Missing or unsafe file: '+str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(project):
    """Compare managed configuration bytes, not browser caches or access times."""
    items = {}
    base = project/'data'
    for folder in ('profiles', 'archives'):
        for directory in sorted((base/folder).iterdir()):
            if directory.name.startswith('.') or not directory.is_dir():
                continue
            config = directory/'config.json'
            require(not directory.is_symlink(), 'Unexpected profile directory symlink')
            c = json.loads(config.read_text())
            for path in (config, directory/'sing-box-dns.json',
                         directory/'home'/browser_from_config(c).profile_directory/'user.js'):
                items[str(path.relative_to(base))] = sha(path)
    for folder in ('proxies', 'dns', 'config'):
        for path in sorted((base/folder).rglob('*.json')):
            if not any(part.startswith('.') for part in path.relative_to(base).parts):
                items[str(path.relative_to(base))] = sha(path)
    return items


def pair(cli):
    p = live.read_json('controller', cli, 'ping')
    values = tuple(p.get(k) for k in ('active_sha256', 'previous_sha256'))
    require(isinstance(values[0], str) and re.fullmatch(r'[0-9a-f]{64}', values[0])
            and (values[1] is None or isinstance(values[1], str)
                 and re.fullmatch(r'[0-9a-f]{64}', values[1])),
            'Invalid authorized sing-box binary pair')
    return values


def config(project, name, browser, mode=None, udp=None):
    target = project/'data/profiles'/name
    c = json.loads((target/'config.json').read_text())
    require(browser_from_config(c).key == browser, name+' wrong browser type')
    require(mode is None or c.get('network_mode','socks') == mode, name+' wrong network mode')
    require(udp is None or c.get('udp_mode','off') == udp, name+' wrong UDP mode')
    home = target/'home'
    require(home.resolve() == home and (home/browser).is_dir()
            and (home/browser).resolve() == home/browser,
            name+' invalid managed home')
    run(sys.executable, '-E', '-s', '-B', project/'app/core/profile.py', 'prefs', name)
    return c, home


def status(cli, name, c, browser):
    s = live.read_json(name+' status', cli, 'status', name)
    check_active_status(c, s)
    require(s.get('browser') == browser and s.get('browser_verified_at_start') is True
            and live.HOOKS <= set(s.get('bpf','').split()),
            name+' missing selected browser startup proof or BPF')
    return s


def portal_directory(generation):
    require(re.fullmatch(r'[0-9a-f]{24}', generation), 'Invalid LibreWolf generation')
    return Path('/run/castom-firefox-lw-' + generation)


def verify_portal_files(directory, expected):
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700 and directory.resolve() == directory,
            'Unsafe or missing LibreWolf portal directory')
    bus = directory/'bus'
    require(bus.is_socket() and not bus.is_symlink() and bus.lstat().st_uid == os.getuid(),
            'Missing private LibreWolf bus')

    def private_file(name):
        p = directory/name
        info = p.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077, 'Unsafe portal proof: ' + name)
        return p

    private_file('guard-proof')
    require(json.loads(private_file('context.json').read_text()) == expected,
            'Portal context does not match the managed deployment and namespace')
    decoders = []
    for path in directory.glob('decoder-*'):
        private_file(path.name)
        require(path.name in ('decoder-glycin-image-rs', 'decoder-glycin-svg'),
                'Unexpected decoder proof')
        decoders.append(path.name.removeprefix('decoder-'))
    require(decoders, 'No guarded Glycin invocation observed')
    return sorted(decoders)


def portal_proof(project, cli, name, c):
    # Missing network_mode in an active SOCKS status is intentional.
    initial = status(cli, name, c, 'librewolf')
    generation = fault.generation(name)
    require(initial.get('namespace') == 'castom-firefox4-' + name, 'LibreWolf namespace mismatch')
    ns = live.namespace_id(initial['namespace'], name)
    fp = project/'app/core/private-flatpak.py'
    def info(option, ref):
        return run(sys.executable, '-I', '-B', fp, 'info', '--user', option, ref,
                   capture=True)
    ref = 'app/io.gitlab.librewolf-community/x86_64/stable'
    runtime = info('--show-runtime', ref).removeprefix('runtime/')
    match = re.fullmatch(r'org\.freedesktop\.Platform/x86_64/([A-Za-z0-9._-]+)', runtime)
    require(match is not None, 'Unexpected LibreWolf runtime')
    expected = dict(store=run(sys.executable, '-I', '-B', fp, 'store-path', capture=True),
                    app=info('--show-commit', ref),
                    runtime=info('--show-commit', 'runtime/'+runtime),
                    version=match[1], netns=ns)
    require(all(re.fullmatch(r'[0-9a-f]{64}', expected[key]) for key in ('app','runtime')),
            'Invalid managed deployment commit')
    decoders = verify_portal_files(portal_directory(generation), expected)
    status(cli, name, c, 'librewolf')
    require(fault.generation(name) == generation, 'LibreWolf generation changed during proof')
    print('PASS: '+name+' '+network_mode(initial)+' private portal, exact deployment and guarded '+', '.join(decoders))
    return generation


def idle_all(project, cli):
    for path in sorted((project/'data/profiles').glob('*/config.json')):
        name = path.parent.name
        require(NAME.fullmatch(name), 'Invalid profile name')
        run(cli, 'idle', name)


def previous_portal_generation(name):
    """Recover the last verified portal generation from this boot's journal."""
    require(NAME.fullmatch(name), 'Invalid profile name')
    message = 'PASS: private LibreWolf portal and denied arbitrary spawn verified'
    pattern = re.compile(r'castom-firefox4-browser-'+name+r'-([0-9a-f]{24})\.service')
    rows = run('/usr/bin/sudo','-n','/usr/bin/journalctl','--boot','--no-pager',
               '--output=json','--reverse','--grep=^'+message+'$',
               timeout=30,capture=True)
    for line in rows.splitlines():
        entry = json.loads(line)
        unit = entry.get('_SYSTEMD_UNIT')
        match = pattern.fullmatch(unit) if isinstance(unit,str) else None
        if match and entry.get('MESSAGE') == message:
            token = match[1]
            # If a session is still being reaped, it must be this generation.
            marker = '/run/castom-firefoxd/runs/'+name+'/unit-generation'
            if subprocess.run(['/usr/bin/sudo','-n','/usr/bin/test','-e',marker],
                              timeout=5).returncode == 0:
                require(fault.generation(name)==token,'Previous LibreWolf generation mismatch')
            print('PASS: previous verified LibreWolf generation '+token)
            return token
    raise RuntimeError(name+' previous portal generation not found in current boot journal; '
                       'cannot attest retirement without the previous generation')


def privileged_test(*args):
    return subprocess.run(['/usr/bin/sudo','-n','/usr/bin/test',*args],
                          capture_output=True,text=True,timeout=5).returncode == 0


def cleanup_pending(cli, name, mode, portal_generation):
    pending = []
    result = subprocess.run([str(cli),'idle',name],capture_output=True,text=True,timeout=15)
    if result.returncode:
        pending.append('idle: '+(result.stderr.strip() or result.stdout.strip()
                                 or 'exit '+str(result.returncode)))
    for path in ('/run/castom-firefoxd/runs/'+name,
                 '/sys/fs/bpf/castom_firefoxd/'+name):
        if not privileged_test('!','-e',path):
            pending.append(path+' not confirmed absent')
    ns = 'castom-firefox4-'+name
    path = '/run/netns/'+ns
    retained = False
    if not privileged_test('!','-e',path):
        # SOCKS intentionally retains its empty loopback namespace; TUN must
        # delete its controller-owned namespace. Neither may retain processes.
        if mode=='socks' and privileged_test('-e',path):
            try:
                pids = run('/usr/bin/sudo','-n','ip','netns','pids',ns,timeout=5,capture=True)
                links = json.loads(run('/usr/bin/sudo','-n','ip','-n',ns,'-j','link','show',
                                       timeout=5,capture=True))
                retained = not pids and [link['ifname'] for link in links]==['lo']
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
                retained = False
        if not retained:
            pending.append(path+(' not confirmed absent' if mode=='tun' else
                                 ' not absent or verified empty SOCKS namespace'))
    if portal_generation is not None:
        portal = portal_directory(portal_generation)
        if os.path.lexists(portal):
            pending.append(str(portal)+' still exists')
        for part in (*fault.NETWORK,'browser'):
            unit = f'castom-firefox4-{part}-{name}-{portal_generation}.service'
            try:
                state = fault.state(unit)
                if state!='inactive':
                    pending.append(unit+' state='+state)
            except (RuntimeError,subprocess.SubprocessError) as exc:
                pending.append(str(exc))
    return pending, retained


def removed(cli, name, seconds=30, *, mode='tun', portal_generation=None):
    require(NAME.fullmatch(name) and mode in ('socks','tun'), 'Invalid cleanup target')
    if portal_generation is not None:
        portal_directory(portal_generation)
    end = time.monotonic()+seconds
    while True:
        pending,retained = cleanup_pending(cli,name,mode,portal_generation)
        if not pending:
            print('PASS: '+name+' '+('empty loopback-only SOCKS namespace retained'
                                    if retained else 'namespace removed')+
                  '; session and BPF resources removed'+
                  ('; previous units inactive and private portal runtime removed' if portal_generation else ''))
            return
        require(time.monotonic()<end, name+' cleanup not confirmed: '+'; '.join(pending))
        time.sleep(1)



def cleanup_diagnostics(name, generation):
    """Read-only, generation-scoped diagnostics; never stop or kill a unit."""
    require(NAME.fullmatch(name), 'Invalid diagnostic profile name')
    portal_directory(generation)
    print('========== CLEANUP DIAGNOSTICS ==========',flush=True)
    for part in (*fault.NETWORK,'browser'):
        unit = f'castom-firefox4-{part}-{name}-{generation}.service'
        print(unit,flush=True)
        subprocess.run(['/usr/bin/systemctl','show','--no-pager',
                        '-p','LoadState','-p','ActiveState','-p','SubState','-p','Result',
                        '-p','MainPID','-p','ExecMainCode','-p','ExecMainStatus',
                        '-p','ControlGroup','-p','TasksCurrent','-p','ExitType',unit],
                       timeout=5,check=False)
    ns = 'castom-firefox4-'+name
    if privileged_test('-e','/run/netns/'+ns):
        rows = run('/usr/bin/sudo','-n','ip','netns','pids',ns,timeout=5,capture=True)
        pids = rows.split()
        require(all(p.isdecimal() and int(p)>0 for p in pids), 'Invalid namespace PID list')
        print('Namespace process list (no command arguments):',flush=True)
        if pids:
            subprocess.run(['/usr/bin/ps','-p',','.join(pids),
                            '-o','pid,ppid,stat,etime,comm'],timeout=5,check=False)
        else:
            print('empty',flush=True)
    print('Recent controller cleanup notices:',flush=True)
    subprocess.run(['/usr/bin/sudo','-n','/usr/bin/journalctl','--boot','--no-pager',
                    '--unit=castom-firefoxd.service','--output=cat','--lines=15',
                    '--grep=^(Cleanup |Periodic gateway audit )'+name+':'],
                   timeout=15,check=False)


def resume_network_cleanup(project, cli, wolf, fox, generation):
    cw,hw=config(project,wolf,'librewolf','tun','uot-v2')
    cf,hf=config(project,fox,'firefox','tun','off')
    require(cw.get('http3') is True and cw.get('ip_mode')=='ipv4' and hw!=hf,
            'Expected the unchanged qualified LibreWolf and Firefox profiles')
    run('/usr/bin/sudo','-v')
    require(previous_portal_generation(wolf)==generation,
            'Recovered LibreWolf generation does not match the previous qualification')
    print('RESUME: previous SOCKS/TUN privacy and failure/recovery checks attested by operator',flush=True)
    print('CHECK: waiting for normal closure of the previous sessions; no unit will be stopped',flush=True)
    try:
        removed(cli,wolf,seconds=90,portal_generation=generation)
    except (RuntimeError,OSError,subprocess.SubprocessError):
        try:
            cleanup_diagnostics(wolf,generation)
        except (RuntimeError,OSError,subprocess.SubprocessError) as exc:
            print('Cleanup diagnostics incomplete: '+str(exc),flush=True)
        raise
    removed(cli,fox,seconds=90)
    idle_all(project,cli)
    print('PASS: preceding network checks retained; both profiles now idle',flush=True)
    return cw


def component_commit(project, browser):
    ref = {'firefox':'app/org.mozilla.firefox/x86_64/stable',
           'librewolf':'app/io.gitlab.librewolf-community/x86_64/stable'}[browser]
    value = run(sys.executable,'-I','-B',project/'app/core/private-flatpak.py',
                'info','--user','--show-commit',ref,capture=True)
    require(re.fullmatch(r'[0-9a-f]{64}',value),'Invalid browser commit')
    return value


def storage_check(project, wolf, clone):
    # All mutations are confined to newly created qualification profiles.
    # An encrypted temporary snapshot is verified and restored to the same
    # clone. No existing profile is ever overwritten.
    code = """
import os, pathlib, secrets, subprocess, sys, tempfile
os.umask(0o077)
project, wolf, clone = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
sys.path[:0] = [str(project/'app'/g) for g in ('core','ui','storage','transfer','updates')]
import clone_profile, backup, manage, profile
base=project/'data/profiles'
marker=secrets.token_hex(16)
filename='cf-qualification-'+marker+'.txt'
source=base/wolf/'home/librewolf'/filename
target=base/clone/'home/librewolf'/filename
assert not (base/clone).exists()
with source.open('x') as out: out.write(marker)
try:
    clone_profile.clone(wolf,clone,downloads=False)
finally:
    source.unlink()
assert target.read_text()==marker
assert profile.load(clone)[0]['browser']=='librewolf'
before=set(manage.ARCHIVE.iterdir())
subprocess.run([sys.executable,'-E','-s','-B',str(project/'app/core/manage.py'),'archive',clone],check=True)
new=set(manage.ARCHIVE.iterdir())-before
assert len(new)==1 and not (base/clone).exists()
subprocess.run([sys.executable,'-E','-s','-B',str(project/'app/core/manage.py'),'restore',new.pop().name],check=True)
assert target.read_text()==marker and profile.load(clone)[0]['browser']=='librewolf'
with tempfile.TemporaryDirectory(prefix='cf-lw-acceptance-') as tmp:
    path=pathlib.Path(tmp)/'test.cfbackup'
    pw=secrets.token_urlsafe(32)
    snapshot=backup.create(path,pw,selected=[clone],archives=False,catalogues=False,settings=False,code=False,cache=False,downloads=False)
    assert backup.read_snapshot(path,pw)==snapshot
    target.write_text('replacement')
    backup.restore_profile(path,pw,clone,clone)
    assert target.read_text()==marker and profile.load(clone)[0]['browser']=='librewolf'
print('PASS: disposable LibreWolf clone, archive/restore and encrypted backup/restore')
"""
    run(sys.executable,'-I','-B','-c',code,project,wolf,clone,timeout=600)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('project',type=Path)
    parser.add_argument('--firefox',default='release-test')
    parser.add_argument('--librewolf',default='lw-rc-test')
    parser.add_argument('--clone',default='lw-rc-copy')
    parser.add_argument('--artifact-dir',required=True,type=Path)
    parser.add_argument('--resume-installed',action='store_true',
                        help='Use the already installed exact 6.1.1 payload and existing SOCKS LibreWolf test profile')
    parser.add_argument('--resume-after-socks',action='store_true',
                        help='With --resume-installed, attest the earlier successful SOCKS browser check,\n'
                             'verify its retired generation, then continue with TUN')
    parser.add_argument('--resume-after-network',action='store_true',
                        help='Resume at cleanup/storage after previously passed network and recovery checks')
    parser.add_argument('--recovered-generation',
                        help='Exact last LibreWolf generation from the previous network qualification')
    parser.add_argument('--previous-http3',choices=('H3','OTHER'),
                        help='Actual HTTP/3 observation recorded by the previous qualification')
    parser.add_argument('--portal-only',action='store_true',
                        help='With --resume-installed, confirm both active profiles and portal without changing anything')
    args=parser.parse_args()
    require(os.getuid()!=0 and sys.stdin.isatty() and sys.stdout.isatty(),
            'Run as desktop user in an interactive terminal')
    require(os.environ.get('XDG_SESSION_TYPE')=='wayland','Wayland session required')
    fox,wolf,clone=args.firefox,args.librewolf,args.clone
    require(len({fox,wolf,clone})==3 and all(NAME.fullmatch(n) for n in (fox,wolf,clone)),
            'Expected distinct valid profile names')
    project=args.project.resolve(strict=True)
    cli=project/'castom-firefox'
    out=args.artifact_dir.expanduser().resolve()
    require(out!=CHECKOUT and CHECKOUT not in out.parents and project not in out.parents
            and out!=project,'Build outside the source checkout and deployment')
    require(project!=CHECKOUT and CHECKOUT not in project.parents
            and project not in CHECKOUT.parents,'Separate source checkout required')
    require((CHECKOUT/'payload/VERSION').read_text().strip()==VERSION,'Wrong candidate source')
    require((project/'data/profiles'/fox/'config.json').is_file(),
            'Existing Firefox TCP-only control profile required')
    modes=(args.portal_only,args.resume_after_socks,args.resume_after_network)
    require(not any(modes) or args.resume_installed, 'Resume options require --resume-installed')
    require(sum(modes)<=1, 'Conflicting resume options')
    if args.resume_after_network:
        require(args.recovered_generation is not None and args.previous_http3 is not None,
                'Network resume requires the exact recovered generation and previous HTTP/3 result')
        portal_directory(args.recovered_generation)
    else:
        require(args.recovered_generation is None and args.previous_http3 is None,
                'Previous generation/HTTP/3 options require --resume-after-network')
    if args.resume_installed:
        require((project/'data/profiles'/wolf/'config.json').is_file(),
                'Existing disposable LibreWolf profile required')
        from release_lifecycle import inspect
        require(inspect(project,current=True)['version']==VERSION, 'Exact installed payload required')
    if not args.portal_only:
        for name in ((clone,) if args.resume_installed else (wolf,clone)):
            require(not os.path.lexists(project/'data/profiles'/name),
                    'Choose unused disposable qualification names: '+name)
    if not args.portal_only:
        from build_release import build
        artifact=build(CHECKOUT,out)
        receipt=json.loads(artifact.with_suffix('.json').read_text())
        print('CANDIDATE:',receipt['source_commit'],receipt['artifact_sha256'],flush=True)
    if args.resume_installed:
        binaries=pair(cli)
    else:
        confirm('Close Manager and every managed browser. This explicitly upgrades the selected deployment '
                +str(project)+' to '+VERSION+' and installs optional LibreWolf. '
                'Use a separate machine/VM if the installed 6.0 must stay untouched. '
                'Have a verified backup before continuing.',word='UPGRADE')
        idle_all(project,cli)
        before=inventory(project)
        binaries=pair(cli)
        run('/usr/bin/sudo','-v')
        # Exercise the exact verified archive, rather than installing from the
        # development checkout. The builder already checks each member's bytes
        # and mode; bind extraction to the receipt digest again.
        require(sha(artifact)==receipt['artifact_sha256'],'Candidate archive changed')
        with tempfile.TemporaryDirectory(prefix='cf-candidate-',dir=out) as stage:
            with tarfile.open(artifact,'r:gz') as archive:
                archive.extractall(stage,filter='data')
            installer=Path(stage)/('castom-firefox-'+VERSION)/'install.sh'
            require(installer.is_file() and not installer.is_symlink(),'Candidate installer missing')
            if run(cli,'version',capture=True)!=VERSION:
                run('bash',installer,'--upgrade','--project',project,timeout=3600)
            run('bash',installer,'--check','--project',project,timeout=300)
            run('bash',installer,'--install-librewolf','--project',project,timeout=7200)
    for key in REFS:
        run(sys.executable,'-I','-B',project/'app/core/private-flatpak.py','verify-browser',key)
    require(run(cli,'version',capture=True)==VERSION,'Installed candidate version mismatch')
    require(sha(CHECKOUT/'runtime-controller/daemon.py')==sha(CACHE/'controller/daemon.py'),
            'Installed controller differs from candidate')
    require(pair(cli)==binaries,'sing-box authorization changed')
    if not args.resume_installed:
        require(inventory(project)==before,'Existing profile, archive or catalogue settings changed')
    run('systemctl','is-active','castom-firefoxd.service')
    run('systemctl','is-enabled','castom-firefoxd.service')
    print('PASS: exact installed candidate and sing-box pair confirmed' if args.resume_installed else
          'PASS: candidate installed; previous profile/configuration bytes and sing-box pair retained')
    if args.resume_after_network:
        cw=resume_network_cleanup(project,cli,wolf,fox,args.recovered_generation)
        h3=args.previous_http3
        print('BROWSER HTTP/3 (previous observation):', 'operator-observed' if h3=='H3' else 'not-confirmed')
    else:
        config(project,fox,'firefox','tun','off')
        if args.resume_installed:
            # The operator already started the two test browsers. No reinstall,
            # migration, or second disposable source profile is needed.
            cw,hw=config(project,wolf,'librewolf',
                         None if args.portal_only else 'socks',
                         None if args.portal_only else 'off')
            cf,hf=config(project,fox,'firefox','tun','off')
            status(cli,fox,cf,'firefox')
            run('/usr/bin/sudo','-v')
            if args.resume_after_socks:
                socks_generation=previous_portal_generation(wolf)
            else:
                socks_generation=portal_proof(project,cli,wolf,cw)
                print('PASS: concurrent managed LibreWolf '+network_mode(cw)+' and Firefox TUN')
                if args.portal_only:
                    print('PASS: read-only managed portal check; existing sessions unchanged')
                    return
                confirm('Confirm the already open LibreWolf SOCKS window can load new HTTPS pages, '
                        'has the expected proxy IP and DNS and no direct IPv6/WebRTC leak. '
                        'This uses the existing dedicated test profile; no reinstall is needed.')
        else:
            confirm(f'Open Manager. Create NEW {wolf}: LibreWolf, working SOCKS5 UoT-capable proxy, '
                    'initially SOCKS mode, UDP off, HTTP/3 off. Launch it. '
                    'Check a new HTTPS page and browserleaks.com/ip (expected proxy IP, configured DNS, '
                    'no direct IPv6/WebRTC leak). Verify LibreWolf branding and close Manager only.')
            cw,hw=config(project,wolf,'librewolf','socks','off')
            run('/usr/bin/sudo','-v')
            socks_generation=portal_proof(project,cli,wolf,cw)
        if args.resume_after_socks:
            print('RESUME: previous SOCKS browser acceptance attested by operator')
        else:
            print('PASS: managed LibreWolf SOCKS startup and operator browser check')
            confirm(f'Close only {wolf}, leave Firefox running if already open. Do not edit the profile yet.')
        run('/usr/bin/sudo','-v')
        removed(cli,wolf,mode='socks',portal_generation=socks_generation)
        if args.resume_after_socks:
            status(cli,fox,cf,'firefox')
            print('PASS: previous SOCKS generation retired; control Firefox still active')
        confirm(f'Edit only {wolf} to TUN + UoT v2, IPv4, HTTP/3 on, using a known '
                'UoT-capable SOCKS5 upstream; launch it and the existing Firefox '+fox+
                '. Close Manager. Check fresh HTTPS, browserleaks.com/dns and /ip in both; '
                'no host DNS or WebRTC leakage. Confirm LibreWolf remains the selected engine.')
        cw,hw=config(project,wolf,'librewolf','tun','uot-v2')
        cf,hf=config(project,fox,'firefox','tun','off')
        require(cw.get('http3') is True and cw.get('ip_mode')=='ipv4' and hw!=hf,
                'Expected distinct profiles and explicit LibreWolf HTTP/3/IPv4 settings')
        status(cli,wolf,cw,'librewolf');status(cli,fox,cf,'firefox')
        run('/usr/bin/sudo','-v')
        tun_generation=portal_proof(project,cli,wolf,cw)
        require(tun_generation!=socks_generation,'LibreWolf session generation reused')
        live.check(cli,wolf,fox,check_off=True)
        print('PASS: selected browser identities and concurrent managed networks')
        print('Open https://cloudflare.com/cdn-cgi/trace in LibreWolf, reload, '
              'and compare the proxy IP. If the origin reports http=http/3, type H3; '
              'otherwise type OTHER (not a confirmed HTTP/3 result).')
        h3=input('H3 or OTHER: ').strip()
        require(h3 in ('H3','OTHER'),'Invalid HTTP/3 observation')
        print('BROWSER HTTP/3:', 'operator-observed' if h3=='H3' else 'not-confirmed')
        confirm('Next test intentionally stops only the disposable LibreWolf TUN unit. '
                'Leave both browsers running.')
        run('/usr/bin/sudo','-v')
        generation=fault.generation(wolf)
        require(generation==tun_generation,'TUN generation changed')
        fault.check_fault(cli,wolf,fox,'tun')
        confirm('In disconnected LibreWolf open a NEW URL: it must fail. '
                'Firefox must remain online. Close LibreWolf only; leave Firefox running.')
        run('/usr/bin/sudo','-v')
        removed(cli,wolf,portal_generation=generation)
        for part in (*fault.NETWORK,'browser'):
            require(fault.state(f'castom-firefox4-{part}-{wolf}-{generation}.service')=='inactive',
                    'Retired LibreWolf unit not inactive')
        status(cli,fox,cf,'firefox')
        confirm('Relaunch LibreWolf using Manager; close Manager only.')
        config(project,wolf,'librewolf','tun','uot-v2')
        status(cli,wolf,cw,'librewolf')
        run('/usr/bin/sudo','-v')
        recovered_generation=portal_proof(project,cli,wolf,cw)
        require(recovered_generation!=generation,'LibreWolf session generation reused')
        live.check_https(wolf,live.snapshot(cli,wolf,'uot-v2'))
        confirm('Close BOTH browsers and Manager for disposable storage and update checks.')
        run('/usr/bin/sudo','-v')
        removed(cli,wolf,portal_generation=recovered_generation);removed(cli,fox);idle_all(project,cli)
    storage_check(project,wolf,clone)
    # The protected update UI requires an encrypted backup. Exercise it when
    # a real newer LibreWolf commit exists, without forcing a downgrade.
    fp=project/'app/core/private-flatpak.py'
    old=component_commit(project,'librewolf')
    fox_commit=component_commit(project,'firefox')
    remote=run(sys.executable,'-I','-B',fp,'remote-info','--user','--show-commit',
               'flathub','app/io.gitlab.librewolf-community/x86_64/stable',
               timeout=90,capture=True)
    require(re.fullmatch(r'[0-9a-f]{64}',remote),'Unknown current LibreWolf remote commit')
    update='not-exercised: no different remote commit'
    if remote!=old:
        confirm('A different LibreWolf commit is available. Use Manager > Updates to '
                'back up and update ONLY LibreWolf. Close Manager and confirm.')
        require(component_commit(project,'librewolf')==remote and
                component_commit(project,'firefox')==fox_commit,'Unexpected browser update')
        confirm(f'Launch ONLY {wolf} with the updated LibreWolf. Verify a new HTTPS page; close Manager only.')
        run('/usr/bin/sudo','-v')
        updated_generation=portal_proof(project,cli,wolf,cw)
        confirm(f'Close {wolf} before rollback.')
        run('/usr/bin/sudo','-v')
        removed(cli,wolf,portal_generation=updated_generation)
        confirm('Use the LibreWolf rollback action in Manager > Updates. Close Manager afterwards.')
        require(component_commit(project,'librewolf')==old and
                component_commit(project,'firefox')==fox_commit,'Unexpected rollback')
        confirm(f'Launch ONLY {wolf} again after rollback and verify fresh HTTPS; close Manager only.')
        run('/usr/bin/sudo','-v')
        rollback_generation=portal_proof(project,cli,wolf,cw)
        require(rollback_generation!=updated_generation,'Component rollback reused generation')
        confirm(f'Close {wolf} to finish component maintenance.')
        run('/usr/bin/sudo','-v')
        removed(cli,wolf,portal_generation=rollback_generation)
        update='passed'
    require(pair(cli)==binaries,'sing-box binary pair changed')
    print('PASS: original Firefox and selected LibreWolf component identities retained')
    print('UPDATE/ROLLBACK:',update)
    print('PASS: 6.1.1 candidate desktop smoke; both qualification profiles retained for review')
    print('EVIDENCE:',json.dumps(dict(version=VERSION,source_commit=receipt['source_commit'],
                     artifact_sha256=receipt['artifact_sha256'],desktop_smoke='passed',
                     installation='source-resume' if args.resume_installed else 'verified-archive',
                     socks_acceptance='operator-confirmed-before-resume' if (args.resume_after_socks or args.resume_after_network) else 'checked',
                     network_acceptance='operator-confirmed-before-resume' if args.resume_after_network else 'checked',
                     final_cleanup='verified-after-resume' if args.resume_after_network else 'checked',
                     browser_http3='operator-observed' if h3=='H3' else 'not-confirmed',
                     librewolf_update_rollback=update),sort_keys=True))
    print('No GitHub release or stable acceptance was published.')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit('FAIL: '+str(exc))
