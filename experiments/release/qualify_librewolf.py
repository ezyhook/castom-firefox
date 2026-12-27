#!/usr/bin/env python3
"""One interactive 6.1 candidate qualification; never publishes a release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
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
from network_mode import check_active_status

VERSION = '6.1-rc1'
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


def idle_all(project, cli):
    for path in sorted((project/'data/profiles').glob('*/config.json')):
        name = path.parent.name
        require(NAME.fullmatch(name), 'Invalid profile name')
        run(cli, 'idle', name)


def removed(cli, name, seconds=30):
    end = time.monotonic()+seconds
    paths = ('/run/netns/castom-firefox4-'+name,
             '/run/castom-firefoxd/runs/'+name,
             '/sys/fs/bpf/castom_firefoxd/'+name)
    while True:
        r = subprocess.run([str(cli),'idle',name], capture_output=True, timeout=15)
        absent = all(subprocess.run(['/usr/bin/sudo','-n','/usr/bin/test','!','-e',p],
                                   timeout=5).returncode == 0 for p in paths)
        if r.returncode==0 and absent:
            print('PASS: '+name+' namespace, session and BPF resources removed')
            return
        require(time.monotonic()<end, name+' cleanup not confirmed')
        time.sleep(1)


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
source=base/wolf/'home/librewolf'/'cf-qualification-marker.txt'
target=base/clone/'home/librewolf'/'cf-qualification-marker.txt'
marker=secrets.token_hex(16)
with source.open('x') as out: out.write(marker)
assert not (base/clone).exists()
clone_profile.clone(wolf,clone,downloads=False)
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
    for name in (wolf,clone):
        require(not os.path.lexists(project/'data/profiles'/name),
                'Choose unused disposable qualification names: '+name)
    from build_release import build
    artifact=build(CHECKOUT,out)
    receipt=json.loads(artifact.with_suffix('.json').read_text())
    print('CANDIDATE:',receipt['source_commit'],receipt['artifact_sha256'],flush=True)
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
    require(inventory(project)==before,'Existing profile, archive or catalogue settings changed')
    run('systemctl','is-active','castom-firefoxd.service')
    run('systemctl','is-enabled','castom-firefoxd.service')
    print('PASS: candidate installed; previous profile/configuration bytes and sing-box pair retained')
    config(project,fox,'firefox','tun','off')
    confirm(f'Open Manager. Create NEW {wolf}: LibreWolf, working SOCKS5 UoT-capable proxy, '
            'initially SOCKS mode, UDP off, HTTP/3 off. Launch it. '
            'Check a new HTTPS page and browserleaks.com/ip (expected proxy IP, configured DNS, '
            'no direct IPv6/WebRTC leak). Verify LibreWolf branding and close Manager only.')
    cw,hw=config(project,wolf,'librewolf','socks','off')
    status(cli,wolf,cw,'librewolf')
    print('PASS: managed LibreWolf SOCKS startup and operator browser check')
    confirm(f'Close {wolf}, edit only its network settings to TUN + UoT v2, IPv4, '
            'HTTP/3 on; launch it and the existing Firefox '+fox+
            '. Close Manager. Check fresh HTTPS, browserleaks.com/dns and /ip in both; '
            'no host DNS or WebRTC leakage. Confirm LibreWolf remains the selected engine.')
    cw,hw=config(project,wolf,'librewolf','tun','uot-v2')
    cf,hf=config(project,fox,'firefox','tun','off')
    require(cw.get('http3') is True and cw.get('ip_mode')=='ipv4' and hw!=hf,
            'Expected distinct profiles and explicit LibreWolf HTTP/3/IPv4 settings')
    status(cli,wolf,cw,'librewolf');status(cli,fox,cf,'firefox')
    run('/usr/bin/sudo','-v')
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
    fault.check_fault(cli,wolf,fox,'tun')
    confirm('In disconnected LibreWolf open a NEW URL: it must fail. '
            'Firefox must remain online. Close LibreWolf only; leave Firefox running.')
    run('/usr/bin/sudo','-v')
    removed(cli,wolf)
    for part in (*fault.NETWORK,'browser'):
        require(fault.state(f'castom-firefox4-{part}-{wolf}-{generation}.service')=='inactive',
                'Retired LibreWolf unit not inactive')
    status(cli,fox,cf,'firefox')
    confirm('Relaunch LibreWolf using Manager; close Manager only.')
    config(project,wolf,'librewolf','tun','uot-v2')
    status(cli,wolf,cw,'librewolf')
    run('/usr/bin/sudo','-v')
    require(fault.generation(wolf)!=generation,'LibreWolf session generation reused')
    live.check_https(wolf,live.snapshot(cli,wolf,'uot-v2'))
    confirm('Close BOTH browsers and Manager for disposable storage and update checks.')
    run('/usr/bin/sudo','-v')
    removed(cli,wolf);removed(cli,fox);idle_all(project,cli)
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
        confirm('Use the LibreWolf rollback action in Manager > Updates. Close Manager afterwards.')
        require(component_commit(project,'librewolf')==old and
                component_commit(project,'firefox')==fox_commit,'Unexpected rollback')
        update='passed'
    print('PASS: original Firefox and selected LibreWolf component identities retained')
    print('UPDATE/ROLLBACK:',update)
    print('PASS: 6.1 candidate desktop smoke; both qualification profiles retained for review')
    print('EVIDENCE:',json.dumps(dict(version=VERSION,source_commit=receipt['source_commit'],
                     artifact_sha256=receipt['artifact_sha256'],desktop_smoke='passed',
                     browser_http3='operator-observed' if h3=='H3' else 'not-confirmed',
                     librewolf_update_rollback=update),sort_keys=True))
    print('No GitHub release or stable acceptance was published.')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit('FAIL: '+str(exc))
