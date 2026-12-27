#!/usr/bin/env python3
"""Interactive, resumable exact-artifact acceptance on Ubuntu/GNOME.

Run as the desktop user. The only network faults target the randomly named
acceptance profile. Never stop the user's proxy service, edit its configuration,
delete an existing profile, publish a tag or infer live evidence from CI.
"""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import tarfile
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SUDO = ('/usr/bin/sudo', '-n')
PARTS = ('tun', 'relay-host', 'relay-netns', 'dns', 'browser')
VALID = {'passed', 'failed', 'not-run', 'inconclusive'}
# A scenario is passed only when every required observation is passed.
REQUIRED = {
    'fresh-install': ('fresh-install', 'default-profiles', 'desktop-launch'),
    'authenticated-proxy': ('authenticated-proxy',),
    'independent-profiles': ('default-profiles', 'storage', 'browser-isolation'),
    'browser-start-stop': ('desktop-launch', 'paired-network', 'cleanup'),
    'dns-ip-modes': ('paired-network', 'dns-browser'),
    'fail-closed': ('upstream-loss', 'fault-tun', 'fault-relay-host', 'fault-relay-netns', 'fault-dns'),
    'backup-restore-transfer': ('storage', 'cleanup'),
    'update-rollback': ('upgrade', 'firefox-update', 'component-update', 'interrupted-update'),
    'reboot-recovery': ('reboot',),
    'deactivate-reactivate': ('deactivate-reactivate',),
    'audio-permissions': ('audio',),
    'network-defaults': ('default-profiles', 'network-mutations', 'host-invariants'),
    'managed-tun': ('paired-network', 'dns-browser', 'fault-tun', 'fault-relay-host', 'fault-relay-netns', 'fault-dns', 'host-invariants'),
    'uot-v2-isolation': ('paired-network', 'incompatible'),
    'udp-destination-policy': ('policy', 'paired-network'),
    'http3-fallback-recovery': ('h3-initial', 'fallback', 'fault-tun', 'h3-recovery'),
    'uot-component-update': ('component-update', 'incompatible'),
}


class Inconclusive(RuntimeError):
    pass


class Pause(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')


def safe_read(path, maximum=4*1024*1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        s = os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                and s.st_nlink == 1 and not s.st_mode & 0o022 and s.st_size <= maximum,
                'Unsafe local file: ' + str(path))
        data = stream.read(maximum+1)
        require(len(data) == s.st_size, 'Local file changed while reading')
        return data


def write_json(path, data):
    fd, temporary = tempfile.mkstemp(prefix='.acceptance-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(temporary).unlink(missing_ok=True)


def aggregate(steps):
    result = {}
    for key, dependencies in REQUIRED.items():
        values = [steps.get(step, 'not-run') for step in dependencies]
        if all(value == 'passed' for value in values):
            result[key] = 'passed'
        elif 'failed' in values:
            result[key] = 'failed'
        elif 'inconclusive' in values:
            result[key] = 'inconclusive'
        else:
            result[key] = 'not-run'
    return result


def ask(prompt):
    """No passwords or addresses are requested. Unknown input never means pass."""
    print('\n' + prompt, flush=True)
    while True:
        response = input('Observed all listed results? [p=pass/f=fail/i=inconclusive/n=not-run/q=pause]: ').strip().lower()
        if response == 'q':
            raise Pause('Paused by operator; repeat the same command to resume.')
        if response in ('p', 'f', 'i', 'n'):
            return {'p': 'passed', 'f': 'failed', 'i': 'inconclusive', 'n': 'not-run'}[response]


def confirm(prompt):
    print('\n' + prompt, flush=True)
    if input('Type CONTINUE to proceed, or press Enter to pause: ').strip() != 'CONTINUE':
        raise Pause('Paused by operator; repeat the same command to resume.')


def capture(*args, timeout=40):
    try:
        return subprocess.check_output([str(x) for x in args], stderr=subprocess.DEVNULL,
                                       timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('Command failed: ' + Path(str(args[0])).name +
                           ' (' + type(exc).__name__ + ')') from None


def git(*args):
    return capture('git', '-C', ROOT, *args).decode().strip()


def environment():
    os_release = platform.freedesktop_os_release()
    desktop = os.environ.get('XDG_CURRENT_DESKTOP', '')
    session = os.environ.get('XDG_SESSION_TYPE', '')
    require(os_release.get('ID') == 'ubuntu' and 'GNOME' in desktop.upper()
            and session == 'wayland', 'Acceptance requires Ubuntu/GNOME/Wayland')
    return '; '.join((os_release.get('PRETTY_NAME', 'Ubuntu'),
                      'kernel ' + platform.release(), platform.machine(),
                      'desktop ' + desktop, 'session ' + session,
                      capture('systemctl', '--version').decode().splitlines()[0],
                      capture('flatpak', '--version').decode().strip()))


def verified_entries(args):
    require(re.fullmatch(r'[0-9a-f]{40}', args.commit)
            and re.fullmatch(r'[0-9a-f]{64}', args.sha256), 'Supply exact commit and archive SHA-256')
    require(git('rev-parse', 'HEAD') == args.commit, 'Checkout HEAD differs from selected candidate')
    require(not git('status', '--porcelain', '--untracked-files=normal'),
            'Candidate checkout must be clean; build data belongs outside it')
    sys.path.insert(0, str(ROOT))
    import build_release
    require(set(REQUIRED) == set(build_release.SCENARIOS), 'Acceptance inventory differs from release gate')
    revision, entries = build_release.source_entries(ROOT)
    require(revision == args.commit, 'Candidate revision changed')
    version = entries['payload/VERSION'][0].decode('ascii').strip()
    require(version == '6.0', 'Use the unpublished final-version 6.0 candidate')
    archive = safe_read(args.archive, 32*1024*1024)
    require(digest(archive) == args.sha256, 'Archive checksum differs from selected CI receipt')
    require(archive == build_release.archive_bytes(entries, version),
            'Archive is not byte-identical to the pinned source checkout')
    return entries, version, archive


def extract(entries, version, data, temporary):
    # Extract the exact verified archive, not the working tree or a reused
    # unpacked directory. Validate each regular member against the Git inventory.
    target = Path(temporary)/'installer'
    target.mkdir(mode=0o700)
    prefix='castom-firefox-'+version+'/'
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        for member in archive:
            if member.isdir():
                continue
            require(member.isfile() and member.name.startswith(prefix),'Unexpected archive member')
            name=member.name[len(prefix):]
            require(name in entries and name not in seen,'Unexpected/duplicate archive member')
            expected,mode=entries[name]
            content=archive.extractfile(member).read()
            require((content,member.mode)==(expected,mode),'Archive member differs from Git inventory')
            path=target/name
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with path.open('xb') as stream:
                stream.write(content)
            path.chmod(0o700 if mode&0o100 else 0o600)
            seen.add(name)
    require(seen==set(entries),'Archive entries missing')
    return target


def private_work(path):
    path = path.absolute()
    require(not path.is_symlink(), 'Report directory must not be a symlink')
    path.mkdir(mode=0o700, parents=False, exist_ok=True)
    path = path.resolve(strict=True)
    s = path.stat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077,
            'Report directory must be owned and private (0700)')
    require(path != ROOT and ROOT not in path.parents, 'Report directory must be outside source checkout')
    return path


class Run:
    def __init__(self, args, version, installed, work):
        self.args = args
        self.project = args.project.resolve()
        self.cli = self.project/'castom-firefox'
        self.install = installed/'install.sh'
        self.installer = installed
        self.work = work
        self.state_path = work/'state.json'
        self.summary_path = work/'summary.json'
        self.log = work/'private.log'
        # State contains a random session ID and hashes, not proxy credentials.
        binding = dict(artifact_sha256=args.sha256, tested_commit=args.commit,
                       version=version, project=str(self.project), mode=args.mode,
                       tester=args.tester)
        if os.path.lexists(self.state_path):
            self.state = json.loads(safe_read(self.state_path))
            require(self.state['binding'] == binding, 'Report belongs to another candidate/project/operator')
            require(re.fullmatch(r'[0-9a-f]{8}', self.state['id']), 'Invalid report session ID')
            require(type(self.state['steps']) is dict and
                    set(self.state['steps'].values()) <= VALID, 'Invalid report step status')
        else:
            self.state = dict(binding=binding, id=secrets.token_hex(4),
                              environment=environment(), steps={}, details={})
        self.steps = self.state['steps']
        self.details = self.state['details']
        self.udp = 'qa-' + self.state['id'] + '-udp'
        self.tcp = 'qa-' + self.state['id'] + '-tcp'
        self.copy = 'qa-' + self.state['id'] + '-copy'
        self.names = (self.udp, self.tcp, self.copy)
        self.data = self.project/'data'
        require(self.work != self.project and self.project not in self.work.parents
                and self.work not in self.project.parents,
                'Keep the report and application directories separate')
        self.save()

    def save(self):
        write_json(self.state_path, self.state)
        b = self.state['binding']
        summary = dict(schema=1, artifact_sha256=b['artifact_sha256'], version=b['version'],
                       tested_commit=b['tested_commit'], supported_platforms=['ubuntu-gnome'],
                       systems={'ubuntu-gnome': dict(tester=b['tester'], tested_at=now(),
                                 environment=self.state['environment'],
                                 evidence='Local private.log; operator observations and step results in summary.json',
                                 scenarios=aggregate(self.steps))},
                       steps=self.steps)
        write_json(self.summary_path, summary)

    def transcript(self, label, args):
        """Forward stdout/stderr to the terminal and a private log, never stdin."""
        print('\n=== ' + label + ' ===', flush=True)
        fd = os.open(self.log, os.O_CREAT | os.O_APPEND | os.O_WRONLY |
                     os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'ab') as log:
            st = os.fstat(log.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                    and st.st_nlink == 1 and not st.st_mode & 0o077, 'Unsafe private log')
            log.write(('\n=== '+label+' '+now()+' ===\n').encode())
            log.flush()
            # No shell expansion, no passwords on arguments, and no captured stdin.
            result = subprocess.Popen([str(x) for x in args], stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT,
                                      env={**os.environ, 'PYTHONUNBUFFERED': '1',
                                           'PYTHONDONTWRITEBYTECODE': '1'})
            marker = b''
            try:
                while True:
                    data = os.read(result.stdout.fileno(), 4096)
                    if not data:
                        break
                    log.write(data)
                    log.flush()
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
                    marker = (marker + data)[-65536:]
                code = result.wait()
            except BaseException:
                # The child shares the terminal's process group; interrupt it
                # rather than abandon a fault helper with a temporary rule.
                if result.poll() is None:
                    result.terminate()
                    try:
                        result.wait(timeout=45)
                    except subprocess.TimeoutExpired:
                        print('WARNING: child did not exit; inspect it before any further operation.', flush=True)
                raise
            finally:
                result.stdout.close()
        if code:
            if b'INCONCLUSIVE:' in marker:
                raise Inconclusive(label + ' inconclusive; see private log')
            raise RuntimeError(label + f' failed (exit {code}); see private log')
        return marker

    def step(self, key, work, critical=False):
        if self.steps.get(key) == 'passed':
            print('PASS (recorded): ' + key, flush=True)
            return True
        if key in self.steps:
            response = input(f'Retry {key} ({self.steps[key]})? [y/N/q]: ').strip().lower()
            if response == 'q':
                raise Pause('Paused by operator')
            if response != 'y':
                if critical:
                    raise Pause('Required prerequisite not passed: ' + key)
                return False
        # A terminated process must never leave a successful attestation.
        self.steps[key] = 'inconclusive'
        self.save()
        print('\n----- ' + key + ' -----', flush=True)
        try:
            value = work() or 'passed'
            require(value in VALID, 'Invalid result')
        except Pause:
            # Remove a step which was not actually attempted from the retry
            # question; interrupted/reboot evidence remains in details.
            self.steps[key] = 'not-run'
            self.save()
            raise
        except Inconclusive as exc:
            value = 'inconclusive'
            print(str(exc), flush=True)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            value = 'failed'
            print('FAIL: ' + str(exc), flush=True)
        self.steps[key] = value
        self.save()
        print(value.upper() + ': ' + key, flush=True)
        if critical and value != 'passed':
            raise Pause('Stop at failed prerequisite; inspect summary/private log before retrying.')
        return value == 'passed'

    def sudo(self):
        subprocess.run(['/usr/bin/sudo', '-v'], check=True)
        capture(*SUDO, '/usr/bin/true')

    def cmd(self, action):
        self.sudo()
        self.transcript('installer '+action, ('/usr/bin/bash', self.install, action,
                                             '--project', self.project))

    def status(self, name):
        return json.loads(capture(self.cli, 'status', name))

    def pair(self):
        ping = json.loads(capture(self.cli, 'ping'))
        values = [ping.get('active_sha256'), ping.get('previous_sha256')]
        require(isinstance(values[0], str) and re.fullmatch(r'[0-9a-f]{64}', values[0])
                and (values[1] is None or isinstance(values[1], str)
                     and re.fullmatch(r'[0-9a-f]{64}', values[1])), 'Invalid authorized binary pair')
        return values

    def service(self, enabled):
        for prop, want in (('is-active', 'active' if enabled else 'inactive'),
                           ('is-enabled', 'enabled' if enabled else 'disabled')):
            result = subprocess.run(['/usr/bin/systemctl', prop, 'castom-firefoxd.service'],
                                    capture_output=True, text=True, timeout=10)
            require(result.stdout.strip() == want and (not enabled or result.returncode == 0),
                    'Controller service state not confirmed: '+prop)

    def installed_exact(self):
        capture(sys.executable, '-I', '-B', '-c',
                'import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);'
                'import release_lifecycle as l;l.inspect(Path(sys.argv[2]),current=True)',
                self.installer, self.project)
        require(capture(self.cli, 'version').strip() == b'6.0', 'Installed version differs')
        self.sudo()
        for source in ('daemon.py', 'admin.py'):
            require(capture(*SUDO, '/usr/bin/sha256sum',
                            '/var/cache/castom-firefoxd/trusted/controller/'+source).split()[0].decode()
                    == digest((self.installer/'runtime-controller'/source).read_bytes()),
                    'Protected controller differs: '+source)
        self.service(True)

    def inventory(self):
        result = {}
        for folder in ('profiles', 'archives'):
            root = self.data/folder
            require(root.is_dir() and not root.is_symlink(), 'Unexpected data layout: '+folder)
            for path in root.iterdir():
                if path.name.startswith('qa-'+self.state['id']+'-'):
                    continue
                if path.is_dir() and not path.is_symlink():
                    config = path/'config.json'
                    if config.is_file():
                        result[folder+'/'+path.name] = digest(safe_read(config))
        return result

    def no_other_sessions(self):
        # The production installer independently takes its global maintenance
        # lock. This check is an additional prerequisite for intentional faults.
        rows = capture('/usr/bin/systemctl', 'list-units', '--all',
                       '--state=active,activating,deactivating', '--plain',
                       '--no-legend', 'castom-firefox4-*.service').decode()
        for line in rows.splitlines():
            if not line.strip():
                continue
            unit = line.split()[0]
            require(any(re.fullmatch(r'castom-firefox4-(?:tun|relay-host|relay-netns|dns|browser)-'
                                    + re.escape(name) + r'-[0-9a-f]{24}\.service', unit)
                        for name in (self.udp,self.tcp)), 'Close all other managed profiles before acceptance')

    def idle(self, name):
        require(name in self.names, 'Refusing to inspect cleanup of a non-test profile')
        self.sudo()
        for _ in range(25):
            result = subprocess.run([self.cli, 'idle', name], capture_output=True, timeout=15)
            if result.returncode == 0:
                paths = ('/run/netns/castom-firefox4-'+name,
                         '/run/castom-firefoxd/runs/'+name,
                         '/sys/fs/bpf/castom_firefoxd/'+name)
                try:
                    for path in paths:
                        capture(*SUDO, '/usr/bin/test', '!', '-e', path)
                        capture(*SUDO, '/usr/bin/test', '!', '-L', path)
                except RuntimeError:
                    time.sleep(1)
                    continue
                return
            time.sleep(1)
        raise RuntimeError('Test profile not confirmed idle: '+name)

    def all_closed(self):
        confirm('Close Manager and ALL managed Firefox windows. The following operation requires an idle installation.')
        self.no_other_sessions()
        rows = capture('/usr/bin/systemctl', 'list-units', '--all',
                       '--state=active,activating,deactivating', '--plain',
                       '--no-legend', 'castom-firefox4-*.service').strip()
        require(not rows, 'Managed units remain active; close the browser windows')

    def deploy(self):
        if self.args.mode == 'upgrade':
            require(self.project.is_dir() and self.cli.is_file(), 'Existing project required for upgrade')
            self.all_closed()
            journal=self.data/'state/install/application-update.json'
            if os.path.lexists(journal):
                require('original_pair' in self.details, 'Unrelated interrupted update; recover with its original package')
                confirm('This acceptance upgrade was interrupted. Recover it using the same verified installer.')
                self.cmd('--recover')
            self.service(True)
            before = self.pair()
            inventory = self.inventory()
            # Preserve the initial snapshot before entering the root transaction.
            self.details.setdefault('original_pair', before)
            self.details.setdefault('original_inventory', inventory)
            self.save()
            self.cmd('--check')
            if capture(self.cli,'version').strip()!=b'6.0':
                self.details['upgrade_started']=True
                self.save()
            self.cmd('--upgrade')
            self.cmd('--check')
            self.installed_exact()
            require(self.pair() == self.details['original_pair'], 'Authorized binary pair changed')
            require(self.inventory() == self.details['original_inventory'], 'Existing profile/archive config changed')
            self.steps['upgrade'] = 'passed' if self.details.get('upgrade_started') else 'not-run'
            self.save()
        else:
            if not self.details.get('fresh_started'):
                require(not os.path.lexists(self.project), 'Fresh mode requires a nonexistent target; never remove an installation')
                result = subprocess.run(['/usr/bin/systemctl','show','-p','LoadState','--value',
                                         'castom-firefoxd.service'], capture_output=True,text=True,timeout=10)
                require(result.stdout.strip() == 'not-found', 'Fresh mode requires a machine without an installed controller')
                confirm('Fresh install in the new target. Existing ordinary Firefox must remain intact. Use a disposable VM or a backed-up system.')
                self.details['fresh_started']=True
                self.save()
            else:
                confirm('Resume the fresh installation at the original target. The installer independently verifies the existing preparation and controller binding.')
            self.cmd('--plan')
            self.cmd('--install')
            self.cmd('--check')
            self.installed_exact()
            self.steps['upgrade'] = 'not-run'
            self.save()
        # First use must never adopt an existing profile or archive.
        if not self.details.get('names_reserved'):
            for name in self.names:
                require(not os.path.lexists(self.data/'profiles'/name)
                        and not any((self.data/'archives').glob(name+'--*')),
                        'Random test profile name already exists')
        self.details['names_reserved'] = True
        self.save()

    def deactivate(self):
        self.all_closed()
        before = self.pair()
        inventory = self.inventory()
        self.details['deactivation_pending'] = True
        self.save()
        self.cmd('--deactivate')
        # Restore the initial active state even if the disabled-phase check or
        # operator observation fails. A failed command keeps a resume marker.
        try:
            self.service(False)
            self.cmd('--check')
            require(self.inventory() == inventory, 'Existing profile/archive config changed')
            disabled = ask('Controller is disabled. Observe that its owned Manager and profile desktop entries are absent; '
                           'ordinary Firefox and unrelated applications remain.')
        finally:
            self.cmd('--reactivate')
            self.cmd('--check')
            self.installed_exact()
            require(self.pair() == before and self.inventory() == inventory,
                    'Lifecycle did not preserve the binary pair and existing configurations')
            self.details.pop('deactivation_pending',None)
            self.save()
        active=ask('After reactivation, observe the Manager and profile desktop entries again, with all retained user data available.')
        if {disabled,active}=={'passed'}:
            return 'passed'
        return 'failed' if 'failed' in (disabled,active) else 'inconclusive' if 'inconclusive' in (disabled,active) else 'not-run'

    def config(self, name):
        require(name in self.names, 'Not an acceptance profile')
        path = self.data/'profiles'/name
        require(path.is_dir() and not path.is_symlink() and path.resolve() == path,
                'Unsafe or missing acceptance profile: '+name)
        c = json.loads(safe_read(path/'config.json'))
        require(c['name'] == name, 'Profile name differs')
        return c

    def prefs(self, name, key, value):
        path = self.data/'profiles'/name/'home/firefox/user.js'
        lines = safe_read(path).decode('utf-8').splitlines()
        expected = f'user_pref("{key}", {str(value).lower()});'
        require([line for line in lines if line.startswith(f'user_pref("{key}",')] == [expected],
                'Unexpected Firefox preference: '+name+' '+key)

    def defaults(self):
        require(self.details.get('names_reserved'), 'Profile names have not been reserved')
        confirm(f'Open Manager. Create TWO NEW profiles {self.udp} and {self.tcp} (on resume create only the missing reserved names). Select the working UoT-capable '
                'SOCKS5 proxy for the first and working TCP-only control proxy for the second. '
                'Use distinct gateway ports, timezones/locales as desired. Keep ALL initial defaults: '
                'SOCKS network, UDP off, HTTP/3 off, audio off. Do not copy or edit an existing profile. Close Manager.')
        for name in (self.udp,self.tcp):
            c = self.config(name)
            require(c.get('network_mode','socks') == 'socks' and c.get('udp_mode','off') == 'off'
                    and c.get('http3',False) is False and c.get('audio',False) is False,
                    'Unexpected new profile defaults: '+name)
            self.prefs(name,'network.http.http3.enable',False)
            self.prefs(name,'media.peerconnection.enabled',False)
            self.idle(name)
        require(self.config(self.udp)['gateway_port'] != self.config(self.tcp)['gateway_port'],
                'Test gateway ports collide')
        require((self.data/'flatpak').is_dir(), 'Missing shared private Flatpak store')
        return 'passed'

    def desktop_launch(self):
        result=ask(f'Open Manager from desktop search; start {self.tcp} in default SOCKS mode, browse. '
                   'Close Firefox, start its own desktop entry, browse and stop/relaunch; open Downloads from its desktop action. '
                   'Confirm the Manager reflects Starting/Active/Closed without duplicate starts. '
                   'Close all test Firefox and Manager windows before proceeding.')

        if result=='passed':
            self.idle(self.tcp)
        return result

    def browser_isolation(self):
        result = ask(f'Start {self.udp} and {self.tcp} from Manager. Use different disposable bookmarks or site settings '
                     'in each; confirm neither appears in the other, both use the same private Firefox version '
                     'and their own locale/timezone/proxy. Close both and Manager.')
        if result == 'passed':
            for name in (self.udp,self.tcp):
                self.idle(name)
                self.config(name)
        return result

    def storage(self):
        self.all_closed()
        self.idle(self.tcp)
        path = self.data/'profiles'/self.tcp/'home/Downloads'
        require(path.is_dir() and path.resolve()==path, 'Unsafe test Downloads')
        marker = 'cf-acceptance-'+self.state['id']+'.txt'
        content = ('disposable acceptance marker '+self.state['id']+'\n').encode()
        target = path/marker
        if not os.path.lexists(target):
            with target.open('xb') as stream:
                stream.write(content)
        require(safe_read(target)==content, 'Unexpected test marker')
        require(not os.path.lexists(self.data/'profiles'/self.udp/'home/Downloads'/marker),
                'Unexpected shared Downloads')
        if os.path.lexists(self.data/'profiles'/self.copy):
            confirm(f'Previous storage attempt left {self.copy}. Inspect it first. To retry the full workflow, '
                    'use Manager to delete ONLY that imported test profile; close Manager.')
            require(not os.path.lexists(self.data/'profiles'/self.copy), 'Imported test profile still present')
        result = ask(f'Using Manager only on {self.tcp}: create an encrypted backup (use a new temporary password; '
                     'do not share it), archive the profile, restore the archive under the same name, then export/transfer '
                     f'with Downloads and import into NEW {self.copy} using the control proxy and an unused gateway port. '
                     'Exercise actual backup restore of this disposable profile and verify browser settings/bookmarks. '
                     'Keep both restored/imported test profiles for the automatic marker check; close Manager and Firefox.')
        if result != 'passed':
            return result
        for name in (self.tcp,self.copy):
            self.config(name)
            self.idle(name)
            require(safe_read(self.data/'profiles'/name/'home/Downloads'/marker)==content,
                    'Restored/imported Downloads marker differs: '+name)
        result = ask(f'Delete ONLY imported disposable profile {self.copy} through Manager, confirm its exact name. '
                     'Verify that the original test profile and independent backup remain. Close Manager.')
        if result == 'passed':
            require(not os.path.lexists(self.data/'profiles'/self.copy), 'Imported test profile still exists')
            self.idle(self.copy)
            require(safe_read(target)==content, 'Original test marker lost')
        return result

    def network_config(self):
        a,b = self.config(self.udp),self.config(self.tcp)
        require(a.get('network_mode')=='tun' and a.get('udp_mode')=='uot-v2'
                and a.get('http3') is True and a.get('ip_mode')=='ipv4', 'Incorrect UoT acceptance profile mode')
        require(b.get('network_mode')=='tun' and b.get('udp_mode','off')=='off'
                and b.get('http3',False) is False and b.get('ip_mode')=='dual', 'Incorrect TCP control mode')
        self.prefs(self.udp,'network.http.http3.enable',True)
        self.prefs(self.tcp,'network.http.http3.enable',False)
        for name in (self.udp,self.tcp):
            self.prefs(name,'media.peerconnection.enabled',False)

    def host_snapshot(self):
        self.sudo()
        # Hash only the defined public system configuration, never include it in
        # the report. Volatile route lifetimes and nft counter values may change.
        def clean(value):
            if isinstance(value,dict):
                return {key: clean(v) for key,v in value.items()
                        if key not in ('expires','used','lastuse','cacheinfo')
                        and not (key=='counter' and isinstance(v,dict) and set(v)<= {'packets','bytes'})}
            if isinstance(value,list):
                return [clean(v) for v in value]
            return value
        values = {}
        for family in ('-4','-6'):
            for query in (('route','show','table','all'),('rule','show')):
                raw = json.loads(capture('/usr/bin/ip','-j',family,*query))
                values[family+' '+' '.join(query)] = digest(json.dumps(clean(raw),sort_keys=True).encode())
        values['resolv.conf'] = digest(Path('/etc/resolv.conf').read_bytes())
        def system_tool(name):
            for folder in ('/usr/sbin','/usr/bin'):
                path=Path(folder)/name
                if path.exists():
                    resolved=path.resolve(strict=True)
                    st=resolved.stat()
                    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                            'Unsafe system executable: '+name)
                    return str(path)
            return None
        nft = system_tool('nft')
        if not nft:
            raise Inconclusive('nft unavailable; host firewall comparison cannot be attested')
        values['nft'] = digest(json.dumps(clean(json.loads(capture(*SUDO,nft,'-j','list','ruleset'))),
                                          sort_keys=True).encode())
        for name in ('iptables-save','ip6tables-save'):
            tool=system_tool(name)
            if tool:
                raw=capture(*SUDO,tool)
                # iptables-save embeds chain counters and timestamp comments.
                raw=re.sub(rb'\[\d+:\d+\]',b'[0:0]',raw)
                raw=b'\n'.join(line for line in raw.splitlines() if not line.startswith(b'#'))
                values[name]=digest(raw)
        for scope in ('--user','--system'):
            for app in ((),('org.mozilla.firefox',)):
                values[scope+str(app)] = digest(capture('flatpak','override',scope,'--show',*app))
        return values

    def configure_network(self):
        self.all_closed()
        try:
            self.details['host_before'] = self.host_snapshot()
            self.save()
        except (Inconclusive,RuntimeError) as exc:
            print('INCONCLUSIVE: host baseline: '+str(exc),flush=True)
        confirm(f'Edit ONLY {self.udp}: IPv4, TUN, UDP=UoT v2, HTTP/3 ON. '
                f'Edit ONLY {self.tcp}: dual, TUN, UDP Off, HTTP/3 OFF. Save and close Manager. '
                'Keep WebRTC disabled. Use the same intended working upstreams.')
        self.network_config()

    def pair_running(self):
        self.network_config()
        self.no_other_sessions()
        def active(name):
            state = self.status(name)
            return (state.get('managed') is True and state.get('browser_present') is True
                    and all(state.get('services', {}).get(part)=='active' for part in PARTS))

        missing = [name for name in (self.udp,self.tcp) if not active(name)]
        if missing:
            confirm('Close and relaunch only any degraded acceptance Firefox; start missing acceptance profiles: '
                    + ', '.join(missing) + '. Keep a healthy control running. Close Manager, leaving both Firefox windows running.')
        self.no_other_sessions()
        for name in (self.udp,self.tcp):
            require(active(name), 'Expected active managed test profile: '+name)

    def helper(self, name, *options, pair=True):
        if pair:
            self.pair_running()
        self.sudo()
        args = [sys.executable,'-I','-B',ROOT/'experiments/udp'/name,self.project]
        if pair:
            args += [self.udp,self.tcp]
        self.transcript(name, [*args,*options])

    def fault(self, part):
        self.pair_running()
        confirm(f'Stop only {part} of disposable {self.udp}; control {self.tcp} remains active. '
                'The target test browser will lose its network until manually relaunched.')
        self.sudo()
        from experiments.udp.check_fault import generation, state
        token = generation(self.udp)
        self.helper('check_fault.py','--stop',part)
        value = ask(f'While {self.udp} is offline after stopping {part}, open a NEW uncached HTTPS URL in that browser. '
                    f'It must fail, while {self.tcp} still loads a fresh trace via HTTP/2. Confirm no direct fallback.')
        confirm(f'Close ONLY {self.udp} Firefox; leave {self.tcp} running.')
        self.idle(self.udp)
        require(all(state(f'castom-firefox4-{p}-{self.udp}-{token}.service')=='inactive' for p in PARTS),
                'Previous generation not fully retired')
        confirm(f'Relaunch ONLY {self.udp} from Manager and close Manager.')
        self.helper('check_managed.py')
        require(generation(self.udp)!=token, 'Relaunch reused old generation')
        return value

    def close_tests(self):
        self.all_closed()
        for name in self.names:
            self.idle(name)

    def host_invariants(self):
        self.close_tests()
        before = self.details.get('host_before')
        if not before:
            raise Inconclusive('No host baseline')
        require(before == self.host_snapshot(), 'Host route/firewall/DNS/override state differs; inspect before marking passed')

    def restore_component(self):
        original=self.details.get('component_before')
        if original is None:
            return
        current=self.pair()
        if current[0]!=original[0]:
            require(current[1]==original[0], 'Original active binary no longer retained; manual review required')
            self.close_tests()
            confirm('Use Manager Updates to roll back to the original sing-box binary. Close Manager.')
            require(self.pair()[0]==original[0], 'Original active binary was not restored')
        self.details.pop('component_before',None)
        self.save()

    def component_update(self):
        self.close_tests()
        self.installed_exact()
        before = self.pair()
        self.details['component_before']=before
        self.save()
        print('ATTENTION: an actual new sing-box activation replaces the retained previous binary slot. '
              'Rollback should restore the original ACTIVE digest, but may change the previous slot. '
              'Do not continue if you need to preserve that old previous binary.',flush=True)
        try:
            result = ask('If a DIFFERENT compatible candidate is available, use Manager Updates to download and stage it, '
                         'observe protected SOCKS/TUN/UoT trial; reject an incompatible/failed trial without changing active authorization. '
                         'Activate the trial-proven candidate via Polkit. Keep the candidate active and close Manager. '
                         'If no different download is available, mark not-run; do not restage the existing binary as a new download.')
            if result != 'passed':
                return result
            after = self.pair()
            require(after[0]!=before[0] and after[1]==before[0], 'Candidate activation did not replace active digest')
            self.helper('check_managed.py','--check-udp-off')
        finally:
            try:
                self.restore_component()
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                raise Pause('Original binary restoration is unconfirmed: '+str(exc)) from exc
        self.helper('check_managed.py','--check-udp-off')
        self.close_tests()
        return 'passed'

    def reboot(self):
        current = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        before = self.details.get('boot_before')
        if not before:
            self.close_tests()
            confirm('A real reboot is required: save your work. The runner will pause; reboot the laptop manually, then repeat the exact same command.')
            self.details['boot_before'] = current
            self.save()
            raise Pause('Reboot manually now; the report is saved.')
        if before == current:
            raise Pause('Boot ID has not changed; reboot manually and resume.')
        self.cmd('--check')
        self.installed_exact()
        self.helper('check_managed.py','--check-udp-off')
        self.close_tests()

    def cleanup(self):
        self.close_tests()
        result = ask('In Manager, delete ONLY the randomly named acceptance profiles and their acceptance archives, '
                     'after confirming any temporary export/backup is no longer needed. Remove only disposable proxy entries/credentials. '
                     'Do not delete existing profiles or catalogue entries. Close Manager and confirm the working profiles remain.')
        if result == 'passed':
            for name in self.names:
                require(not os.path.lexists(self.data/'profiles'/name)
                        and not any((self.data/'archives').glob(name+'--*')), 'Acceptance profile or archive remains')
                self.idle(name)
            before = self.details.get('original_inventory')
            if before is not None:
                require(self.inventory()==before, 'Existing profile/archive configuration changed')
        return result

    def run(self):
        print(f'Acceptance profiles: UoT={self.udp}, control={self.tcp}, import={self.copy}',flush=True)
        if self.steps.get('cleanup')=='passed':
            print('This report is complete with cleanup; use a new report directory for additional tests.')
            return
        self.step('deployment',self.deploy,critical=True)
        if self.details.get('deactivation_pending'):
            self.all_closed()
            confirm('Previous deactivate/reactivate phase was interrupted. Restore the enabled controller.')
            self.cmd('--reactivate')
            self.cmd('--check')
            self.details.pop('deactivation_pending',None)
            self.save()
        self.installed_exact()
        if self.details.get('component_before') is not None:
            self.restore_component()
        if self.args.mode=='fresh':
            self.step('fresh-install',lambda:ask('Open Manager from desktop search; confirm version 6.0, '
                        'and verify the existing ordinary Firefox application and Flatpak store remain intact.'))
        self.step('deactivate-reactivate',self.deactivate,critical=True)
        self.step('default-profiles',self.defaults,critical=True)
        self.step('desktop-launch',self.desktop_launch)
        self.step('browser-isolation',self.browser_isolation)
        self.step('authenticated-proxy',lambda: ask(
            'Real Secret Service: use a DISPOSABLE authenticated proxy entry with test credentials. Save/edit its credentials, '
            'assign only a disposable profile, successfully browse, supply deliberately incorrect credentials and confirm '
            'startup fails without direct fallback; restore the good settings, browse, detach and delete only that entry. '
            'If no authenticated test endpoint is available, mark not-run. Do not enter credentials in this terminal. '
            'Leave acceptance profiles closed with their original proxy selections.'))
        self.step('storage',self.storage,critical=False)
        self.step('audio',lambda: ask(
            'On a disposable closed profile verify audio defaults off; opt in while idle, observe recording-access warning, '
            'play audio, close and disable permission and relaunch. Confirm clone/import resets audio, missing audio socket '
            'fails closed (only in a disposable controlled session, never stop the host sound service), network intact. '
            'If any subcheck unavailable mark inconclusive/not-run. Leave audio off and all browsers closed.'))
        self.step('configure-network',self.configure_network,critical=True)
        self.step('network-mutations',lambda: ask(
            'Using disposable profiles only: verify mode edits disabled while running; incompatible options rejected; '
            'proxy-change, clone and portable import reset opt-ins and same-profile restore preserves them. Use only a newly created disposable copy, delete it after observation. Restore the '
            'specified UoT and control configuration and close Manager. Do not edit existing profiles.'))
        self.step('paired-network',lambda: self.helper('check_managed.py','--check-udp-off','--check-link-local'),critical=True)
        self.step('incompatible',lambda: self.helper('check_incompatible.py'))
        self.step('policy',lambda: self.helper('check_policy.py',pair=False))
        self.step('dns-browser',lambda: ask(
            f'In BOTH {self.udp} (IPv4) and {self.tcp} (dual), compare fresh Cloudflare trace/browser IPv4 '
            'with Manager fresh network diagnostics and protected HTTPS; verify actual intended ProxyPanel outbound, '
            'the selected DNS providers with a browser DNS leak test, and no unexpected IPv6/WebRTC exposure. '
            'Exercise both DNS selections if testing DNS selection. No addresses/screenshots in shared summary. '
            'Keep both browsers running, close Manager.'))
        self.step('h3-initial',lambda: ask(
            f'Use fresh cloudflare.com/cdn-cgi/trace requests in BOTH browsers: {self.udp} HTTP/3, '
            f'{self.tcp} HTTP/2. Note the UoT browser external IPv4 privately for fallback comparison. '
            'Confirm WebRTC disabled and do not close either browser.'))
        if self.steps.get('h3-initial')=='passed':
            self.step('fallback',lambda:self.helper('check_fallback.py'),critical=True)
        self.step('upstream-loss',lambda: ask(
            'If you have a controllable DISPOSABLE upstream, interrupt it while its test browser is browsing. '
            'Verify a fresh uncached request fails with no direct fallback, then restore/relaunch. Never stop the '
            'working ProxyPanel or change other profiles. If no disposable upstream is available, mark not-run. '
            'Leave both acceptance profiles online after this check.'))
        for part in PARTS[:-1]:
            self.step('fault-'+part,lambda part=part:self.fault(part),critical=True)
        self.step('h3-recovery',lambda: ask(
            'After the last relaunch observe fresh HTTP/3 in the UoT browser with its intended IPv4 and HTTP/2 '
            'in the TCP control, no leaks. Close both Firefox and Manager windows.'))
        self.step('host-invariants',self.host_invariants)
        self.step('firefox-update',lambda: ask(
            'Use Manager Updates to check and apply an actual newer Firefox/private runtime version if available. '
            'Verify the selected versions, relaunch a disposable browser and confirm isolation. Verify available '
            'rollback/recovery according to the documented update path, never downgrade the ordinary Firefox. '
            'If no update is available, mark not-run. Close all windows.'))
        self.step('interrupted-update',lambda:ask(
            'Only on a disposable VM/installation: exercise a documented failed/interrupted application/component update '
            'and recover using the same installer; confirm previous or committed bytes, user data and controller state. '
            'Do not inject crashes into the laptop installation. If not performed on this exact archive, mark not-run.'))
        self.step('component-update',self.component_update,critical=False)
        self.step('reboot',self.reboot,critical=True)
        # Keep the test profiles if any observation needs a retry. The operator
        # may run the same command again; cleanup is not an implicit erasure.
        if input('Delete acceptance profiles/archives now? This closes the report; use KEEP to retain them for retries. [DELETE/KEEP]: ').strip()=='DELETE':
            self.step('cleanup',self.cleanup)
        else:
            print('Test profiles retained; cleanup not attested. Do not delete working profiles.',flush=True)
        print('Acceptance execution finished; incomplete scenarios remain unverified.',flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--project',type=Path,required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--sha256',required=True)
    parser.add_argument('--commit',required=True)
    parser.add_argument('--work-dir',type=Path,required=True)
    parser.add_argument('--tester',required=True)
    parser.add_argument('--mode',choices=('upgrade','fresh'),default='upgrade')
    args=parser.parse_args()
    require(os.getuid()!=0 and os.geteuid()!=0 and sys.stdin.isatty(),
            'Run interactively as the normal desktop user')
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,40}',args.tester), 'Use a short tester ID, not an email address')
    environment()
    os.umask(0o077)
    entries,version,archive=verified_entries(args)
    work=private_work(args.work_dir)
    # A single private report must have only one writer at a time.
    import fcntl
    fd=os.open(work/'run.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
                and not st.st_mode&0o077,'Unsafe report lock')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another acceptance runner is using this report') from None
        with tempfile.TemporaryDirectory(prefix='verified-',dir=work) as temporary:
            installer=extract(entries,version,archive,temporary)
            run=Run(args,version,installer,work)
            try:
                run.run()
            except Pause as exc:
                print('PAUSED: '+str(exc),flush=True)
            finally:
                run.save()
                print('\nSend ONLY this summary (no private log, passwords or screenshots):',flush=True)
                print(run.summary_path.read_text(),flush=True)
                print('REPORT: '+str(run.summary_path),flush=True)
                unverified=[key for key,v in aggregate(run.steps).items() if v!='passed']
                print('Unverified scenarios: '+(', '.join(unverified) if unverified else 'none'),flush=True)
            return 0 if all(value=='passed' for value in aggregate(run.steps).values()) else 75
    finally:
        os.close(fd)


if __name__=='__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit('INTERRUPTED: inspect the last step; repeat the same command to resume')
    except (RuntimeError,ValueError,OSError,subprocess.SubprocessError) as exc:
        sys.exit('ERROR: '+str(exc))
