#!/usr/bin/env python3
"""Build and verify a reproducible installation archive from a clean Git HEAD.

This command never publishes a release. Candidate artifacts require separate
desktop acceptance; --stable validates that attestation for the exact bytes.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
DOCS = {'README.md', 'LICENSE', 'LICENSE-STATUS.md', 'SECURITY.md',
        'THIRD-PARTY-NOTICES.md', 'RELEASE-ACCEPTANCE.md', 'RELEASE-CHECKLIST.md',
        'ROOT-RUNTIME.md', 'DATA-LAYOUT.md', 'CONTRIBUTING.md', 'TUN-ROADMAP.md',
        'LIBREWOLF-ACCEPTANCE.md', 'CHANGELOG.md'}
ROOT_FILES = DOCS | {'manifest.json', 'install.sh', 'uninstall.sh'}
TREES = {'payload', 'original', 'runtime-controller', 'LICENSES'}
DEVELOPMENT = {'build_release.py', 'run_tests.py'}
PLATFORMS = ('ubuntu-gnome', 'arch-hyprland')
PRIMARY_PLATFORM = 'ubuntu-gnome'
SCENARIOS = ('fresh-install', 'authenticated-proxy', 'independent-profiles',
             'browser-start-stop', 'dns-ip-modes', 'fail-closed',
             'backup-restore-transfer', 'update-rollback', 'reboot-recovery',
             'deactivate-reactivate', 'audio-permissions', 'network-defaults',
             'managed-tun', 'uot-v2-isolation', 'udp-destination-policy',
             'http3-fallback-recovery', 'uot-component-update')
LIBREWOLF_SCENARIOS = ('optional-private-librewolf', 'legacy-firefox-preserved',
                      'concurrent-browser-engines', 'librewolf-socks-tun-privacy',
                      'librewolf-fail-closed-recovery', 'librewolf-storage',
                      'librewolf-component-update')


def acceptance_scenarios(version):
    if version.split('-')[0].split('.')[:2] == ['6', '1']:
        return SCENARIOS + LIBREWOLF_SCENARIOS
    return SCENARIOS


def included(name):
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or any(p.startswith('.') or p == '__pycache__' for p in path.parts):
        return False
    if len(path.parts) > 1:
        if path.parts[0] == 'payload' and (path.parts[1] in
                {'data', 'profiles-v4', 'archives-v4', 'deleted-v4', 'proxy-catalog', 'dns-catalog', 'backups'}
                or path.name.startswith('test_') or path.suffix in {'.pyc', '.log', '.cfbackup', '.sqlite', '.db'}):
            return False
        return path.parts[0] in TREES
    return name in ROOT_FILES or (path.suffix == '.py' and name not in DEVELOPMENT
                                 and not name.startswith(('test_', 'audit', 'gen_')))


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])


def source_entries(root):
    """Use Git objects, never untracked local or live application files."""
    if git(root, 'status', '--porcelain', '--untracked-files=normal').strip():
        raise ValueError('Commit source changes and remove untracked build inputs before packaging')
    revision = git(root, 'rev-parse', 'HEAD').decode().strip()
    entries = {}
    for row in git(root, 'ls-tree', '-rz', '--full-tree', revision).split(b'\0'):
        if not row:
            continue
        meta, raw_name = row.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        name = raw_name.decode('utf-8')
        if not included(name):
            continue
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise ValueError('Only regular tracked release files are accepted: ' + name)
        entries[name] = (git(root, 'cat-file', 'blob', oid),
                         0o755 if mode == '100755' else 0o644)
    if not entries:
        raise ValueError('No release sources selected')
    return revision, entries


def archive_bytes(entries, version):
    prefix = 'castom-firefox-' + version
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.PAX_FORMAT) as archive:
        directories = {prefix}
        for name in entries:
            directories.update(str(p) for p in (PurePosixPath(prefix)/name).parents if str(p) != '.')
        for name in sorted(directories):
            item = tarfile.TarInfo(name)
            item.type, item.mode, item.mtime = tarfile.DIRTYPE, 0o755, 0
            archive.addfile(item)
        for name, (data, mode) in sorted(entries.items()):
            item = tarfile.TarInfo(prefix + '/' + name)
            item.size, item.mode, item.mtime = len(data), mode, 0
            archive.addfile(item, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode='wb', filename='', mtime=0) as stream:
        stream.write(raw.getvalue())
    return compressed.getvalue()


def verify_archive(data, entries, version):
    """Validate the archive and stage the same payload an installer will use."""
    from release_path_review import integrity_problems
    prefix = 'castom-firefox-' + version
    with tempfile.TemporaryDirectory(prefix='cf-release-verify-') as tmp:
        base = Path(tmp)
        seen = set()
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            for item in archive.getmembers():
                path = PurePosixPath(item.name)
                if path.is_absolute() or '..' in path.parts or path.parts[0] != prefix:
                    raise ValueError('Unsafe release archive path')
                target = base.joinpath(*path.parts)
                if item.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                name = str(path.relative_to(prefix))
                if not item.isfile() or name not in entries or name in seen:
                    raise ValueError('Unexpected release archive entry: ' + name)
                content = archive.extractfile(item).read()
                if (content, item.mode) != entries[name]:
                    raise ValueError('Release archive content differs: ' + name)
                seen.add(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                target.chmod(item.mode)
        if seen != set(entries):
            raise ValueError('Release archive has missing files')
        unpacked = base/prefix
        problems = list(integrity_problems(unpacked))
        if problems:
            raise ValueError('; '.join(problems))
        subprocess.run([sys.executable, '-I', '-B', '-c',
                        'import pathlib,sys;sys.path.insert(0,sys.argv[1]);'
                        'import migrate,fresh_layout;migrate.verify_package();'
                        'fresh_layout.stage_project(pathlib.Path(sys.argv[2]))',
                        str(unpacked), str(base/'candidate')], check=True, timeout=60)


def validate_acceptance(record, digest, version):
    """Validate an operator's attestation; do not infer or fabricate its results."""
    if record.get('schema') != 1 or record.get('artifact_sha256') != digest or record.get('version') != version:
        raise ValueError('Acceptance does not identify this exact release artifact')
    if not re.fullmatch(r'[0-9a-f]{40}', str(record.get('tested_commit', ''))):
        raise ValueError('Acceptance must record the tested commit')
    supported = record.get('supported_platforms', [PRIMARY_PLATFORM])
    if not isinstance(supported, list) or not all(isinstance(x, str) for x in supported) or (
            len(supported) != len(set(supported)) or PRIMARY_PLATFORM not in supported or
            not set(supported) <= set(PLATFORMS)):
        raise ValueError('Invalid supported platform declaration')
    systems = record.get('systems')
    if not isinstance(systems, dict) or not set(supported) <= set(systems):
        raise ValueError('Acceptance is required for each declared supported desktop')
    for name in supported:
        result = systems[name]
        if not isinstance(result, dict) or not all(isinstance(result.get(k), str) and result[k].strip()
                                                 for k in ('tester', 'tested_at', 'environment', 'evidence')):
            raise ValueError('Incomplete acceptance evidence: ' + name)
        checks = result.get('scenarios', {})
        if not isinstance(checks, dict) or set(checks) != set(acceptance_scenarios(version)) or any(v != 'passed' for v in checks.values()):
            raise ValueError('Unverified desktop acceptance scenario: ' + name)


def build(root, output, stable=False, acceptance=None):
    root, output = Path(root).resolve(), Path(output).resolve()
    revision, entries = source_entries(root)
    version = entries['payload/VERSION'][0].decode('ascii').strip()
    if not re.fullmatch(r'\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?', version):
        raise ValueError('Unexpected release version')
    if stable and '-' in version:
        raise ValueError('A prerelease version cannot be designated stable')
    data = archive_bytes(entries, version)
    verify_archive(data, entries, version)
    digest = hashlib.sha256(data).hexdigest()
    accepted_platforms = []
    if stable:
        if acceptance is None:
            raise ValueError('Stable release requires an external desktop acceptance record')
        record = json.loads(Path(acceptance).read_text())
        validate_acceptance(record, digest, version)
        accepted_platforms = record.get('supported_platforms', [PRIMARY_PLATFORM])
    output.mkdir(parents=True, exist_ok=True)
    artifact = output/('castom-firefox-' + version + '-' + revision[:12] + '.tar.gz')
    if artifact.is_symlink() or artifact.exists() and artifact.read_bytes() != data:
        raise ValueError('Refusing to replace a different existing release artifact')
    artifact.write_bytes(data)
    (output/'SHA256SUMS').write_text(digest + '  ' + artifact.name + '\n')
    receipt = {'schema': 1, 'source_commit': revision, 'version': version,
               'artifact': artifact.name, 'artifact_sha256': digest, 'files': len(entries),
               'source_and_archive_verified': True,
               'desktop_acceptance': 'attested' if stable else 'not-attested',
               'accepted_platforms': accepted_platforms,
               'channel': 'stable-qualified' if stable else 'candidate'}
    artifact.with_suffix('.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt, indent=2))
    print('No GitHub release or tag was published.')
    return artifact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=HERE.parent/'release-artifacts')
    parser.add_argument('--stable', action='store_true')
    parser.add_argument('--acceptance', type=Path)
    args = parser.parse_args()
    build(HERE, args.output_dir, args.stable, args.acceptance)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
