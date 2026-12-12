#!/usr/bin/env python3
"""Verify source/package invariants, without claiming desktop acceptance.

Compatibility names and ordinary OS integration paths remain informational.
Only concrete integrity, syntax and canonical-path violations fail this gate.
Real installation, browser isolation and update acceptance is recorded
separately for the exact release archive; see RELEASE-ACCEPTANCE.md.
"""
import argparse
import ast
import hashlib
import json
import re
from pathlib import Path
import stat
import subprocess

HERE = Path(__file__).resolve().parent
REQUIRED = ('install.sh', 'uninstall.sh', 'installer.py', 'release_install.py',
            'release_lifecycle.py', 'application_update.py',
            'fresh_layout.py', 'fresh_install.py', 'fresh_activate.py',
            'fresh_flatpak.py', 'fresh_runtime.py', 'system-setup.py',
            'runtime_stage.py', 'trusted_runtime.py', 'project_paths.py')
DEVELOPMENT = {'run_tests.py', 'build_release.py'}
# Historical names are allowed only at these compatibility boundaries.
# They remain in the full report; the stricter canonical scan rejects new
# references in application modules and the new protected controller.
CANONICAL_EXCEPTIONS = {
    'payload/app/core/project_paths.py': 'Historical archive wire names and explicit legacy readers.',
}
OLD_VERSION_IDENTIFIERS = re.compile(
    r'(?i)v(?:52|55|56|57)(?!\d)|v5\.7/stage|deleted-v4|archives-v4|profiles-v4|\bV4_DIR\b')

RULES = (
    ('versioned-path-review', re.compile(r'v5\.[0-9]+/|v[0-9]+-configs|\.v[0-9]+-(?:create|edit)|v58-(?:restore|archive|catalog)|desktop-icons/v[0-9]+')),
    ('legacy-version-identifier', OLD_VERSION_IDENTIFIERS),
    ('privileged-legacy', re.compile(r'/usr/local/lib/castom-firefox|/etc/castom-firefoxd-v[0-9]+\.json')),
    ('legacy-user-data', re.compile(r'profiles-v4|archives-v4|deleted-v4|proxy-catalog|dns-catalog|v5\.7/stage|fresh-install\.json')),
    ('legacy-flatpak', re.compile(r'\.local/share/castom-firefox/flatpak')),
    ('fixed-home', re.compile(r'\$HOME/main/|[\'\"]main/bin/sing-box|/mnt/home')),
    ('xdg-review', re.compile(r'XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_STATE_HOME|XDG_CACHE_HOME|[\'\"]\.config[\'\"]|[\'\"]\.local/share[\'\"]')),
    ('temp-review', re.compile(r'TemporaryDirectory\(|mkdtemp\(|mktemp|/tmp\b')),
    ('backup-review', re.compile(r'[\'\"]backups[\'\"]')),
)
def files(root):
    root = Path(root)
    # Include newly added production entry points automatically. Development
    # tools and fixtures are excluded from the installed-source review.
    yield from sorted(p for p in root.iterdir() if p.suffix in ('.py', '.sh')
                      and not p.name.startswith('test_') and p.name not in DEVELOPMENT)
    for tree in ('payload', 'runtime-controller'):
        yield from sorted(p for p in (root/tree).rglob('*')
                          if p.is_file() and (p.suffix in ('.py', '.sh', '.json') or p.name == 'castom-firefox'))


def findings(root=HERE):
    root = Path(root)
    for path in files(root):
        if not path.is_file() or path.is_symlink():
            raise ValueError('Missing or unsafe source: ' + str(path))
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            for kind, pattern in RULES:
                if pattern.search(line):
                    yield kind, str(path.relative_to(root)), number, line.strip()


def canonical_version_findings(root=HERE):
    root = Path(root)
    for path in files(root):
        rel = path.relative_to(root).as_posix()
        if not (rel.startswith('payload/app/') or rel.startswith('runtime-controller/')) or rel in CANONICAL_EXCEPTIONS:
            continue
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if OLD_VERSION_IDENTIFIERS.search(line):
                yield rel, number, line.strip()


def integrity_problems(root=HERE):
    """Check actual bytes and pins without importing privileged source code."""
    root = Path(root)
    for name in REQUIRED:
        if not (root/name).is_file() or (root/name).is_symlink():
            yield 'Missing or unsafe entry point: ' + name
    manifest = json.loads((root/'manifest.json').read_text())
    for folder in ('payload', 'original'):
        actual = {}
        for path in sorted((root/folder).rglob('*')):
            rel = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode) or not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                yield 'Non-regular package entry: ' + rel
                continue
            if mode & 0o022:
                yield 'Package entry writable by others: ' + rel
            if stat.S_ISREG(mode):
                actual[path.relative_to(root/folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != manifest[folder]:
            yield 'Manifest does not match exact ' + folder + ' contents'
    if (root/'project_paths.py').read_bytes() != (root/'payload/app/core/project_paths.py').read_bytes():
        yield 'Source and deployed project_paths.py differ'
    assignments = {}
    for node in ast.parse((root/'system-setup.py').read_text()).body:
        if isinstance(node, ast.Assign):
            for name in node.targets:
                if isinstance(name, ast.Name) and name.id in ('PINS', 'RUNTIME_PINS'):
                    assignments[name.id] = ast.literal_eval(node.value)
    if assignments.get('PINS') != manifest['live_root']:
        yield 'Legacy controller pins differ from the compatibility manifest'
    runtime_pins = assignments.get('RUNTIME_PINS', {})
    if set(runtime_pins) != set(manifest['live_root']) | {'bootstrap.py'}:
        yield 'Unexpected runtime controller pin inventory'
    for name, digest in runtime_pins.items():
        source = root/'trusted_runtime.py' if name == 'bootstrap.py' else (
            root/('runtime-controller' if name in ('admin.py', 'daemon.py') else 'payload/system/controller')/name)
        if not source.is_file() or source.is_symlink() or hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            yield 'Runtime source pin mismatch: ' + name
    for path in files(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.is_file():
            yield 'Unsafe source: ' + rel
            continue
        if path.suffix == '.py':
            try:
                compile(path.read_bytes(), str(path), 'exec')
            except SyntaxError as exc:
                yield 'Python syntax error: ' + rel + ': ' + str(exc)
        elif path.suffix == '.sh' or path.name == 'castom-firefox':
            result = subprocess.run(['/usr/bin/bash', '-n', str(path)], text=True,
                                    capture_output=True, timeout=10)
            if result.returncode:
                yield 'Shell syntax error: ' + rel + ': ' + result.stderr.strip()
    for rel, number, _ in canonical_version_findings(root):
        yield 'Unexpected canonical legacy identifier: %s:%d' % (rel, number)
    fixed_home = dict(RULES)['fixed-home']
    for path in files(root):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith(('payload/app/', 'runtime-controller/')) or rel in CANONICAL_EXCEPTIONS:
            continue
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if fixed_home.search(line):
                yield 'Workstation-specific canonical path: %s:%d' % (rel, number)


def report(root=HERE, details=False):
    from collections import Counter
    found = list(findings(root))
    problems = list(integrity_problems(root))
    print('CASTOM_FIREFOX - source/package review (read-only)')
    for kind, count in sorted(Counter(item[0] for item in found).items()):
        print(f'REVIEW {kind}: {count} source-line matches')
    if details:
        for kind, path, number, line in found:
            print(f'{kind}: {path}:{number}: {line}')
    print('REVIEW: wire-format names, explicit legacy readers, OS integration and temporary sandbox paths may be legitimate; do not blindly replace them.')
    for item in problems:
        print('BLOCKED:', item)
    ready = not problems
    print('RESULT:', 'SOURCE READY' if ready else 'SOURCE BLOCKED')
    print('Desktop acceptance is separate and remains required for a stable release.')
    return ready


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--details', action='store_true')
    args = parser.parse_args()
    try:
        raise SystemExit(0 if report(details=args.details) else 1)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit('SOURCE BLOCKED: ' + str(exc))
