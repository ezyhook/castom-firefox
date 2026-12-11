#!/usr/bin/env python3
"""Read-only source review. Intentionally block release while RC3 paths remain.

This scanner is not a dynamic filesystem trace and is not a security proof.
It reviews production entry points and payload sources, not test fixtures.
Legacy archive member names are reported for explicit review, not renamed.
"""
import argparse
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENTRYPOINTS = ('system-setup.py', 'installer.py', 'universal.py', 'check.py',
               'helpers.py', 'migrate.py', 'install.sh', 'uninstall.sh',
               'project_paths.py', 'data_layout.py', 'data_migration.py', 'trusted_runtime.py', 'runtime_stage.py')
RULES = (
    ('versioned-path-review', re.compile(r'v5\.[0-9]+/|v[0-9]+-configs|\.v[0-9]+-(?:create|edit)|v58-(?:restore|archive|catalog)|desktop-icons/v[0-9]+')),
    ('privileged-legacy', re.compile(r'/usr/local/lib/castom-firefox|/etc/castom-firefoxd-v[0-9]+\.json')),
    ('legacy-user-data', re.compile(r'profiles-v4|archives-v4|deleted-v4|proxy-catalog|dns-catalog|v5\.7/stage|fresh-install\.json')),
    ('legacy-flatpak', re.compile(r'\.local/share/castom-firefox/flatpak')),
    ('fixed-home', re.compile(r'\$HOME/main/|[\'\"]main/bin/sing-box|/mnt/home')),
    ('xdg-review', re.compile(r'XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_STATE_HOME|XDG_CACHE_HOME|[\'\"]\.config[\'\"]|[\'\"]\.local/share[\'\"]')),
    ('temp-review', re.compile(r'TemporaryDirectory\(|mkdtemp\(|mktemp|/tmp\b')),
    ('backup-review', re.compile(r'[\'\"]backups[\'\"]')),
)
# Explicit architecture blockers. Changing a string is not sufficient to clear
# these; remove only after implementation and corresponding acceptance evidence.
BLOCKERS = (
    'Layout-2 userspace is implemented and tested offline; OneShot still selects the legacy layout.',
    'Legacy OneShot still installs outside data/; layout-2 fresh root setup exists but is not selected by OneShot.',
    'Legacy controller still requires v5.5 launch bridge; final layout must deploy only canonical application paths.',
    'Layout-2 root handoff and canonical daemon are implemented; live controller migration and OneShot selection remain blocked.',
    'Protected sing-box activation and rollback are implemented and tested with simulated services; real trial, restart and interruption recovery remain unverified.',
    'User-data preparation and v1/v2 snapshot compatibility are tested; locked publication, recovery records and Flatpak/OSTree migration remain incomplete.',
    'Private mount aliases need a verified portable rule; do not remove the protection.',
    'Actual filesystem writes, launchers and isolation are not verified on both target desktops.',
)


def files(root):
    root = Path(root)
    yield from (root/name for name in ENTRYPOINTS)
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


def report(root=HERE, details=False):
    from collections import Counter
    found = list(findings(root))
    print('CASTOM_FIREFOX - pre-release path review (read-only)')
    for kind, count in sorted(Counter(item[0] for item in found).items()):
        print(f'{kind}: {count} source-line matches')
    if details:
        for kind, path, number, line in found:
            print(f'{kind}: {path}:{number}: {line}')
    print('REVIEW: wire-format names, explicit legacy readers, OS integration and temporary sandbox paths may be legitimate; do not blindly replace them.')
    for item in BLOCKERS:
        print('BLOCKED:', item)
    ready = not BLOCKERS and not found
    print('RESULT:', 'REVIEW COMPLETE' if ready else 'RELEASE BLOCKED')
    return ready


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--details', action='store_true')
    args = parser.parse_args()
    raise SystemExit(0 if report(details=args.details) else 1)
