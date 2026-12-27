"""Offline application updates with a durable, recoverable source transaction.

The root helper authorizes controller revisions independently. User files are
published only after it has stopped and disabled the old service. Profiles,
catalogues, credentials, binaries and the private Flatpak store are retained.
"""
import json
import os
from pathlib import Path
import sys
import uuid

import installer
import release_lifecycle as lifecycle
import runtime_stage
import trusted_runtime as runtime
from project_paths import private_directory

PHASES = {'quiescing', 'publishing', 'committing', 'committed', 'restoring'}
SOURCE_PREFIX = 'data/system/controller/'


def need(ok, message):
    installer.need(ok, message)


def mkdirs(root, relative):
    path = root
    for part in Path(relative).parts:
        need(part not in ('', '.', '..', '/'), 'Invalid transaction path')
        path /= part
        if not os.path.lexists(path):
            path.mkdir(mode=0o700)
            installer.h.syncdir(path.parent)
        private_directory(path)
    return path


def journal_path(project):
    return lifecycle.paths_for(project).directory('install-state')/lifecycle.JOURNAL


def save(project, journal, phase):
    need(phase in PHASES, 'Invalid transaction phase')
    journal['phase'] = phase
    installer.h.write(journal_path(project), (runtime.canonical(journal), 0o600))


def fingerprint(value):
    return None if value is None else {'sha256': runtime.sha(value[0]), 'mode': value[1]}


def expected_files(payload, record):
    return dict(payload, **{SOURCE_PREFIX + name: digest
                            for name, digest in record['sources'].items()})


def transaction_directory(project, journal):
    name = journal['transaction']
    need(isinstance(name, str) and len(name) == 32
         and all(c in '0123456789abcdef' for c in name), 'Invalid transaction identifier')
    parent = lifecycle.paths_for(project).directory('install-state')/'application-updates'
    private_directory(parent)
    return private_directory(parent/name)


def load(project):
    raw = lifecycle.read_source(journal_path(project))
    if raw is None:
        return None
    journal = json.loads(raw[0])
    fields = {'schema', 'uid', 'project', 'transaction', 'phase', 'old_record',
              'new_record', 'authorization_sha256', 'new_authorization_sha256',
              'old_payload', 'new_payload', 'old_files', 'new_files', 'desktop'}
    need(type(journal) is dict and set(journal) == fields and journal['schema'] == 1
         and journal['uid'] == os.getuid() and journal['project'] == str(project)
         and journal['phase'] in PHASES and type(journal['desktop']) is bool,
         'Invalid application update journal')
    old = runtime.validate_record(journal['old_record'])
    new = runtime.validate_record(journal['new_record'])
    pins = runtime_stage.root_setup().RUNTIME_PINS
    need(old['uid'] == os.getuid() and old['project'] == str(project)
         and old['sources'] in runtime_stage.root_setup().cache_repair_pins(),
         'Unknown previous controller authorization')
    need(new == runtime.build_record(project, os.getuid(), pins, old['active'], old['previous']),
         'Unexpected target controller authorization')
    need(journal['old_payload'] in lifecycle.revisions()
         and journal['new_payload'] == installer.rc2.M['payload'],
         'Use the same reviewed installer package to recover this update')
    code = runtime_stage.source('bootstrap.py').read_bytes()
    for key, record in (('authorization_sha256', old), ('new_authorization_sha256', new)):
        need(journal[key] == runtime.sha(runtime.render_unit(record, code, pins['bootstrap.py'])),
             'Unexpected transaction authorization')
    old_expected = expected_files(journal['old_payload'], old)
    new_expected = expected_files(journal['new_payload'], new)
    union = set(old_expected) | set(new_expected)
    for key, expected in (('old_files', old_expected), ('new_files', new_expected)):
        values = journal[key]
        need(type(values) is dict and set(values) == union, 'Invalid source transaction inventory')
        for rel, value in values.items():
            if rel not in expected:
                need(value is None, 'Unexpected source in transaction: ' + rel)
                continue
            need(type(value) is dict and set(value) == {'sha256', 'mode'}
                 and value['sha256'] == expected[rel] and type(value['mode']) is int
                 and 0 <= value['mode'] <= 0o777 and not value['mode'] & 0o022,
                 'Invalid source backup: ' + rel)
    transaction_directory(project, journal)
    return journal


def snapshot(project, info, state):
    old_record = lifecycle.record_from_state(project, state)
    runtime.verify_artifacts(old_record)
    setup = runtime_stage.root_setup()
    new_record = runtime.build_record(project, os.getuid(), setup.RUNTIME_PINS,
                                      old_record['active'], old_record['previous'])
    old_files = dict(info['files'])
    new_files = {}
    for rel, digest in installer.rc2.M['payload'].items():
        value = lifecycle.read_source(installer.HERE/'payload'/rel)
        need(value is not None and runtime.sha(value[0]) == digest,
             'Release payload changed: ' + rel)
        new_files[rel] = value[0], 0o700 if value[1] & 0o100 else 0o600
    for name in runtime.SOURCE_FILES:
        rel = SOURCE_PREFIX + name
        old_files[rel] = lifecycle.read_source(project/rel)
        value = lifecycle.read_source(runtime_stage.source(name))
        need(value is not None and runtime.sha(value[0]) == setup.RUNTIME_PINS[name],
             'Reviewed controller pin mismatch: ' + name)
        new_files[rel] = value[0], 0o600
    union = set(old_files) | set(new_files)
    old_files = {rel: old_files.get(rel) for rel in union}
    new_files = {rel: new_files.get(rel) for rel in union}
    journal = {'schema': 1, 'uid': os.getuid(), 'project': str(project),
               'transaction': uuid.uuid4().hex, 'phase': 'quiescing',
               'old_record': old_record, 'new_record': new_record,
               'authorization_sha256': state['authorization_sha256'],
               'new_authorization_sha256': runtime.sha(runtime.render_unit(
                   new_record, new_files[SOURCE_PREFIX + 'bootstrap.py'][0], setup.BOOTSTRAP_PIN)),
               'old_payload': info['payload'], 'new_payload': installer.rc2.M['payload'],
               'old_files': {rel: fingerprint(value) for rel, value in old_files.items()},
               'new_files': {rel: fingerprint(value) for rel, value in new_files.items()},
               'desktop': state['active'] or state['enabled']}
    root = lifecycle.paths_for(project).directory('install-state')
    target = mkdirs(root, 'application-updates/' + journal['transaction'])
    for label, files in (('old', old_files), ('new', new_files)):
        for rel, value in files.items():
            if value is None:
                continue
            folder = mkdirs(target, label + '/' + str(Path(rel).parent))
            installer.h.write(folder/Path(rel).name, (value[0], 0o600))
    save(project, journal, 'quiescing')
    load(project)
    print('APPLICATION BACKUP:', target, flush=True)
    return journal


def validate_working_copy(project, journal):
    """Never overwrite edits made after the transaction started."""
    allowed = set(journal['old_files'])
    need(set(lifecycle.source_files(project)) <= allowed,
         'Unrecognized application source appeared during update')
    for rel in sorted(allowed):
        actual = fingerprint(lifecycle.read_source(project/rel))
        need(actual in (journal['old_files'][rel], journal['new_files'][rel]),
             'Source changed outside the update; backup retained: ' + rel)


def temporary_source(project, journal, rel):
    destination = project/rel
    return destination.with_name('.cf-update-' + journal['transaction'] + '-' + destination.name)


def clear_interrupted_writes(project, journal):
    """Remove only this transaction's proven complete or partial source writes."""
    backup = transaction_directory(project, journal)
    for rel in journal['old_files']:
        temporary = temporary_source(project, journal, rel)
        value = lifecycle.read_source(temporary)
        if value is None:
            continue
        approved = []
        modes = {0o600}
        for label in ('old', 'new'):
            expected = journal[label + '_files'][rel]
            if expected is None:
                continue
            source = lifecycle.read_source(backup/label/rel)
            need(source is not None and runtime.sha(source[0]) == expected['sha256'],
                 'Backup integrity failed: ' + rel)
            approved.append(source[0])
            modes.add(expected['mode'])
        need(value[1] in modes and any(source.startswith(value[0]) for source in approved),
             'Unrecognized interrupted source write; file retained: ' + str(temporary))
        temporary.unlink()
        installer.h.syncdir(temporary.parent)


def write_source(project, journal, rel, value):
    """Publish with a journal-bound temp name recoverable even after SIGKILL."""
    destination = project/rel
    if value is None:
        if os.path.lexists(destination):
            destination.unlink()
            installer.h.syncdir(destination.parent)
        return
    temporary = temporary_source(project, journal, rel)
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(value[0])
            stream.flush()
            os.fchmod(stream.fileno(), value[1])
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        installer.h.syncdir(destination.parent)
    finally:
        temporary.unlink(missing_ok=True)


def publish(project, journal, label):
    clear_interrupted_writes(project, journal)
    validate_working_copy(project, journal)
    target = transaction_directory(project, journal)/label
    private_directory(target)
    files = journal[label + '_files']
    # Validate all backup bytes before replacing any installed file.
    values = {}
    for rel, expected in files.items():
        value = None if expected is None else lifecycle.read_source(target/rel)
        need(expected is None or value is not None and runtime.sha(value[0]) == expected['sha256'],
             'Backup integrity failed: ' + rel)
        values[rel] = None if expected is None else (value[0], expected['mode'])
    for rel in sorted(values):
        destination = project/rel
        if values[rel] is not None:
            mkdirs(project, str(Path(rel).parent))
        if destination.parent.exists():
            write_source(project, journal, rel, values[rel])


def finish(project, journal, result):
    target = transaction_directory(project, journal)
    installer.h.write(target/'result.json', (runtime.canonical(
        {'result': result, 'project': str(project), 'transaction': journal['transaction']}), 0o600))
    installer.h.write(journal_path(project), None)


def recover_locked(project):
    journal = load(project)
    if journal is None:
        state = lifecycle.root_state(project)
        need(not state.get('pending'),
             'Root transaction has no matching user backup; source files were not changed')
        lifecycle.inspect(project)
        lifecycle.verify_controller(project, state)
        if state['active'] or state['enabled']:
            installer.verify_desktop(project)
        else:
            installer.verify_no_desktop(project)
        print('PASS: no interrupted application update')
        return
    state = lifecycle.root_state(project)
    if not state.get('pending') and journal['phase'] in ('committing', 'committed'):
        need(state['authorization_sha256'] == journal['new_authorization_sha256']
             and lifecycle.record_from_state(project, state) == journal['new_record'],
             'Controller changed after update; backup retained')
        lifecycle.inspect(project, current=True, allow_pending=True)
        lifecycle.verify_controller(project, state)
        save(project, journal, 'committed')
        # A committed root transaction may be followed by an explicit service
        # disable before desktop recovery. Respect the verified current state,
        # not the pre-update desktop intent recorded in the user journal.
        installer.desktop(project, 'sync' if state['active'] or state['enabled'] else 'uninstall',
                          allow_pending=True)
        finish(project, journal, 'committed')
        print('PASS: application update completed; user data retained')
        return
    if not state.get('pending') and journal['phase'] == 'restoring':
        need(state['authorization_sha256'] == journal['authorization_sha256']
             and lifecycle.record_from_state(project, state) == journal['old_record'],
             'Controller changed after recovery; backup retained')
        info = lifecycle.inspect(project, allow_pending=True)
        need(info['payload'] == journal['old_payload'], 'Previous application was not restored')
        lifecycle.verify_controller(project, state)
        finish(project, journal, 'restored')
        print('PASS: previous application and controller restored; user data retained')
        return
    need(state['authorization_sha256'] in
         (journal['authorization_sha256'], journal['new_authorization_sha256']),
         'Controller authorization changed; backup retained')
    need(state.get('pending') or journal['phase'] == 'quiescing',
         'Stopped controller transaction was lost; source files were not changed')
    if state.get('pending'):
        # A crash can leave the new service running before the root journal is
        # cleared. Stop it before restoring any user-owned controller sources.
        lifecycle.root_action('runtime-abort', project, journal['authorization_sha256'])
    save(project, journal, 'restoring')
    publish(project, journal, 'old')
    runtime.verify_artifacts(journal['old_record'])
    if state.get('pending'):
        lifecycle.root_action('runtime-recover', project, journal['authorization_sha256'])
    lifecycle.inspect(project, allow_pending=True)
    state = lifecycle.verify_controller(project)
    need(lifecycle.record_from_state(project, state) == journal['old_record'],
         'Previous controller was not restored')
    # Desktop files were changed only after the root commit, so no old launcher
    # rewrite is required when the publication is rolled back.
    finish(project, journal, 'restored')
    print('PASS: previous application and controller restored; user data retained')


def recover(project):
    project = Path(project)
    installer.rc2.verify_package()
    with installer.h.lock():
        installer.rc2.idle(project)
        recover_locked(project)


def upgrade(project):
    project = Path(project)
    installer.rc2.verify_package()
    with installer.h.lock():
        installer.rc2.idle(project)
        info = lifecycle.inspect(project)
        state = lifecycle.root_state(project)
        need(not state.get('pending'),
             'An interrupted controller update requires --recover first')
        pins = runtime_stage.root_setup().RUNTIME_PINS
        if info['current'] and state['sources'] == pins:
            lifecycle.verify_controller(project, state)
            print('PASS: application and controller already match this release')
            return
        # Snapshot and root preparation verify the exact old artifacts and idle
        # state. A broken old RPC must not prevent replacing a recognized revision.
        journal = snapshot(project, info, state)
        try:
            lifecycle.root_action('runtime-prepare', project, journal['authorization_sha256'])
            save(project, journal, 'publishing')
            publish(project, journal, 'new')
            lifecycle.inspect(project, current=True, allow_pending=True)
            runtime.verify_artifacts(journal['new_record'])
            save(project, journal, 'committing')
            lifecycle.root_action('runtime-upgrade', project, journal['authorization_sha256'])
            save(project, journal, 'committed')
            recover_locked(project)
        except BaseException:
            try:
                recover_locked(project)
            except BaseException as recovery_error:
                print('RECOVERY REQUIRED:', recovery_error, file=sys.stderr)
                print('Run: bash install.sh --recover --project ' + str(project), file=sys.stderr)
            raise


if __name__ == '__main__':
    os.umask(0o077)
    try:
        need(len(sys.argv) == 2, 'Usage: application_update.py PROJECT')
        upgrade(installer.project_path(sys.argv[1]))
    except (OSError, ValueError, KeyError) as exc:
        raise SystemExit('ERROR: ' + str(exc))
