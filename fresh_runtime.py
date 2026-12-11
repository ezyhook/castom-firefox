"""Prepare and verify one shared sing-box for a fresh layout-2 deployment.

No root commands are executed here. The privileged installer must independently
verify the artifacts and explicitly authorize the active digest.
"""
import importlib.util
import os
from pathlib import Path
import tempfile

import installer
import runtime_stage
import trusted_runtime
from project_paths import ActivePaths, private_directory


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sandbox():
    path = installer.HERE/'payload/app/updates/offline_sandbox.py'
    expected = installer.rc2.M['payload']['app/updates/offline_sandbox.py']
    data = installer.h.read_local(path)
    need(data is not None and installer.h.digest(data[0]) == expected,
         'Offline sandbox source integrity failed')
    spec = importlib.util.spec_from_file_location('cf_fresh_sandbox', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare(project, binary, digest):
    need(os.getuid() != 0, 'Run as desktop user')
    project = private_directory(Path(project))
    paths = ActivePaths(project)
    need(paths.version == 2, 'Expected fresh layout 2')
    marker = installer.h.read_local(paths.directory('install-state')/'fresh-install.json')
    need(marker is not None and marker[0] == trusted_runtime.canonical(
        {'origin': 'fresh', 'uid': os.getuid()}), 'Expected fresh installation marker')
    installer.rc2.verify_package()
    need(not any(paths.directory('profiles').iterdir()),
         'Fresh runtime preparation requires empty profiles')
    need(not any(paths.directory('archives').iterdir()),
         'Fresh runtime preparation requires empty archives')
    # A private copy is necessary: persistent content-addressed binaries are
    # non-executable 0600 artifacts, never directly executed by root.
    approved = runtime_stage.root_setup().binary(Path(binary).resolve(strict=True),
                                                  os.getuid(), digest)
    with tempfile.TemporaryDirectory(prefix='.runtime-check-',
                                     dir=paths.directory('update-stage')) as tmp:
        candidate = Path(tmp)/'sing-box'
        runtime_stage.publish_file(candidate, approved)
        candidate.chmod(0o700)
        offline = sandbox()
        version = offline.version(candidate)
        offline.run(candidate, 'check', installer.HERE/'payload/system/controller/dns-template.json')
        need(trusted_runtime.sha(candidate.read_bytes()) == digest,
             'Candidate changed during sandbox checks')
        record = runtime_stage.prepare(project, paths.directory('bin').parent,
                                       candidate, digest)
    artifacts = trusted_runtime.verify_artifacts(record)
    need(record['active'] == digest and record['previous'] is None
         and 'bin/sing-box' in artifacts, 'Unexpected fresh runtime record')
    return record, version
