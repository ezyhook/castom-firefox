"""Durable user-side migration intent records; not a root authorization record.

This primitive does not activate layout 2, execute commands, move legacy data,
or automatically recover a transaction. The coordinator must hold offline locks
and independently verify actual filesystem and controller state.
"""
import json
import os
import re
import stat
from pathlib import Path

from project_paths import private_directory
from data_migration import syncdir

NAME = 'migration.json'
STEPS = ('prepared', 'legacy-retained', 'data-published',
         'controller-verified', 'layout-committed')
LIMIT = 4096


def validate(record):
    if (type(record) is not dict or set(record) != {'schema', 'id', 'completed', 'pending'}
            or type(record['schema']) is not int or record['schema'] != 1
            or not isinstance(record['id'], str)
            or not re.fullmatch(r'[0-9a-f]{32}', record['id'])
            or type(record['completed']) is not list):
        raise ValueError('Invalid migration journal')
    done = record['completed']
    if done != list(STEPS[:len(done)]):
        raise ValueError('Invalid migration step order')
    pending = record['pending']
    if pending is not None and (len(done) == len(STEPS) or pending != STEPS[len(done)]):
        raise ValueError('Invalid pending migration step')
    return record


def directory(data):
    data = Path(data)
    for path in (data, data/'state', data/'state/install'):
        private_directory(path)
    return data/'state/install'


def read(data):
    """Read a bounded private regular file, refusing links and invalid records."""
    path = directory(data)/NAME
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        s = os.fstat(stream.fileno())
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                or s.st_nlink != 1 or s.st_mode & 0o077):
            raise ValueError('Unsafe migration journal')
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('Oversized migration journal')
    return validate(json.loads(raw))


def write(data, record, *, initial=False):
    """Persist a record atomically; caller must hold exclusive migration locks."""
    import tempfile
    parent = directory(data)
    raw = (json.dumps(validate(record), sort_keys=True, separators=(',', ':')) + '\n').encode()
    fd, temporary = tempfile.mkstemp(prefix='.migration-', dir=parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        target = parent/NAME
        if initial:
            # No replacement of an existing journal, even if it is a link.
            os.link(temporary, target, follow_symlinks=False)
            os.unlink(temporary)
        else:
            os.replace(temporary, target)
        syncdir(parent)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def begin(data):
    import uuid
    record = {'schema': 1, 'id': uuid.uuid4().hex, 'completed': [], 'pending': None}
    write(data, record, initial=True)
    return record


def intent(data, step):
    record = read(data)
    done = record['completed']
    if record['pending'] is not None or len(done) == len(STEPS) or step != STEPS[len(done)]:
        raise ValueError('Migration step is not available; inspect actual state')
    record['pending'] = step
    write(data, record)
    return record


def observed(data, step):
    """Record caller-verified completion; this function does not verify effects."""
    record = read(data)
    if step is None or record['pending'] != step:
        raise ValueError('No matching migration intent')
    record['completed'].append(step)
    record['pending'] = None
    write(data, record)
    return record
