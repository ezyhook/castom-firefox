"""User-only preparation of the layout-2 controller artifacts in a private stage.

The caller owns the migration transaction; this does not publish layout or
fresh markers, start a service, modify legacy data or activate any binary.
"""
import importlib.util
import os
import stat
import tempfile
from pathlib import Path

import trusted_runtime as runtime
from project_paths import private_directory

HERE=Path(__file__).resolve().parent


def root_setup():
    # User-side only. Root authorization independently uses its literal pins
    # and does not import this module.
    spec=importlib.util.spec_from_file_location('cf_setup_pins',HERE/'system-setup.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def source(name):
    if name=='bootstrap.py':return HERE/'trusted_runtime.py'
    directory='runtime-controller' if name in ('admin.py','daemon.py') else 'payload/system/controller'
    return HERE/directory/name


def publish_file(path,data):
    """Atomically publish a private file, or accept an exact existing copy."""
    if os.path.lexists(path):
        st=path.lstat()
        runtime.need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and
                     not st.st_mode&0o077 and st.st_nlink==1 and path.read_bytes()==data,
                     'Conflicting staged artifact: '+str(path))
        return
    fd,tmp=tempfile.mkstemp(prefix='.artifact-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o600);f.write(data);f.flush();os.fsync(f.fileno())
        # Atomic no-replace; no partial file after an interrupted write.
        import ctypes
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.renameat2(-100,os.fsencode(tmp),-100,os.fsencode(path),1):
            err=ctypes.get_errno();raise OSError(err,os.strerror(err))
        runtime.syncdir(path.parent)
    finally:Path(tmp).unlink(missing_ok=True)


def prepare(project,data_root,binary,digest):
    runtime.need(os.getuid()!=0,'Prepare artifacts as desktop user')
    project=runtime.physical_project(str(Path(project).resolve(strict=True)))
    info=project.lstat()
    runtime.need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid() and not info.st_mode&0o022,'Unsafe project directory')
    data_root=private_directory(Path(data_root))
    runtime.need(project in data_root.parents,'Artifact stage must be inside project')
    for parent in data_root.parents:
        if parent==project:break
        private_directory(parent)
    setup=root_setup()
    record=runtime.build_record(project,os.getuid(),setup.RUNTIME_PINS,digest)
    # Read and verify every source before writing a staged file.
    reviewed={name:setup.read_file(source(name),{os.getuid(),0},runtime.MAX_SOURCE) for name in runtime.SOURCE_FILES}
    for name,data in reviewed.items():
        runtime.need(runtime.sha(data)==setup.RUNTIME_PINS[name],'Controller source pin mismatch: '+name)
    binary=Path(binary).resolve(strict=True)
    approved=setup.binary(binary,os.getuid(),digest)
    for rel in ('system','system/controller','config','bin'):
        path=data_root/rel
        if not os.path.lexists(path):path.mkdir(mode=0o700)
        private_directory(path)
    for name,data in reviewed.items():publish_file(data_root/'system/controller'/name,data)
    publish_file(data_root/'config/controller.json',runtime.config_bytes(project,os.getuid()))
    publish_file(data_root/'bin'/digest,approved)
    return record
