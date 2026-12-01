"""Kernel-owned project activity leases and offline exclusive maintenance.

An activity lease lives until process exit, including idle time: a process may
still hold unpublished roots or exact snapshots in memory. Maintenance runs in
a fresh process after Studio/workers exit. No timeout guesses that a writer died.
POSIX is the supported maintenance host; Windows readers keep their existing
behavior and exclusive maintenance is unavailable there.
"""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import os
from pathlib import Path
import stat
import threading

LOCK_PATH = Path("runs/localmaxxing/maintenance-gate.lock")
_mutex = threading.RLock()
_pid = os.getpid()
_leases: dict[str, int] = {}
_exclusive: dict[str, int] = {}
_exclusive_fds: dict[str, int] = {}


class ProjectMaintenanceError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _root(root):
    path = Path(root).resolve(strict=True)
    if not path.is_dir():
        raise ProjectMaintenanceError("maintenance_project_directory_required")
    return path


def _reset_after_fork():
    global _pid
    if _pid != os.getpid():
        # Inherited descriptors belong to the parent's open-file description.
        # Closing this process's copy does not unlock the parent's lease.
        for descriptor in (*_leases.values(), *_exclusive_fds.values()):
            os.close(descriptor)
        _leases.clear()
        _exclusive.clear()
        _exclusive_fds.clear()
        _pid = os.getpid()


def _open(root, relative=LOCK_PATH):
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in relative.parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=descriptor)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        locked = os.open(relative.name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=descriptor)
        info = os.fstat(locked)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            os.close(locked)
            raise ProjectMaintenanceError("maintenance_lock_unsafe")
        return locked
    finally:
        os.close(descriptor)


def enter_project(root):
    """Retain a shared lease before reading or constructing mutable authority."""
    if os.name != "posix":
        return
    import fcntl
    path = _root(root)
    key = str(path)
    with _mutex:
        _reset_after_fork()
        if key in _exclusive:
            if _exclusive[key] == threading.get_ident():
                return  # The exclusive owner may read/commit its own transaction.
            raise ProjectMaintenanceError("project_maintenance_in_progress")
        if key in _leases:
            return
        descriptor = _open(path)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            raise ProjectMaintenanceError("project_maintenance_in_progress") from exc
        if ((path / "runs/localmaxxing/maintenance/active.json").exists()
                or (path / "runs/localmaxxing/maintenance/active.json").is_symlink()):
            os.close(descriptor)
            raise ProjectMaintenanceError("project_maintenance_recovery_required")
        try:
            from .atomic_state import read_json_state
            from .project_versions import PROJECT_FORMAT
            try:
                version = read_json_state("runs/localmaxxing/project-storage-version.json", allowed_root=path)
            except FileNotFoundError:
                version = None
            if version is not None and (version != PROJECT_FORMAT
                    or type(version.get("storage_version")) is not int
                    or type(version.get("schema_version")) is not int):
                raise ProjectMaintenanceError("project_storage_version_unsupported")
        except BaseException:
            os.close(descriptor)
            raise
        _leases[key] = descriptor


@contextmanager
def exclusive_project(root):
    """No promotion from a shared lease: callers must use a fresh process."""
    if os.name != "posix":
        raise ProjectMaintenanceError("maintenance_platform_unsupported")
    import fcntl
    path = _root(root)
    key = str(path)
    descriptor = None
    with _mutex:
        _reset_after_fork()
        if key in _leases or key in _exclusive:
            raise ProjectMaintenanceError("maintenance_requires_fresh_quiescent_process")
        descriptor = _open(path)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            raise ProjectMaintenanceError("project_activity_still_running") from exc
        _exclusive[key] = threading.get_ident()
        _exclusive_fds[key] = descriptor
    try:
        yield path
    finally:
        with _mutex:
            _exclusive.pop(key, None)
            _exclusive_fds.pop(key, None)
            os.close(descriptor)


def _release_process_leases():
    """Process shutdown/test teardown only; never a live maintenance promotion."""
    with _mutex:
        _reset_after_fork()
        for descriptor in _leases.values():
            os.close(descriptor)
        _leases.clear()


atexit.register(_release_process_leases)


def _after_fork():
    global _mutex
    _mutex = threading.RLock()
    _reset_after_fork()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)
