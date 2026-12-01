"""Bounded project byte writers; no implicit deletion or unbounded copying."""
from contextlib import nullcontext
import os
from pathlib import Path
import stat
import uuid

from .atomic_state import _state_write_lock, _write_encoded_state
from .project_layout import ProjectLayout
from .storage_budget import StorageBudgetError, category, reserve
from .storage_cache import _directory_fd

MAX_FILE_BYTES = 64 * 1024 ** 2


def _evidence_signature(item):
    if os.name == "nt":
        return (item.st_mode, item.st_size, item.st_mtime_ns, item.st_nlink)
    return (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)


def read_bytes(root, relative, *, maximum=5_000_000):
    """Read one bounded stable regular file through anchored, non-link ancestors."""
    if type(maximum) is not int or maximum < 0:
        raise ValueError('storage_read_limit_invalid')
    layout = ProjectLayout.from_root(root)
    path = layout.resolve(relative)
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        selected = layout.root
        try:
            for part in path.parent.relative_to(layout.root).parts:
                selected = selected / part
                info = selected.lstat()
                if selected.is_symlink() or not stat.S_ISDIR(info.st_mode):
                    raise ValueError('storage_evidence_unsafe')
            before = path.lstat()
            if path.is_symlink() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError('storage_evidence_unsafe')
            if before.st_size > maximum:
                raise ValueError('storage_evidence_read_limit')
            raw = path.read_bytes()
            after = path.lstat()
        except FileNotFoundError:
            # Callers such as supervised_health.prepare create missing slots.
            raise
        except OSError as exc:
            raise ValueError('storage_evidence_unsafe') from exc
        if len(raw) > maximum or _evidence_signature(before) != _evidence_signature(after):
            raise ValueError('storage_evidence_changed')
        return raw
    directory = _directory_fd(layout.root, path.parent.relative_to(layout.root))
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError('storage_evidence_unsafe')
            if before.st_size > maximum:
                raise ValueError('storage_evidence_read_limit')
            raw = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        if (len(raw) > maximum or _evidence_signature(before) != _evidence_signature(after)
                or _evidence_signature(after) != _evidence_signature(current)):
            raise ValueError('storage_evidence_changed')
    finally:
        os.close(directory)
    return raw


def write_bytes(root, relative, data, *, maximum=MAX_FILE_BYTES):
    if not isinstance(data, bytes) or len(data) > maximum:
        raise StorageBudgetError("storage_file_byte_limit")
    layout = ProjectLayout.from_root(root)
    path = layout.resolve(relative)
    kind = category(path.relative_to(layout.root))
    admission = reserve(layout.root, kind, len(data)) if kind not in {"user", "developer"} else nullcontext()
    with admission:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _state_write_lock(path.parent):
            return _write_encoded_state(path, data)


def copy_file(root, source, relative, *, maximum=MAX_FILE_BYTES):
    """Capture one stable regular file; reject changing/oversized inputs."""
    layout = ProjectLayout.from_root(root)
    path = layout.resolve(relative)
    source_path = Path(source)
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        try:
            before = source_path.lstat()
            if source_path.is_symlink() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise StorageBudgetError("storage_copy_source_unsafe")
            if before.st_size > maximum:
                raise StorageBudgetError("storage_copy_source_unsafe")
            raw = source_path.read_bytes()
            after = source_path.lstat()
        except OSError as exc:
            raise StorageBudgetError("storage_copy_source_unsafe") from exc
        if len(raw) != before.st_size or _evidence_signature(before) != _evidence_signature(after):
            raise StorageBudgetError("storage_copy_source_changed")
        kind = category(path.relative_to(layout.root))
        admission = reserve(layout.root, kind, len(raw)) if kind not in {"user", "developer"} else nullcontext()
        with admission:
            path.parent.mkdir(parents=True, exist_ok=True)
            with _state_write_lock(path.parent):
                temporary = path.parent / (".storage-copy-" + uuid.uuid4().hex)
                try:
                    temporary.write_bytes(raw)
                    os.replace(temporary, path)
                finally:
                    if temporary.exists():
                        try:
                            temporary.unlink()
                        except OSError:
                            pass
        return path
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > maximum:
            raise StorageBudgetError("storage_copy_source_unsafe")
        kind = category(path.relative_to(layout.root))
        admission = reserve(layout.root, kind, before.st_size) if kind not in {"user", "developer"} else nullcontext()
        with admission:
            path.parent.mkdir(parents=True, exist_ok=True)
            with _state_write_lock(path.parent):
                directory = _directory_fd(layout.root, path.parent.relative_to(layout.root))
                temporary = ".storage-copy-" + uuid.uuid4().hex
                try:
                    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                         0o600, dir_fd=directory)
                    count = 0
                    with os.fdopen(descriptor, "wb") as target:
                        while chunk := stream.read(1024 ** 2):
                            count += len(chunk)
                            if count > before.st_size:
                                raise StorageBudgetError("storage_copy_source_changed")
                            target.write(chunk)
                        target.flush()
                        os.fsync(target.fileno())
                    after = os.fstat(stream.fileno())
                    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or count != before.st_size:
                        raise StorageBudgetError("storage_copy_source_changed")
                    layout.resolve(relative)
                    anchored, current = os.fstat(directory), path.parent.stat()
                    if (anchored.st_dev, anchored.st_ino) != (current.st_dev, current.st_ino):
                        raise StorageBudgetError("storage_copy_parent_changed")
                    os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
                    os.fsync(directory)
                finally:
                    try:
                        os.unlink(temporary, dir_fd=directory)
                    except FileNotFoundError:
                        pass
                    finally:
                        os.close(directory)
        return path


def append_log(root, relative, message, *, maximum=8 * 1024 ** 2):
    """Bound diagnostic append; never rotate/delete reference-bearing evidence."""
    layout = ProjectLayout.from_root(root)
    path = layout.resolve(relative)
    raw = message.encode("utf-8")
    kind = category(path.relative_to(layout.root))
    if kind in {"user", "developer"}:
        raise StorageBudgetError("storage_log_requires_managed_path")
    with reserve(layout.root, kind, len(raw)):
        path.parent.mkdir(parents=True, exist_ok=True)
        with _state_write_lock(path.parent):
            if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
                try:
                    if path.exists():
                        info = path.lstat()
                        if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            raise StorageBudgetError("storage_log_unsafe")
                        if info.st_size + len(raw) > maximum:
                            raise StorageBudgetError("storage_log_byte_limit")
                    elif len(raw) > maximum:
                        raise StorageBudgetError("storage_log_byte_limit")
                    with path.open("ab") as stream:
                        stream.write(raw)
                        stream.flush()
                except OSError as exc:
                    raise StorageBudgetError("storage_log_unsafe") from exc
                return
            directory = _directory_fd(layout.root, path.parent.relative_to(layout.root))
            try:
                fd = os.open(path.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
            finally:
                os.close(directory)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                    raise StorageBudgetError("storage_log_unsafe")
                if info.st_size + len(raw) > maximum:
                    raise StorageBudgetError("storage_log_byte_limit")
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view)
                    if count <= 0:
                        raise StorageBudgetError("storage_log_write_incomplete")
                    view = view[count:]
            finally:
                os.close(fd)
