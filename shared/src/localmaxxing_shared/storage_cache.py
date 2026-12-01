"""Leased, explicitly registered disposable caches; never arbitrary run history."""
from __future__ import annotations

import atexit
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import threading
import time

from localmaxxing_shared.atomic_state import atomic_write_json_state, read_json_state
from localmaxxing_shared.project_layout import ProjectLayout
from localmaxxing_shared.project_maintenance import _open
from localmaxxing_shared.storage_budget import DIRECTORY, StorageBudgetError, lock, policy

REGISTRY = DIRECTORY / "cache-objects.json"
JOURNAL = DIRECTORY / "cache-cleanup.json"
PREFIXES = (Path("runs/localmaxxing/cache/toolchains"), Path("runs/localmaxxing/cache/generated-apps"))
_pins = {}
_mutex = threading.RLock()


def _key(relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not any(
            path != prefix and path.is_relative_to(prefix) for prefix in PREFIXES):
        raise StorageBudgetError("cache_object_path_invalid")
    return hashlib.sha256(path.as_posix().encode()).hexdigest()


def _read(root, relative, default):
    try:
        return read_json_state(relative, allowed_root=root)
    except FileNotFoundError:
        return default


def _write(root, relative, value):
    path = ProjectLayout.from_root(root).resolve(relative)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json_state(relative, value, allowed_root=root)


def _sync(path):
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _directory_fd(root, relative):
    """Anchor effects to opened directories, never re-traverse changed parents."""
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise StorageBudgetError("cache_directory_platform_unsupported")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in Path(relative).parts:
            if part in {".", ""}:
                continue
            if part == "..":
                raise StorageBudgetError("cache_object_path_invalid")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _rename(root, source, destination):
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        layout = ProjectLayout.from_root(root)
        src = layout.resolve(source)
        dst = layout.resolve(destination)
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(src, dst)
        return
    source_fd = _directory_fd(root, source.parent)
    try:
        target_fd = _directory_fd(root, destination.parent)
        try:
            os.rename(source.name, destination.name, src_dir_fd=source_fd, dst_dir_fd=target_fd)
            os.fsync(source_fd)
            os.fsync(target_fd)
        finally:
            os.close(target_fd)
    finally:
        os.close(source_fd)


def _identity(path):
    rows = []
    total = 0
    base = path.stat(follow_symlinks=False)
    owner_ok = os.name == "nt" or (hasattr(os, "getuid") and base.st_uid == os.getuid())
    if not stat.S_ISDIR(base.st_mode) or not owner_ok:
        raise StorageBudgetError("cache_object_unsafe")
    for directory, dirs, files in os.walk(path, followlinks=False):
        for name in sorted(dirs + files):
            child = Path(directory) / name
            info = child.lstat()
            child_owner_ok = os.name == "nt" or (hasattr(os, "getuid") and info.st_uid == os.getuid())
            private_file = stat.S_ISREG(info.st_mode) and (os.name == "nt" or info.st_nlink == 1)
            if (info.st_dev != base.st_dev or not child_owner_ok
                    or not (stat.S_ISDIR(info.st_mode) or private_file)
                    or (stat.S_ISREG(info.st_mode) and not private_file)):
                raise StorageBudgetError("cache_object_unsafe")
            rows.append((str(child.relative_to(path)), info.st_ino, info.st_size, info.st_mtime_ns))
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
            if len(rows) > 20_000:
                raise StorageBudgetError("cache_object_entry_limit")
    digest = hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest()
    return {"device": base.st_dev, "inode": base.st_ino, "sha256": digest, "bytes": total}


def _lease(root, key, exclusive=False):
    # fcntl leases are POSIX-only. Windows still pins in-process via `_pins`
    # and serializes through storage_budget.lock soft admission.
    if os.name != "posix":
        return None
    import fcntl
    # Fixed stripes bound lock-file growth; collisions conservatively pin peers.
    fd = _open(root, DIRECTORY / "cache-leases" / f"{int(key[:2], 16) % 64:02}.lock")
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _runtime_idle(root):
    if os.name != "posix":
        return None
    import fcntl
    fd = _open(root, DIRECTORY / "runtime-use.lock")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def pin(root, relative):
    """Pin before preparing a launch, through the lifetime of its host process."""
    layout = ProjectLayout.from_root(root)
    key = _key(relative)
    identity = (os.getpid(), str(layout.root), key)
    with _mutex:
        if identity not in _pins:
            with lock(layout.root):
                _pins[identity] = _lease(layout.root, key)


def register(root, relative, *, family="codex"):
    layout = ProjectLayout.from_root(root)
    key = _key(relative)
    path = layout.resolve(relative)
    with lock(layout.root):
        records = _read(layout.root, REGISTRY, {})
        if not isinstance(records, dict) or len(records) > 1024:
            raise StorageBudgetError("cache_registry_invalid")
        records[key] = {"path": str(relative), "family": family, "last_used_ns": time.time_ns(),
                        "identity": _identity(path)}
        _write(layout.root, REGISTRY, records)


def _remove(root, record):
    """Rename to a journaled private quarantine before unlinking."""
    layout = ProjectLayout.from_root(root)
    relative = Path(record["path"])
    key = _key(relative)
    source = layout.resolve(relative)
    if _identity(source) != record["identity"]:
        raise StorageBudgetError("cache_object_changed")
    trash = layout.resolve(DIRECTORY / "quarantine" / key)
    trash.parent.mkdir(parents=True, exist_ok=True)
    if trash.exists():
        raise StorageBudgetError("cache_quarantine_conflict")
    _write(root, JOURNAL, {"version": 1, "record": record, "phase": "prepared"})
    _rename(layout.root, relative, trash.relative_to(layout.root))
    _sync(source.parent)
    _sync(trash.parent)
    if _identity(trash) != record["identity"]:
        raise StorageBudgetError("cache_object_changed")
    _write(root, JOURNAL, {"version": 1, "record": record, "phase": "committed"})
    _recover_value(root, {"version": 1, "record": record, "phase": "committed"})


def _recover(root):
    value = _read(root, JOURNAL, None)
    if value is None:
        return
    # Runtime pins all package extracts from before preparation until exit.
    runtime_fd = None
    record = value.get("record", {}) if isinstance(value, dict) else {}
    if isinstance(record, dict) and isinstance(record.get("path"), str) and Path(record["path"]).is_relative_to(PREFIXES[1]):
        runtime_fd = _runtime_idle(root)
    try:
        _recover_value(root, value)
    finally:
        if runtime_fd is not None:
            os.close(runtime_fd)


def _recover_value(root, value):
    if not isinstance(value, dict) or value.get("version") != 1 or value.get("phase") not in {"prepared", "committed"}:
        raise StorageBudgetError("cache_cleanup_journal_invalid")
    record = value["record"]
    key = _key(record["path"])
    layout = ProjectLayout.from_root(root)
    original = layout.resolve(record["path"])
    trash = layout.resolve(DIRECTORY / "quarantine" / key)
    if value["phase"] == "prepared":
        if trash.exists():
            if original.exists() or _identity(trash) != record["identity"]:
                raise StorageBudgetError("cache_cleanup_recovery_conflict")
            _rename(layout.root, trash.relative_to(layout.root), original.relative_to(layout.root))
            _sync(trash.parent)
            _sync(original.parent)
        elif not original.exists() or _identity(original) != record["identity"]:
            raise StorageBudgetError("cache_cleanup_recovery_conflict")
    else:
        if original.exists():
            raise StorageBudgetError("cache_cleanup_recovery_conflict")
        if trash.exists():
            # A committed purge may already be partial after interruption.
            info = trash.lstat()
            if (info.st_dev, info.st_ino) != (record["identity"]["device"], record["identity"]["inode"]):
                raise StorageBudgetError("cache_quarantine_changed")
            if not shutil.rmtree.avoids_symlink_attacks:
                raise StorageBudgetError("cache_safe_removal_unavailable")
            parent_fd = _directory_fd(layout.root, trash.parent.relative_to(layout.root))
            try:
                anchored = os.stat(trash.name, dir_fd=parent_fd, follow_symlinks=False)
                if (anchored.st_dev, anchored.st_ino) != (info.st_dev, info.st_ino):
                    raise StorageBudgetError("cache_quarantine_changed")
                shutil.rmtree(trash.name, dir_fd=parent_fd)
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            _sync(trash.parent)
        records = _read(root, REGISTRY, {})
        records.pop(key, None)
        _write(root, REGISTRY, records)
    layout.resolve(JOURNAL).unlink()
    _sync(layout.resolve(JOURNAL).parent)


def cleanup(root, *, apply=False, all_unused=False, expected_digest=None, keep_versions=None):
    """Unregistered caches and all leased versions remain untouched."""
    layout = ProjectLayout.from_root(root)
    removed, pinned, candidates = [], [], []
    with lock(layout.root):
        if apply:
            _recover(layout.root)
        elif (layout.root / JOURNAL).exists():
            return {"status": "recovery_required", "candidates": [], "pinned": [], "reclaim_bytes": 0}
        records = _read(layout.root, REGISTRY, {})
        if not isinstance(records, dict) or len(records) > 1024:
            raise StorageBudgetError("cache_registry_invalid")
        selected = policy(layout.root)
        families = {}
        for key, record in records.items():
            if (not isinstance(record, dict) or not isinstance(record.get("path"), str)
                    or not isinstance(record.get("family"), str)
                    or type(record.get("last_used_ns")) is not int
                    or not isinstance(record.get("identity"), dict)
                    or _key(record["path"]) != key):
                raise StorageBudgetError("cache_registry_invalid")
            families.setdefault(record["family"], []).append((key, record))
        keep = 0 if all_unused else selected["cache_versions"]
        if keep_versions is not None:
            if type(keep_versions) is not int or not 0 <= keep_versions <= selected["cache_versions"]:
                raise StorageBudgetError("cache_retention_invalid")
            keep = keep_versions
        for entries in families.values():
            if len(candidates) >= 250:
                break
            ordered = sorted(entries, key=lambda row: row[1]["last_used_ns"], reverse=True)
            for key, record in ordered[keep:]:
                runtime_fd = None
                try:
                    if Path(record["path"]).is_relative_to(PREFIXES[1]):
                        runtime_fd = _runtime_idle(layout.root)
                    fd = _lease(layout.root, key, exclusive=True)
                except BlockingIOError:
                    if runtime_fd is not None:
                        os.close(runtime_fd)
                    pinned.append(record["path"])
                    continue
                try:
                    path = layout.resolve(record["path"])
                    if not path.exists():
                        continue
                    if _identity(path) != record["identity"]:
                        raise StorageBudgetError("cache_object_changed")
                    candidates.append(record)
                    if len(candidates) >= 250:
                        break
                finally:
                    if fd is not None:
                        os.close(fd)
                    if runtime_fd is not None:
                        os.close(runtime_fd)
        digest = hashlib.sha256(json.dumps(candidates, sort_keys=True).encode()).hexdigest()
        if expected_digest is not None and expected_digest != digest:
            raise StorageBudgetError("cache_cleanup_plan_stale")
        if apply:
            for record in candidates:
                runtime_fd = None
                if Path(record["path"]).is_relative_to(PREFIXES[1]):
                    runtime_fd = _runtime_idle(layout.root)
                try:
                    fd = _lease(layout.root, _key(record["path"]), exclusive=True)
                except BaseException:
                    if runtime_fd is not None:
                        os.close(runtime_fd)
                    raise
                try:
                    _remove(layout.root, record)
                    removed.append(record["path"])
                finally:
                    if fd is not None:
                        os.close(fd)
                    if runtime_fd is not None:
                        os.close(runtime_fd)
        result = {"status": "cleaned" if apply else "planned", "candidates": candidates, "plan_digest": digest,
                  "pinned": pinned, "removed": removed,
                  "reclaim_bytes": sum(item["identity"]["bytes"] for item in candidates)}
        if apply:
            _write(layout.root, DIRECTORY / "last-cleanup.json", {**result, "at_ns": time.time_ns()})
        return result


def _close_pins():
    with _mutex:
        for fd in _pins.values():
            if fd is not None:
                os.close(fd)
        _pins.clear()


atexit.register(_close_pins)


def _after_fork():
    global _mutex
    _mutex = threading.RLock()
    _close_pins()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)
