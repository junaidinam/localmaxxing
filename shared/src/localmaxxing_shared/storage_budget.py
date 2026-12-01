"""Project-owned storage inventory and cooperative admission.

Logical reservations are not filesystem quotas. Writers must bound their own
output; uninstrumented/foreign writes are detected by the next inventory.
Unknown files and required evidence are never deleted to satisfy a budget.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import errno
import os
from pathlib import Path
import re
import shutil
import stat
import time

from .atomic_state import atomic_write_json_state, read_json_state
from .project_layout import ProjectLayout
from .project_maintenance import _open

MIB = 1024 ** 2
POLICY = Path("atlas/policies/storage.json")
DIRECTORY = Path("runs/localmaxxing/storage")
LIMITS = {"toolchains": 768 * MIB, "scratch": 768 * MIB,
          "history": 1536 * MIB, "packages": 512 * MIB,
          "logs": 128 * MIB, "metadata": 128 * MIB, "other": 256 * MIB}
SMALL_RECORD_BYTES = 64 * 1024
SMALL_RECORD_FREE_BYTES = 256 * MIB
SMALL_RECORD_CLASSES = {"metadata", "history", "logs"}


def free_floor(storage_class, required_bytes, minimum_free_bytes):
    """A control record of a few kilobytes must not wait on the package floor."""
    if (storage_class in SMALL_RECORD_CLASSES and type(required_bytes) is int
            and 0 <= required_bytes <= SMALL_RECORD_BYTES):
        return min(minimum_free_bytes, SMALL_RECORD_FREE_BYTES)
    return minimum_free_bytes
MAX_ENTRIES = 250_000
SLOTS = 64
ACCOUNTING = DIRECTORY / "accounting.json"
RECONCILE_NS = 5_000_000_000
EPHEMERAL_DIRECTORY = DIRECTORY / 'ephemeral-probes'


def _open_directory_beneath(root_fd, relative):
    descriptor = os.dup(root_fd)
    try:
        for part in relative.parts:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _probe_relative(value):
    path = Path(value)
    if (path.is_absolute() or not path.parts or path.parts[0] != 'runs' or '..' in path.parts
            or not re.fullmatch(r'\.codex-permission-probe-[a-f0-9]{12}-[A-Za-z0-9_-]{8}', path.name)):
        raise StorageBudgetError('ephemeral_probe_path_invalid')
    return path


def _read_lease_bytes(descriptor: int) -> bytes:
    if hasattr(os, "pread"):
        return os.pread(descriptor, 4096, 0)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return os.read(descriptor, 4096)


def _write_lease_bytes(descriptor: int, payload: bytes) -> None:
    os.ftruncate(descriptor, 0)
    if hasattr(os, "pwrite"):
        if os.pwrite(descriptor, payload, 0) != len(payload):
            raise OSError("short probe lease write")
    else:
        os.lseek(descriptor, 0, os.SEEK_SET)
        if os.write(descriptor, payload) != len(payload):
            raise OSError("short probe lease write")
    os.fsync(descriptor)


def register_ephemeral_probe(root, path):
    """Lease an exact host-created probe inode; never exempt matching names alone.

    The caller keeps this kernel lease through process teardown and deletion.
    Fixed slots avoid creating unbounded registry files. Stale slots grant no
    authority because inventory requires a live exclusive lease and open inode.
    """
    layout = ProjectLayout.from_root(root)
    relative = _probe_relative(Path(path).relative_to(layout.root))
    reclaim_ephemeral_probes(layout.root)
    if os.name == "nt":
        return _register_ephemeral_probe_windows(layout, relative, Path(path))
    import fcntl
    root_fd = os.open(layout.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        tree_fd = _open_directory_beneath(root_fd, relative)
        try:
            tree = os.fstat(tree_fd)
        finally:
            os.close(tree_fd)
    finally:
        os.close(root_fd)
    for slot in range(SLOTS):
        descriptor = _open(layout.root, EPHEMERAL_DIRECTORY / f'{slot}.lease')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            continue
        try:
            previous = _read_lease_bytes(descriptor)
            if previous:
                try:
                    prior = json.loads(previous)
                    prior_relative = _probe_relative(prior['path'])
                    prior_root = os.open(layout.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        prior_parent = _open_directory_beneath(prior_root, prior_relative.parent)
                        try:
                            os.stat(prior_relative.name, dir_fd=prior_parent, follow_symlinks=False)
                        finally:
                            os.close(prior_parent)
                    finally:
                        os.close(prior_root)
                except FileNotFoundError:
                    pass  # The old private tree was removed normally.
                except (ValueError, KeyError, OSError):
                    os.close(descriptor)
                    continue  # Preserve uncertain cleanup obligations.
                else:
                    os.close(descriptor)
                    continue
            payload = json.dumps({'version': 2, 'purpose': 'codex_permission_probe',
                'path': relative.as_posix(), 'device': tree.st_dev, 'inode': tree.st_ino,
                'cleanup_receipts': []}).encode()
            _write_lease_bytes(descriptor, payload)
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise
    raise StorageBudgetError('ephemeral_probe_slots_exhausted')


def _register_ephemeral_probe_windows(layout: ProjectLayout, relative: Path, path: Path) -> int:
    """Soft exclusive lease without fcntl/dir_fd (unavailable on Windows)."""
    tree = path.stat()
    registry = layout.root / EPHEMERAL_DIRECTORY
    registry.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
    for slot in range(SLOTS):
        lease_path = registry / f"{slot}.lease"
        try:
            descriptor = os.open(lease_path, flags, 0o600)
        except OSError:
            continue
        try:
            previous = _read_lease_bytes(descriptor)
            if previous:
                try:
                    prior = json.loads(previous)
                    prior_relative = _probe_relative(prior["path"])
                    if (layout.root / prior_relative).exists():
                        os.close(descriptor)
                        continue
                except (ValueError, KeyError, OSError, TypeError):
                    os.close(descriptor)
                    continue
            payload = json.dumps(
                {
                    "version": 2,
                    "purpose": "codex_permission_probe",
                    "path": relative.as_posix(),
                    "device": tree.st_dev,
                    "inode": tree.st_ino,
                    "cleanup_receipts": [],
                    "platform": "windows_soft_lease",
                }
            ).encode()
            _write_lease_bytes(descriptor, payload)
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise
    raise StorageBudgetError("ephemeral_probe_slots_exhausted")


def release_ephemeral_probe(descriptor):
    """Release after teardown; retaining a stale record is safe on process death."""
    os.close(descriptor)


def certify_ephemeral_probe_cleanup(descriptor, receipts):
    """Retain host guardian teardown proof while the exact probe lease is held.

    A free lease alone cannot prove orphan children exited. Old registrations
    and interrupted probes without these receipts never authorize cleanup.
    """
    if (not isinstance(receipts, list) or not 1 <= len(receipts) <= 8
            or any(not isinstance(v, str) or re.fullmatch(r'[a-f0-9]{64}', v) is None for v in receipts)):
        raise StorageBudgetError('ephemeral_probe_cleanup_proof_invalid')
    value = json.loads(_read_lease_bytes(descriptor))
    if value.get('version') != 2 or value.get('purpose') != 'codex_permission_probe':
        raise StorageBudgetError('ephemeral_probe_cleanup_registration_invalid')
    value['cleanup_receipts'] = receipts
    payload = json.dumps(value, sort_keys=True).encode()
    _write_lease_bytes(descriptor, payload)


def _launcher_symlinks_only(fd, tree, parent_name="", depth=0):
    """True when a dead probe holds only known Codex launcher links.

    The scan never follows a link. An empty ``.lock`` beside those links is the
    launcher's own file. Any other regular file keeps the unproven refusal.
    """
    if depth > 32:
        raise StorageBudgetError("ephemeral_probe_cleanup_depth_limit")
    launcher_dir = re.fullmatch(r"codex-arg0[A-Za-z0-9_-]+", parent_name) is not None
    with os.scandir(fd) as entries:
        for entry in entries:
            child = entry.stat(follow_symlinks=False)
            if child.st_dev != tree.st_dev or child.st_uid != os.getuid():
                raise StorageBudgetError("ephemeral_probe_cleanup_entry_unsafe")
            if stat.S_ISDIR(child.st_mode):
                child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if (os.fstat(child_fd).st_dev, os.fstat(child_fd).st_ino) != (child.st_dev, child.st_ino):
                        raise StorageBudgetError("ephemeral_probe_cleanup_changed")
                    if not _launcher_symlinks_only(child_fd, tree, entry.name, depth + 1):
                        return False
                finally:
                    os.close(child_fd)
            elif (stat.S_ISLNK(child.st_mode) and launcher_dir
                    and entry.name in {"apply_patch", "applypatch", "codex-execve-wrapper"}):
                continue
            elif (stat.S_ISREG(child.st_mode) and launcher_dir and entry.name == ".lock"
                    and child.st_size == 0 and child.st_nlink == 1):
                continue
            else:
                return False
    return True


def reclaim_ephemeral_probes(root):
    """Reclaim only exact, unlocked, guardian-certified private probe inodes.

    No path-name exception is added to inventory. An uncertain/live/replaced
    tree remains a visible prerequisite. File-descriptor traversal never follows
    links, and link targets and unknown project content are never inspected.
    """
    if os.name == "nt":
        # Windows has no fcntl leases or dir_fd reclaim; soft leases expire when
        # the probe directory is gone and the next register reuses the slot.
        return {"version": 1, "removed": [], "blocked": [], "platform": "windows_soft_reclaim"}
    import fcntl
    layout = ProjectLayout.from_root(root)
    root_fd = os.open(layout.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    removed, blocked = [], []
    try:
        try:
            registry_fd = _open_directory_beneath(root_fd, EPHEMERAL_DIRECTORY)
        except FileNotFoundError:
            return {'version': 1, 'removed': [], 'blocked': []}
        try:
            for slot in range(SLOTS):
                descriptor = parent_fd = tree_fd = None
                try:
                    descriptor = os.open(f'{slot}.lease', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                                         dir_fd=registry_fd)
                    info = os.fstat(descriptor)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.getuid() or info.st_size > 4096):
                        raise StorageBudgetError('ephemeral_probe_registration_unsafe')
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue
                    value = json.loads(os.pread(descriptor, 4096, 0))
                    relative = _probe_relative(value['path'])
                    if value.get('purpose') != 'codex_permission_probe':
                        raise StorageBudgetError('ephemeral_probe_registration_invalid')
                    parent_fd = _open_directory_beneath(root_fd, relative.parent)
                    tree_fd = os.open(relative.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                      dir_fd=parent_fd)
                    tree = os.fstat(tree_fd)
                    if (tree.st_dev != os.fstat(root_fd).st_dev or tree.st_uid != os.getuid()
                            or [tree.st_dev, tree.st_ino] != [value.get('device'), value.get('inode')]):
                        raise StorageBudgetError('ephemeral_probe_identity_changed')
                    receipts = value.get('cleanup_receipts')
                    proven = (value.get('version') == 2 and isinstance(receipts, list) and bool(receipts)
                            and all(isinstance(v, str) and re.fullmatch(r'[a-f0-9]{64}', v) for v in receipts))
                    # A crash can leave the three launcher links with no teardown
                    # receipt. Remove that exact tree. Any other child stays.
                    if not proven and not _launcher_symlinks_only(tree_fd, tree):
                        raise StorageBudgetError('ephemeral_probe_child_teardown_unproven')
                    count = [0]
                    def visit(fd, *, remove=False, depth=0):
                        if depth > 32:
                            raise StorageBudgetError('ephemeral_probe_cleanup_depth_limit')
                        with os.scandir(fd) as entries:
                            for entry in entries:
                                count[0] += 1
                                if count[0] > 8192:
                                    raise StorageBudgetError('ephemeral_probe_cleanup_entry_limit')
                                child = entry.stat(follow_symlinks=False)
                                if child.st_dev != tree.st_dev or child.st_uid != os.getuid():
                                    raise StorageBudgetError('ephemeral_probe_cleanup_entry_unsafe')
                                if stat.S_ISDIR(child.st_mode):
                                    child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                                    try:
                                        if (os.fstat(child_fd).st_dev, os.fstat(child_fd).st_ino) != (child.st_dev, child.st_ino):
                                            raise StorageBudgetError('ephemeral_probe_cleanup_changed')
                                        visit(child_fd, remove=remove, depth=depth + 1)
                                    finally:
                                        os.close(child_fd)
                                    if remove:
                                        os.rmdir(entry.name, dir_fd=fd)
                                elif stat.S_ISREG(child.st_mode) or stat.S_ISLNK(child.st_mode):
                                    if remove:
                                        os.unlink(entry.name, dir_fd=fd)
                                else:
                                    raise StorageBudgetError('ephemeral_probe_cleanup_entry_unsafe')
                    visit(tree_fd)
                    count[0] = 0
                    visit(tree_fd, remove=True)
                    current = os.stat(relative.name, dir_fd=parent_fd, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) != (tree.st_dev, tree.st_ino):
                        raise StorageBudgetError('ephemeral_probe_identity_changed')
                    os.rmdir(relative.name, dir_fd=parent_fd)
                    os.fsync(parent_fd)
                    removed.append(relative.as_posix())
                except FileNotFoundError:
                    continue
                except (OSError, ValueError, KeyError) as exc:
                    blocked.append({'slot': slot, 'reason': getattr(exc, 'reason', '') or type(exc).__name__})
                finally:
                    for fd in (tree_fd, parent_fd, descriptor):
                        if fd is not None:
                            os.close(fd)
        finally:
            os.close(registry_fd)
    finally:
        os.close(root_fd)
    return {'version': 1, 'removed': removed, 'blocked': blocked}


def _ephemeral_roots(root_fd):
    import fcntl
    roots = {}
    try:
        registry_fd = _open_directory_beneath(root_fd, EPHEMERAL_DIRECTORY)
    except FileNotFoundError:
        return roots
    try:
        for slot in range(SLOTS):
            descriptor = None
            try:
                descriptor = os.open(f'{slot}.lease', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=registry_fd)
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > 4096:
                    continue
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    continue  # No live owner: stale records are ordinary inventory.
                except BlockingIOError:
                    pass
                value = json.loads(os.read(descriptor, 4096))
                if value.get('version') not in {1, 2} or value.get('purpose') != 'codex_permission_probe':
                    continue
                relative = _probe_relative(value['path'])
                tree_fd = _open_directory_beneath(root_fd, relative)
                tree = os.fstat(tree_fd)
                if [tree.st_dev, tree.st_ino] != [value.get('device'), value.get('inode')]:
                    os.close(tree_fd)
                    continue
                if relative in roots:
                    os.close(roots[relative])
                roots[relative] = tree_fd
            except (FileNotFoundError, ValueError, KeyError):
                continue  # Missing/partial registration grants no exemption.
            finally:
                if descriptor is not None:
                    os.close(descriptor)
    except BaseException:
        for descriptor in roots.values():
            os.close(descriptor)
        raise
    finally:
        os.close(registry_fd)
    return roots


def _accounting(root, *, force=False):
    """Conservative high-water charges; crashes never refund uncertain writes."""
    identity = root.stat()
    now = time.monotonic_ns()
    try:
        value = read_json_state(ACCOUNTING, allowed_root=root)
    except FileNotFoundError:
        value = None
    if value is not None:
        if (not isinstance(value, dict) or value.get("version") != 1
                or type(value.get("scanned_ns")) is not int
                or not isinstance(value.get("charged"), dict)
                or set(value["charged"]) != set(LIMITS)
                or any(type(n) is not int or n < 0 for n in value["charged"].values())):
            raise StorageBudgetError("storage_accounting_invalid")
        if (not force and value.get("root_identity") == [identity.st_dev, identity.st_ino]
                and 0 <= now - value["scanned_ns"] < RECONCILE_NS):
            return value
    snapshot = inventory(root, managed_only=True)
    if (not snapshot["complete"] and any(issue.get("reason") == "symlink_not_followed"
                                         for issue in snapshot["issues"])):
        reclaim_ephemeral_probes(root)
        snapshot = inventory(root, managed_only=True)
    if not snapshot["complete"]:
        raise StorageBudgetError("storage_inventory_incomplete", issues=snapshot["issues"],
                                 attempts=snapshot.get("attempts", 1))
    return {"version": 1, "root_identity": [identity.st_dev, identity.st_ino], "scanned_ns": now,
            "charged": {kind: snapshot["categories"][kind]["logical_bytes"] for kind in LIMITS}}


class StorageBudgetError(ValueError):
    def __init__(self, reason, **details):
        self.reason = reason
        self.capacity_snapshot = {"resource": "project_storage", "scope": "selected_project",
            "admission_class": "transient_pressure", "reason": reason,
            "wake_condition": "storage_space_or_budget_available",
            "retention": "preserve_required_evidence", **details}
        super().__init__(reason)


def default_policy():
    return {"version": 1, "max_generated_bytes": sum(LIMITS.values()),
            "class_limits": dict(LIMITS), "minimum_free_bytes": 2 * 1024 ** 3,
            "automatic_cleanup": True, "cache_versions": 2,
            # Two frozen products, their rollback pair, bundled runtimes and
            # an isolated rebuild exceed 6 GiB even with healthy disk space.
            # Explicit project policies remain authoritative in policy().
            "developer_max_bytes": 12 * 1024 ** 3}


def validate_policy(value):
    defaults = default_policy()
    if not isinstance(value, dict) or set(value) != set(defaults):
        raise StorageBudgetError("storage_policy_invalid")
    if type(value["version"]) is not int or value["version"] != 1:
        raise StorageBudgetError("storage_policy_version_unsupported")
    for key in ("max_generated_bytes", "minimum_free_bytes", "cache_versions", "developer_max_bytes"):
        if type(value[key]) is not int or not 0 < value[key] <= 2 ** 50:
            raise StorageBudgetError("storage_policy_invalid")
    if type(value["automatic_cleanup"]) is not bool or not 1 <= value["cache_versions"] <= 10:
        raise StorageBudgetError("storage_policy_invalid")
    limits = value["class_limits"]
    if not isinstance(limits, dict) or set(limits) != set(LIMITS) or any(
            type(n) is not int or not 0 < n <= 2 ** 50 for n in limits.values()):
        raise StorageBudgetError("storage_policy_invalid")
    return value


def policy(root):
    layout = ProjectLayout.from_root(root)
    try:
        value = read_json_state(POLICY, allowed_root=layout.root)
    except FileNotFoundError:
        return default_policy()  # Legacy projects have limits before migration.
    return validate_policy(value)


def configure(root, value):
    layout = ProjectLayout.from_root(root)
    value = validate_policy(value)
    with lock(layout.root):
        layout.resolve(POLICY.parent).mkdir(parents=True, exist_ok=True)
        atomic_write_json_state(POLICY, value, allowed_root=layout.root)
    return value


def resize_policy(value, maximum_bytes):
    value = validate_policy(value)
    if type(maximum_bytes) is not int or not 1024 ** 2 <= maximum_bytes <= 1024 ** 4:
        raise StorageBudgetError("storage_generated_budget_invalid")
    previous = value["max_generated_bytes"]
    return validate_policy({**value, "max_generated_bytes": maximum_bytes,
        "class_limits": {key: max(1, amount * maximum_bytes // previous)
                         for key, amount in value["class_limits"].items()}})


def category(relative):
    from .storage_control import is_control_path
    if is_control_path(relative):
        return "metadata"
    parts = Path(relative).parts
    if not parts:
        return "user"
    if parts[0] in {"dist", "build", ".local-state"} or ".build" in parts:
        return "developer"
    if parts[0] == "outputs":
        return "user" if parts[1:2] in {("deliverables",), ("exports",)} else "history"
    if parts[0] != "runs":
        return "user"
    tail = parts[2:] if len(parts) > 1 and parts[1] == "localmaxxing" else parts[1:]
    if (len(tail) == 3 and tail[0] == 'supervised'
            and tail[1].startswith('run-') and tail[2] in {
                'effect-ledger.sqlite', 'effect-ledger.sqlite-wal',
                'effect-ledger.sqlite-shm', 'effect-ledger.sqlite-journal'}):
        return 'metadata'
    if tail[:2] == ("cache", "toolchains"):
        return "toolchains"
    if tail and tail[0] in {"scratch", "sandboxes", "worktrees"}:
        return "scratch"
    if tail and tail[0] == "cache":
        return "packages"
    if tail and tail[0] in {"logs", "providers"}:
        return "logs"
    if tail and tail[0] in {"storage", "resource-reservations", "maintenance"}:
        return "metadata"
    return "history"


def inventory(root, *, managed_only=False, maximum_entries=MAX_ENTRIES, maximum_issues=100):
    """Restart whole scans after transient churn; never admit a partial count."""
    for attempt in range(1, 4):
        result = _inventory_once(root, managed_only=managed_only, maximum_entries=maximum_entries,
                                 maximum_issues=maximum_issues)
        result["attempts"] = attempt
        if result["complete"] or not all(issue.get("retryable") for issue in result["issues"]):
            break
    return result


def _inventory_once(root, *, managed_only=False, maximum_entries=MAX_ENTRIES, maximum_issues=100):
    """No link traversal, file content reads, or writes. Incomplete is explicit."""
    if os.name != "posix":
        return _inventory_once_windows(
            root,
            managed_only=managed_only,
            maximum_entries=maximum_entries,
            maximum_issues=maximum_issues,
        )
    layout = ProjectLayout.from_root(root)
    rows = {key: {"logical_bytes": 0, "allocated_bytes": 0, "files": 0}
            for key in (*LIMITS, "developer", "user")}
    issues, seen, count = [], set(), 0
    unique_allocated = 0
    root_fd = os.open(layout.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    device = os.fstat(root_fd).st_dev

    operation, current_path = "scandir", "."
    ephemeral = {}
    entered_ephemeral = set()

    def disappeared_probe(path):
        for relative, descriptor in ephemeral.items():
            if path == relative:
                # The exact opened inode was actually removed, not replaced.
                if os.fstat(descriptor).st_nlink == 0:
                    return True
            elif relative in path.parents and relative in entered_ephemeral:
                return True
        return False

    def walk(fd, relative):
        nonlocal count, unique_allocated
        nonlocal operation, current_path
        operation, current_path = "scandir", str(relative)
        with os.scandir(fd) as entries:
            for entry in entries:
                count += 1
                if count > maximum_entries:
                    raise StorageBudgetError("storage_inventory_entry_limit")
                path = relative / entry.name
                if managed_only and relative == Path(".") and entry.name not in {"runs", "outputs"}:
                    continue
                if managed_only and relative == Path("outputs") and entry.name in {"deliverables", "exports"}:
                    continue
                operation, current_path = "stat", str(path)
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    if disappeared_probe(path):
                        continue
                    raise
                if stat.S_ISLNK(info.st_mode):
                    # Codex creates launcher links inside its private leased
                    # probe. Count the link inode, never its target. Matching a
                    # name without the exact live probe inode grants nothing.
                    leased_launcher = any(base in entered_ephemeral and base in path.parents
                        and len(path.relative_to(base).parts) == 4
                        and path.relative_to(base).parts[:2] in {('tmp', 'arg0'), ('tmp', 'arg0-macos')}
                        and re.fullmatch(r'codex-arg0[A-Za-z0-9_-]+', path.parent.name)
                        and path.name in {'apply_patch', 'applypatch', 'codex-execve-wrapper'}
                        for base in ephemeral)
                    if leased_launcher:
                        row = rows[category(path)]
                        allocated = getattr(info, 'st_blocks', 0) * 512
                        row['logical_bytes'] += info.st_size
                        row['allocated_bytes'] += allocated
                        row['files'] += 1
                        identity = (info.st_dev, info.st_ino)
                        if identity not in seen:
                            unique_allocated += allocated
                            seen.add(identity)
                    else:
                        issues.append({"path": str(path), "reason": "symlink_not_followed"})
                elif info.st_dev != device:
                    issues.append({"path": str(path), "reason": "mount_not_followed"})
                elif stat.S_ISDIR(info.st_mode):
                    operation = "open_directory"
                    try:
                        child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    except FileNotFoundError:
                        if disappeared_probe(path):
                            continue
                        raise
                    try:
                        if (os.fstat(child).st_dev, os.fstat(child).st_ino) != (info.st_dev, info.st_ino):
                            raise StorageBudgetError("storage_inventory_changed")
                        if path in ephemeral:
                            registered = os.fstat(ephemeral[path])
                            if (info.st_dev, info.st_ino) == (registered.st_dev, registered.st_ino):
                                entered_ephemeral.add(path)
                        if (len(path.parts) == 5 and path.parts[:3] == ('runs', 'localmaxxing', 'frontier-workspaces')
                                and re.fullmatch(r'frontier-[a-f0-9]{24}', path.parts[3])
                                and path.name == 'tree'):
                            for nested, descriptor in _ephemeral_roots(child).items():
                                anchored = path / nested
                                if anchored in ephemeral:
                                    os.close(ephemeral[anchored])
                                ephemeral[anchored] = descriptor
                        walk(child, path)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode):
                    row = rows[category(path)]
                    row["logical_bytes"] += info.st_size
                    allocated = getattr(info, "st_blocks", 0) * 512
                    row["allocated_bytes"] += allocated
                    row["files"] += 1
                    identity = (info.st_dev, info.st_ino)
                    if identity not in seen:
                        unique_allocated += allocated
                        seen.add(identity)
                else:
                    issues.append({"path": str(path), "reason": "special_file_not_counted"})
    try:
        ephemeral = _ephemeral_roots(root_fd)
        walk(root_fd, Path("."))
    except (OSError, StorageBudgetError) as exc:
        code = getattr(exc, "errno", None)
        reason = getattr(exc, "reason", "storage_inventory_unavailable")
        issues.append({"reason": reason, "errno": code, "path": current_path,
                       "operation": operation, "retryable": code in {errno.ENOENT, errno.ESTALE}
                       or reason == "storage_inventory_changed"})
    finally:
        for descriptor in ephemeral.values():
            os.close(descriptor)
        os.close(root_fd)
    return {"version": 1, "root": str(layout.root), "complete": not issues,
            "categories": rows, "issues": issues[:maximum_issues], "issue_count": len(issues),
            "entries": count, "logical_bytes": sum(r["logical_bytes"] for r in rows.values()),
            "allocated_bytes": sum(r["allocated_bytes"] for r in rows.values()),
            "unique_inode_allocated_bytes": unique_allocated,
            "generated_bytes": sum(rows[k]["logical_bytes"] for k in LIMITS),
            "copy_estimate_kind": "logical_bytes_excludes_destination_overhead",
            "apfs_shared_extent_accounting": "unavailable"}


def _inventory_once_windows(
    root,
    *,
    managed_only=False,
    maximum_entries=MAX_ENTRIES,
    maximum_issues=100,
):
    """Path-based inventory for Windows (no POSIX directory fds / O_NOFOLLOW).

    Same category math and no-follow policy as the POSIX walker. TOCTOU is
    weaker without dir_fd anchors; that is acceptable for the guardian
    watchdog and admission estimates on nt.
    """

    layout = ProjectLayout.from_root(root)
    rows = {
        key: {"logical_bytes": 0, "allocated_bytes": 0, "files": 0}
        for key in (*LIMITS, "developer", "user")
    }
    issues, seen, count = [], set(), 0
    unique_allocated = 0
    operation, current_path = "scandir", "."

    def walk(directory: Path, relative: Path) -> None:
        nonlocal count, unique_allocated, operation, current_path
        operation, current_path = "scandir", str(relative)
        try:
            entries = list(os.scandir(directory))
        except FileNotFoundError:
            return
        for entry in entries:
            count += 1
            if count > maximum_entries:
                raise StorageBudgetError("storage_inventory_entry_limit")
            path = relative / entry.name
            if managed_only and relative == Path(".") and entry.name not in {"runs", "outputs"}:
                continue
            if managed_only and relative == Path("outputs") and entry.name in {
                "deliverables",
                "exports",
            }:
                continue
            operation, current_path = "stat", str(path)
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as exc:
                issues.append(
                    {
                        "path": str(path),
                        "reason": "storage_inventory_unavailable",
                        "errno": getattr(exc, "errno", None),
                        "operation": operation,
                        "retryable": False,
                    }
                )
                continue
            if entry.is_symlink():
                issues.append({"path": str(path), "reason": "symlink_not_followed"})
                continue
            if entry.is_dir(follow_symlinks=False):
                walk(Path(entry.path), path)
                continue
            if not entry.is_file(follow_symlinks=False):
                issues.append({"path": str(path), "reason": "special_file_not_counted"})
                continue
            row = rows[category(path)]
            row["logical_bytes"] += info.st_size
            allocated = int(getattr(info, "st_blocks", 0) or 0) * 512
            if allocated <= 0:
                allocated = info.st_size
            row["allocated_bytes"] += allocated
            row["files"] += 1
            identity = (getattr(info, "st_dev", 0), getattr(info, "st_ino", 0), str(path))
            if identity not in seen:
                unique_allocated += allocated
                seen.add(identity)

    try:
        walk(Path(layout.root), Path("."))
    except StorageBudgetError as exc:
        issues.append(
            {
                "reason": getattr(exc, "reason", "storage_inventory_unavailable"),
                "errno": None,
                "path": current_path,
                "operation": operation,
                "retryable": False,
            }
        )
    return {
        "version": 1,
        "root": str(layout.root),
        "complete": not issues,
        "categories": rows,
        "issues": issues[:maximum_issues],
        "issue_count": len(issues),
        "entries": count,
        "logical_bytes": sum(r["logical_bytes"] for r in rows.values()),
        "allocated_bytes": sum(r["allocated_bytes"] for r in rows.values()),
        "unique_inode_allocated_bytes": unique_allocated,
        "generated_bytes": sum(rows[k]["logical_bytes"] for k in LIMITS),
        "copy_estimate_kind": "logical_bytes_excludes_destination_overhead",
        "apfs_shared_extent_accounting": "unavailable",
    }


@contextmanager
def lock(root):
    # fcntl directory locks are POSIX-only; Windows writers still serialize via
    # atomic-state locks and ordinary filesystem replace semantics.
    if os.name != "posix":
        yield
        return
    import fcntl
    fd = _open(ProjectLayout.from_root(root).root, DIRECTORY / "admission.lock")
    try:
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise StorageBudgetError("storage_admission_in_flight") from exc
                time.sleep(0.005)
        yield
    finally:
        os.close(fd)


@contextmanager
def reserve(root, storage_class, required_bytes, *, usage_reader=shutil.disk_usage):
    """Hold a fixed kernel-owned slot until the allocating effect settles."""
    if storage_class not in LIMITS or type(required_bytes) is not int or required_bytes < 0:
        raise StorageBudgetError("storage_reservation_invalid")
    if os.name != "posix":
        yield
        return
    import fcntl
    layout = ProjectLayout.from_root(root)
    slot = None
    admitted = False
    try:
        with lock(layout.root):
            selected = policy(layout.root)
            accounting = _accounting(layout.root)
            pending = {key: 0 for key in LIMITS}
            live_claims = []
            for index in range(SLOTS):
                fd = _open(layout.root, DIRECTORY / f"slot-{index:02}.lock")
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        record = json.loads(os.read(fd, 1024))
                        kind, amount = record.get("class"), record.get("bytes")
                        if kind not in LIMITS or type(amount) is not int or amount < 0:
                            raise StorageBudgetError("storage_reservation_record_invalid")
                        pending[kind] += amount
                        live_claims.append(record)
                    else:
                        if slot is None:
                            slot, fd = fd, None
                finally:
                    if fd is not None:
                        os.close(fd)
            if slot is None:
                raise StorageBudgetError("storage_reservation_slots_full")
            allocation_limit = selected["max_generated_bytes"]
            if storage_class != "metadata":
                allocation_limit -= min(selected["class_limits"]["metadata"], allocation_limit // 16)
            def uncharged_claims(ledger):
                # A live claim precharged in this exact inventory generation is
                # already in the ledger. After any scan it must be charged again
                # as outstanding headroom: observed materialization cannot prove
                # that a live writer has finished or that uncertain bytes are free.
                amounts = {key: 0 for key in LIMITS}
                for claim in live_claims:
                    if (claim.get('accounting_scanned_ns') != ledger['scanned_ns']
                            or claim.get('root_identity') != ledger['root_identity']):
                        amounts[claim['class']] += claim['bytes']
                return amounts
            outstanding = uncharged_claims(accounting)
            if (sum(accounting["charged"].values()) + sum(outstanding.values()) + required_bytes > allocation_limit
                    or accounting["charged"][storage_class] + outstanding[storage_class] + required_bytes > selected["class_limits"][storage_class]):
                accounting = _accounting(layout.root, force=True)
                outstanding = uncharged_claims(accounting)
            used = sum(accounting["charged"].values())
            free = int(usage_reader(layout.root).free)
            class_used = accounting["charged"][storage_class]
            details = {"used_bytes": used, "reserved_bytes": sum(pending.values()),
                       "uncharged_reservation_bytes": sum(outstanding.values()),
                       "accounting_scanned_ns": accounting['scanned_ns'],
                       "required_bytes": required_bytes, "limit_bytes": selected["max_generated_bytes"],
                       "free_bytes": free, "storage_class": storage_class}
            if (used + sum(outstanding.values()) + required_bytes > allocation_limit
                    or class_used + outstanding[storage_class] + required_bytes > selected["class_limits"][storage_class]):
                raise StorageBudgetError("storage_budget_exhausted", **details)
            if free - sum(pending.values()) - required_bytes < free_floor(
                    storage_class, required_bytes, selected["minimum_free_bytes"]):
                raise StorageBudgetError("storage_volume_capacity_wait", **details)
            raw = json.dumps({"class": storage_class, "bytes": required_bytes,
                              'accounting_scanned_ns': accounting['scanned_ns'],
                              'root_identity': accounting['root_identity']}).encode()
            os.ftruncate(slot, 0)
            if os.write(slot, raw) != len(raw):
                raise StorageBudgetError("storage_reservation_write_incomplete")
            os.fsync(slot)
            accounting["charged"][storage_class] += required_bytes
            atomic_write_json_state(ACCOUNTING, accounting, allowed_root=layout.root)
        admitted = True
        yield details
    except (OSError, ValueError) as exc:
        if admitted or isinstance(exc, StorageBudgetError):
            raise
        raise StorageBudgetError("storage_reservation_unavailable") from exc
    finally:
        if slot is not None:
            os.close(slot)


def status(root):
    result = inventory(root)
    selected = policy(root)
    result["policy"] = selected
    result["policy_source"] = "project" if (Path(root) / POLICY).exists() else "defaults"
    result["over_budget"] = result["generated_bytes"] > selected["max_generated_bytes"] or any(
        result["categories"][key]["logical_bytes"] > limit for key, limit in selected["class_limits"].items())
    result["user_data_auto_deleted"] = False
    result["accounting"] = {"kind": "conservative_precharged_ledger", "reconcile_seconds": RECONCILE_NS / 1e9,
                            "foreign_writes": "detected_at_reconciliation_not_kernel_enforced"}
    result["active_reservations"] = active_reservations(root)
    try:
        result["last_cleanup"] = read_json_state(DIRECTORY / "last-cleanup.json", allowed_root=root)
    except FileNotFoundError:
        result["last_cleanup"] = None
    return result


def active_reservations(root):
    """Read existing slots only; an incomplete observation is never zero."""
    import fcntl
    layout = ProjectLayout.from_root(root)
    total, count = 0, 0
    for index in range(SLOTS):
        descriptor = None
        try:
            path = layout.resolve(DIRECTORY / f"slot-{index:02}.lock")
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise StorageBudgetError("storage_reservation_record_invalid")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                value = json.loads(os.read(descriptor, 1024))
                if value.get("class") not in LIMITS or type(value.get("bytes")) is not int or value["bytes"] < 0:
                    raise StorageBudgetError("storage_reservation_record_invalid")
                total += value["bytes"]
                count += 1
        except FileNotFoundError:
            continue
        except (OSError, ValueError, TypeError, AttributeError):
            return {"complete": False, "bytes": None, "count": None}
        finally:
            if descriptor is not None:
                os.close(descriptor)
    return {"complete": True, "bytes": total, "count": count}


def capacity_reason(root):
    """Read-only process watchdog; never authorizes reclamation."""
    return capacity_observation(root)['reason']


def safe_inventory_issues(issues):
    """Retain correlation without disclosing project names or following links."""
    import hashlib
    result = []
    for issue in issues[:8]:
        if not isinstance(issue, dict):
            continue
        row = {k: issue[k] for k in ('reason', 'errno', 'operation', 'retryable') if k in issue}
        if isinstance(issue.get('path'), str):
            row['path_sha256'] = hashlib.sha256(issue['path'].encode()).hexdigest()
        result.append(row)
    return result


def capacity_observation(root):
    """A bounded typed snapshot; an incomplete observation never means zero use."""
    observed = {'reason': None, 'at': time.time(), 'failure_domain': 'host', 'issues': []}
    try:
        selected = policy(root)
        if shutil.disk_usage(root).free < selected["minimum_free_bytes"]:
            return {**observed, 'reason': 'storage_volume_capacity_wait'}
        snapshot = inventory(root, managed_only=True)
        if not snapshot["complete"]:
            return {**observed, 'reason': 'storage_inventory_incomplete',
                    'issues': safe_inventory_issues(snapshot['issues']),
                    'attempts': snapshot.get('attempts', 1)}
        if (snapshot["generated_bytes"] > selected["max_generated_bytes"] or any(
                snapshot["categories"][kind]["logical_bytes"] > limit for kind, limit in selected["class_limits"].items())):
            return {**observed, 'reason': 'storage_budget_exhausted'}
        return observed
    except (OSError, ValueError):
        return {**observed, 'reason': 'storage_monitor_unavailable'}


class ActiveStorageObservation:
    """Short grace for a running bounded effect, never new-write admission."""
    def __init__(self, grace_seconds=10):
        self.grace_seconds = grace_seconds
        self.uncertain_since = None

    def observe(self, reason, now):
        if reason not in {'storage_inventory_incomplete', 'storage_monitor_unavailable'}:
            self.uncertain_since = None
            return reason
        if self.uncertain_since is None:
            self.uncertain_since = now
        return reason if now - self.uncertain_since >= self.grace_seconds else None


def managed_root(path):
    """Recover the project from a host-compiled managed runtime path only."""
    path = Path(path).absolute()
    for ancestor in (path, *path.parents):
        if ancestor.name == "localmaxxing" and ancestor.parent.name == "runs":
            return ancestor.parent.parent
    return None
