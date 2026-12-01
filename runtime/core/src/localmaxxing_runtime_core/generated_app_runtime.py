"""Validated, content-addressed runtime cache for generated applications."""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import nullcontext, contextmanager
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import threading
import time
from typing import Any
import uuid
from zipfile import BadZipFile, ZipFile

from localmaxxing_lmxapp.generated_app_profiles import (
    GeneratedAppLaunchPlan,
    PythonHandlerWebRuntimePlan,
    parse_generated_app_launch_plan,
)
from localmaxxing_lmxapp.generated_app_security import (
    MAX_EXPANDED_BYTES,
    MAX_MEMBER_BYTES,
    MAX_MEMBER_COUNT,
    MAX_MEMBER_PATH_BYTES,
    GeneratedAppSecurityReport,
    ScannedGeneratedAppArchive,
    load_scanned_generated_app_archive,
)
from localmaxxing_shared.paths import generated_app_cache_root
from localmaxxing_shared.project_layout import discover_project_root


GENERATED_APP_CACHE_SCHEMA_VERSION = 2
GENERATED_APP_CACHE_LAYOUT_VERSION = "v1"
GENERATED_APP_CACHE_MARKER = ".localmaxxing-cache.json"
MAX_CACHE_MANIFEST_BYTES = 2 * 1024 * 1024

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CACHE_LOCK = threading.RLock()


@contextmanager
def _cache_process_lock(root):
    """Serialize extraction/repair across Runtime processes, with bounded wait."""
    try:
        import fcntl
    except ImportError:  # pragma: no cover - native Windows
        fcntl = None  # type: ignore[assignment]
    try:
        import msvcrt
    except ImportError:  # pragma: no cover
        msvcrt = None  # type: ignore[assignment]

    lock_path = Path(root) / ".prepare.lock"
    Path(root).mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    # Prefer the POSIX confined opener when directory fds are available.
    if fcntl is not None and hasattr(os, "O_DIRECTORY"):
        from localmaxxing_shared.project_maintenance import _open
        fd = _open(root, Path(".prepare.lock"))
    else:  # pragma: no cover - exercised on Windows
        fd = os.open(lock_path, flags, 0o600)
    locked = ""
    try:
        deadline = time.monotonic() + 2
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = "fcntl"
                elif msvcrt is not None:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = "msvcrt"
                else:
                    raise GeneratedAppRuntimeError("cache_prepare_lock_unavailable", field="cache_root")
                break
            except (BlockingIOError, OSError):
                if time.monotonic() >= deadline:
                    raise GeneratedAppRuntimeError("cache_prepare_busy", field="cache_root")
                time.sleep(0.01)
        yield
    finally:
        if locked == "fcntl" and fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        elif locked == "msvcrt" and msvcrt is not None:  # pragma: no cover
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


class GeneratedAppRuntimeError(ValueError):
    """A stable package-cache or runtime-preparation failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class PreparedGeneratedAppRuntime:
    canonical_artifact_path: Path
    artifact_sha256: str
    cache_path: Path
    cache_manifest_sha256: str
    content_root_path: Path
    entry_path: Path
    cache_reused: bool
    plan: GeneratedAppLaunchPlan
    security_report: GeneratedAppSecurityReport


@dataclass(frozen=True)
class GeneratedAppCacheValidation:
    cache_path: Path
    artifact_sha256: str
    cache_manifest_sha256: str
    member_count: int
    entry_path: Path


def prepare_generated_app_runtime(
    artifact_path: Path,
    *,
    project_root: Path | None = None,
    cache_root: Path | None = None,
    expected_artifact_sha256: str | None = None,
) -> PreparedGeneratedAppRuntime:
    """Scan one artifact snapshot and materialize only those accepted bytes."""

    expected = _expected_digest(expected_artifact_sha256)
    scanned = load_scanned_generated_app_archive(artifact_path)
    if expected is not None and scanned.report.artifact_sha256 != expected:
        raise GeneratedAppRuntimeError("artifact_digest_changed", field="artifact")
    _after_archive_scan(scanned)

    members, plan = _validated_members_and_plan(scanned)
    expected_cache_manifest_sha256 = hashlib.sha256(
        _cache_marker_bytes(scanned.report, members, plan)
    ).hexdigest()
    storage_project_root = (
        Path(project_root).expanduser().resolve()
        if project_root is not None
        else discover_project_root(scanned.canonical_artifact_path)
    )
    root = _prepare_cache_root(
        cache_root
        if cache_root is not None
        else generated_app_cache_root(storage_project_root)
    )
    layout = _prepare_directory(root / GENERATED_APP_CACHE_LAYOUT_VERSION, root)
    target = layout / scanned.report.artifact_sha256

    from localmaxxing_shared.storage_budget import reserve
    managed_root = None
    if root.parts[-4:] == ("runs", "localmaxxing", "cache", "generated-apps"):
        managed_root = root.parents[3]
    if managed_root is not None:
        from localmaxxing_shared import storage_cache
        from localmaxxing_shared.storage_budget import policy
        storage_cache.pin(managed_root, target.relative_to(managed_root))
        if policy(managed_root)["automatic_cleanup"]:
            storage_cache.cleanup(managed_root, apply=True)
    capacity = (reserve(managed_root, "packages", sum(map(len, members.values())) + MAX_CACHE_MANIFEST_BYTES)
                if managed_root is not None and not target.exists() else nullcontext())
    with capacity, _CACHE_LOCK, _cache_process_lock(root):
        reused = _reuse_or_replace_cache(target, scanned.report, members, plan)
        if not reused:
            _materialize_cache(layout, target, scanned.report, members, plan)
        validation = revalidate_generated_app_cache(
            target,
            expected_artifact_sha256=scanned.report.artifact_sha256,
            expected_cache_manifest_sha256=expected_cache_manifest_sha256,
        )
        if managed_root is not None:
            storage_cache.register(managed_root, target.relative_to(managed_root), family="generated-apps")

    return PreparedGeneratedAppRuntime(
        canonical_artifact_path=scanned.canonical_artifact_path,
        artifact_sha256=scanned.report.artifact_sha256,
        cache_path=target,
        cache_manifest_sha256=validation.cache_manifest_sha256,
        content_root_path=target / "content",
        entry_path=validation.entry_path,
        cache_reused=reused,
        plan=plan,
        security_report=scanned.report,
    )


def revalidate_generated_app_cache(
    cache_path: Path,
    *,
    expected_artifact_sha256: str,
    expected_cache_manifest_sha256: str,
) -> GeneratedAppCacheValidation:
    """Recheck marker, file set, and every digest immediately before handoff."""

    expected_artifact = _expected_digest(expected_artifact_sha256)
    expected_marker = _expected_digest(expected_cache_manifest_sha256)
    if expected_artifact is None or expected_marker is None:
        raise GeneratedAppRuntimeError(
            "cache_binding_digest_required", field="cache_manifest_sha256"
        )
    root = Path(cache_path)
    if not root.is_absolute():
        raise GeneratedAppRuntimeError("canonical_cache_path_required", field="cache")
    _require_directory(root, "cache")
    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppRuntimeError("cache_missing", field="cache") from exc
    if resolved_root != root:
        raise GeneratedAppRuntimeError("canonical_cache_path_required", field="cache")
    if root.name != expected_artifact:
        raise GeneratedAppRuntimeError("cache_digest_path_mismatch", field="cache")
    marker_path = root / GENERATED_APP_CACHE_MARKER
    marker_bytes = _read_cache_regular_file(
        marker_path,
        GENERATED_APP_CACHE_MARKER,
        maximum_bytes=MAX_CACHE_MANIFEST_BYTES,
    )
    marker_sha256 = hashlib.sha256(marker_bytes).hexdigest()
    if marker_sha256 != expected_marker:
        raise GeneratedAppRuntimeError(
            "cache_manifest_digest_mismatch", field=GENERATED_APP_CACHE_MARKER
        )
    marker = _parse_cache_marker(marker_bytes)
    if marker["artifact_sha256"] != expected_artifact:
        raise GeneratedAppRuntimeError(
            "cache_artifact_digest_mismatch", field="artifact_sha256"
        )

    records = marker["members"]
    expected_files = {GENERATED_APP_CACHE_MARKER}
    expanded_bytes = 0
    for record in records:
        relative = record["path"]
        expected_files.add(relative)
        data = _read_cache_regular_file(
            root.joinpath(*PurePosixPath(relative).parts),
            relative,
            maximum_bytes=MAX_MEMBER_BYTES,
        )
        if (
            len(data) != record["size_bytes"]
            or hashlib.sha256(data).hexdigest() != record["sha256"]
        ):
            raise GeneratedAppRuntimeError(
                "cached_member_digest_mismatch", field=relative
            )
        expanded_bytes += len(data)
        if expanded_bytes > MAX_EXPANDED_BYTES:
            raise GeneratedAppRuntimeError(
                "cached_expanded_size_exceeded", field=relative
            )
    actual_files, actual_directories = _cache_tree_inventory(root)
    if actual_files != expected_files:
        raise GeneratedAppRuntimeError("cache_file_set_mismatch", field="cache")
    expected_directories = _expected_cache_directories(expected_files)
    if actual_directories != expected_directories:
        raise GeneratedAppRuntimeError(
            "cache_directory_set_mismatch", field="cache"
        )

    entry_relative = marker["entry_path"]
    if entry_relative not in expected_files:
        raise GeneratedAppRuntimeError("cached_entry_missing", field="entry_path")
    entry_path = root.joinpath(*PurePosixPath(entry_relative).parts)
    return GeneratedAppCacheValidation(
        cache_path=root,
        artifact_sha256=expected_artifact,
        cache_manifest_sha256=marker_sha256,
        member_count=len(records),
        entry_path=entry_path,
    )


def _validated_members_and_plan(
    scanned: ScannedGeneratedAppArchive,
) -> tuple[dict[str, bytes], GeneratedAppLaunchPlan]:
    try:
        with ZipFile(BytesIO(scanned.archive_bytes), "r") as archive:
            members = {
                info.filename: archive.read(info) for info in archive.infolist()
            }
    except (BadZipFile, OSError, RuntimeError) as exc:
        raise GeneratedAppRuntimeError(
            "validated_archive_unreadable", field="artifact"
        ) from exc
    if tuple(sorted(members)) != scanned.report.member_paths:
        raise GeneratedAppRuntimeError(
            "validated_member_set_changed", field="artifact"
        )
    try:
        manifest = json.loads(members["manifest.json"].decode("utf-8"))
        plan = parse_generated_app_launch_plan(manifest)
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise GeneratedAppRuntimeError(
            "validated_manifest_unreadable", field="manifest.json"
        ) from exc
    if (
        hashlib.sha256(scanned.archive_bytes).hexdigest()
        != scanned.report.artifact_sha256
    ):
        raise GeneratedAppRuntimeError(
            "validated_artifact_digest_changed", field="artifact"
        )
    return members, plan


def _prepare_cache_root(value: Path | None) -> Path:
    selected = Path(value) if value is not None else generated_app_cache_root()
    selected = selected.expanduser()
    try:
        selected.mkdir(parents=True, mode=0o700, exist_ok=True)
        metadata = selected.lstat()
    except OSError as exc:
        raise GeneratedAppRuntimeError(
            "cache_root_unavailable", field="cache_root"
        ) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_root_symlink_rejected", field="cache_root"
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_root_directory_required", field="cache_root"
        )
    try:
        os.chmod(selected, 0o700)
        return selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppRuntimeError(
            "cache_root_unavailable", field="cache_root"
        ) from exc


def _prepare_directory(path: Path, allowed_root: Path) -> Path:
    try:
        path.mkdir(mode=0o700, exist_ok=True)
        metadata = path.lstat()
    except (OSError, RuntimeError, ValueError) as exc:
        raise GeneratedAppRuntimeError(
            "cache_directory_unavailable", field=path.name
        ) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_directory_symlink_rejected", field=path.name
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppRuntimeError("cache_directory_required", field=path.name)
    try:
        os.chmod(path, 0o700)
        resolved = path.resolve(strict=True)
        resolved.relative_to(allowed_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise GeneratedAppRuntimeError(
            "cache_directory_unavailable", field=path.name
        ) from exc
    return resolved


def _reuse_or_replace_cache(
    target: Path,
    report: GeneratedAppSecurityReport,
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
) -> bool:
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_target_symlink_rejected", field="cache"
        )
    try:
        _revalidate_cache_against_members(target, report, members, plan)
        return True
    except GeneratedAppRuntimeError:
        quarantine = target.parent / f".invalid-{target.name}-{uuid.uuid4().hex}"
        try:
            os.rename(target, quarantine)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise GeneratedAppRuntimeError(
                "corrupt_cache_quarantine_failed", field="cache"
            ) from exc
        _remove_cache_tree(quarantine)
        return False


def _materialize_cache(
    layout: Path,
    target: Path,
    report: GeneratedAppSecurityReport,
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
) -> None:
    temporary_root = Path(
        tempfile.mkdtemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=layout
        )
    )
    staging = temporary_root / target.name
    try:
        staging.mkdir(mode=0o700)
        os.chmod(staging, 0o700)
        for relative, data in sorted(members.items()):
            destination = staging.joinpath(*PurePosixPath(relative).parts)
            _write_extracted_file(staging, destination, data)
        marker_bytes = _cache_marker_bytes(report, members, plan)
        _write_extracted_file(
            staging, staging / GENERATED_APP_CACHE_MARKER, marker_bytes
        )
        _fsync_tree_files(staging)
        _revalidate_cache_against_members(staging, report, members, plan)
        _harden_cache_tree(staging)
        _before_cache_install(staging, target)
        try:
            os.rename(staging, target)
        except OSError:
            if target.exists():
                _revalidate_cache_against_members(target, report, members, plan)
                return
            raise
        _fsync_directory(layout)
    except GeneratedAppRuntimeError:
        raise
    except OSError as exc:
        raise GeneratedAppRuntimeError(
            "cache_install_failed", field=type(exc).__name__
        ) from exc
    finally:
        if temporary_root.exists():
            _remove_cache_tree(temporary_root)


def _revalidate_cache_against_members(
    cache: Path,
    report: GeneratedAppSecurityReport,
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
) -> None:
    expected_marker_bytes = _cache_marker_bytes(report, members, plan)
    validation = revalidate_generated_app_cache(
        cache,
        expected_artifact_sha256=report.artifact_sha256,
        expected_cache_manifest_sha256=hashlib.sha256(
            expected_marker_bytes
        ).hexdigest(),
    )
    actual_marker_bytes = _read_cache_regular_file(
        cache / GENERATED_APP_CACHE_MARKER,
        GENERATED_APP_CACHE_MARKER,
        maximum_bytes=MAX_CACHE_MANIFEST_BYTES,
    )
    if actual_marker_bytes != expected_marker_bytes:
        raise GeneratedAppRuntimeError(
            "cache_marker_member_mismatch", field="members"
        )
    marker = _parse_cache_marker(actual_marker_bytes)
    expected = {
        path: (hashlib.sha256(data).hexdigest(), len(data))
        for path, data in members.items()
    }
    actual = {
        record["path"]: (record["sha256"], record["size_bytes"])
        for record in marker["members"]
    }
    if actual != expected:
        raise GeneratedAppRuntimeError(
            "cache_marker_member_mismatch", field="members"
        )
    if marker["manifest_sha256"] != report.manifest_sha256:
        raise GeneratedAppRuntimeError(
            "cache_manifest_binding_mismatch", field="manifest_sha256"
        )
    if marker["artifact_index_sha256"] != report.artifact_index_sha256:
        raise GeneratedAppRuntimeError(
            "cache_index_binding_mismatch", field="artifact_index_sha256"
        )
    if marker["app_id"] != report.app_id:
        raise GeneratedAppRuntimeError("cache_app_binding_mismatch", field="app_id")
    for field in ("artifact_role", "readiness", "product_ready", "legacy_role"):
        if marker[field] != getattr(report, field):
            raise GeneratedAppRuntimeError(
                "cache_role_binding_mismatch", field=field
            )
    if validation.entry_path != cache / "content" / Path(
        _runtime_entry_resource_path(plan)
    ):
        raise GeneratedAppRuntimeError(
            "cache_entry_binding_mismatch", field="entry_path"
        )


def _write_extracted_file(root: Path, destination: Path, data: bytes) -> None:
    try:
        destination.relative_to(root)
    except ValueError as exc:
        raise GeneratedAppRuntimeError(
            "cache_write_escape", field=destination.name
        ) from exc
    parent = root
    for part in destination.relative_to(root).parts[:-1]:
        parent = parent / part
        try:
            parent.mkdir(mode=0o700)
        except FileExistsError:
            pass
        metadata = parent.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise GeneratedAppRuntimeError("cache_parent_unsafe", field=part)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(destination, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise GeneratedAppRuntimeError(
            "cache_member_write_failed", field=destination.name
        ) from exc


def _parse_cache_marker(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_CACHE_MANIFEST_BYTES:
        raise GeneratedAppRuntimeError(
            "cache_manifest_size_exceeded", field=GENERATED_APP_CACHE_MARKER
        )
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field=GENERATED_APP_CACHE_MARKER
        ) from exc
    fields = {
        "schema_version",
        "artifact_sha256",
        "manifest_sha256",
        "artifact_index_sha256",
        "app_id",
        "artifact_role",
        "readiness",
        "product_ready",
        "legacy_role",
        "entry_path",
        "members",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field=GENERATED_APP_CACHE_MARKER
        )
    for digest_field in (
        "artifact_sha256",
        "manifest_sha256",
        "artifact_index_sha256",
    ):
        digest = value.get(digest_field)
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise GeneratedAppRuntimeError(
                "cache_manifest_invalid", field=digest_field
            )
    if value.get("schema_version") != GENERATED_APP_CACHE_SCHEMA_VERSION:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="schema_version"
        )
    if not isinstance(value.get("app_id"), str):
        raise GeneratedAppRuntimeError("cache_manifest_invalid", field="app_id")
    if value.get("artifact_role") not in {
        "project_shell",
        "generated_preview",
        "product_candidate",
        "generated_application",
    }:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="artifact_role"
        )
    if not isinstance(value.get("readiness"), str):
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="readiness"
        )
    if type(value.get("product_ready")) is not bool:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="product_ready"
        )
    if type(value.get("legacy_role")) is not bool:
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="legacy_role"
        )
    entry_path = value.get("entry_path")
    if not isinstance(entry_path, str):
        raise GeneratedAppRuntimeError(
            "cache_manifest_invalid", field="entry_path"
        )
    _safe_cache_relative(entry_path)
    records = value.get("members")
    if (
        not isinstance(records, list)
        or not records
        or len(records) > MAX_MEMBER_COUNT
    ):
        raise GeneratedAppRuntimeError("cache_manifest_invalid", field="members")
    paths: list[str] = []
    expanded_bytes = 0
    for record in records:
        if not isinstance(record, dict) or set(record) != {
            "path",
            "sha256",
            "size_bytes",
        }:
            raise GeneratedAppRuntimeError(
                "cache_manifest_invalid", field="members"
            )
        path = record.get("path")
        digest = record.get("sha256")
        size = record.get("size_bytes")
        if not isinstance(path, str):
            raise GeneratedAppRuntimeError(
                "cache_manifest_invalid", field="members.path"
            )
        _safe_cache_relative(path)
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise GeneratedAppRuntimeError("cache_manifest_invalid", field=path)
        if type(size) is not int or size < 0:
            raise GeneratedAppRuntimeError("cache_manifest_invalid", field=path)
        if size > MAX_MEMBER_BYTES:
            raise GeneratedAppRuntimeError(
                "cache_manifest_member_size_exceeded", field=path
            )
        expanded_bytes += size
        if expanded_bytes > MAX_EXPANDED_BYTES:
            raise GeneratedAppRuntimeError(
                "cache_manifest_expanded_size_exceeded", field=path
            )
        paths.append(path)
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        raise GeneratedAppRuntimeError("cache_manifest_invalid", field="members")
    return value


def _cache_tree_inventory(root: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError as exc:
            raise GeneratedAppRuntimeError(
                "cache_inventory_failed", field="cache"
            ) from exc
        for entry in entries:
            relative = Path(entry.path).relative_to(root).as_posix()
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise GeneratedAppRuntimeError(
                    "cache_inventory_failed", field=relative
                ) from exc
            if stat.S_ISLNK(metadata.st_mode):
                raise GeneratedAppRuntimeError(
                    "cache_symlink_rejected", field=relative
                )
            if stat.S_ISDIR(metadata.st_mode):
                directories.add(relative)
                pending.append(Path(entry.path))
            elif stat.S_ISREG(metadata.st_mode):
                files.add(relative)
            else:
                raise GeneratedAppRuntimeError(
                    "cache_regular_file_required", field=relative
                )
    return files, directories


def _expected_cache_directories(files: set[str]) -> set[str]:
    directories: set[str] = set()
    for value in files:
        path = PurePosixPath(value)
        for parent in path.parents:
            if parent.as_posix() != ".":
                directories.add(parent.as_posix())
    return directories


def _read_cache_regular_file(
    path: Path,
    field: str,
    *,
    maximum_bytes: int = MAX_MEMBER_BYTES,
) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise GeneratedAppRuntimeError("cached_member_missing", field=field) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError("cache_symlink_rejected", field=field)
    if not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_regular_file_required", field=field
        )
    if metadata.st_size > maximum_bytes:
        raise GeneratedAppRuntimeError("cached_member_size_exceeded", field=field)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        # Windows defaults to text mode without O_BINARY; CRLF members then
        # shrink on read and false-trigger cached_member_changed →
        # activation_core_rejected in the Runtime host.
        | getattr(os, "O_BINARY", 0)
    )
    try:
        descriptor = os.open(path, flags)
        try:
            before = os.fstat(descriptor)
            if before.st_size > maximum_bytes:
                raise GeneratedAppRuntimeError(
                    "cached_member_size_exceeded", field=field
                )
            chunks: list[bytes] = []
            remaining = maximum_bytes + 1
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
    except GeneratedAppRuntimeError:
        raise
    except OSError as exc:
        raise GeneratedAppRuntimeError(
            "cached_member_unreadable", field=field
        ) from exc
    if _identity(before) != _identity(after) or len(data) != before.st_size:
        raise GeneratedAppRuntimeError("cached_member_changed", field=field)
    if len(data) > maximum_bytes:
        raise GeneratedAppRuntimeError("cached_member_size_exceeded", field=field)
    return data


def _require_directory(path: Path, field: str) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise GeneratedAppRuntimeError("cache_missing", field=field) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError("cache_symlink_rejected", field=field)
    if not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppRuntimeError("cache_directory_required", field=field)


def _safe_cache_relative(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (
        not value
        or "\\" in value
        or len(value.encode("utf-8")) > MAX_MEMBER_PATH_BYTES
        or path.is_absolute()
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise GeneratedAppRuntimeError(
            "cache_manifest_path_unsafe", field=value
        )
    return path


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def _json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _cache_marker_bytes(
    report: GeneratedAppSecurityReport,
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
) -> bytes:
    return _json_bytes(
        {
            "schema_version": GENERATED_APP_CACHE_SCHEMA_VERSION,
            "artifact_sha256": report.artifact_sha256,
            "manifest_sha256": report.manifest_sha256,
            "artifact_index_sha256": report.artifact_index_sha256,
            "app_id": report.app_id,
            "artifact_role": report.artifact_role,
            "readiness": report.readiness,
            "product_ready": report.product_ready,
            "legacy_role": report.legacy_role,
            "entry_path": f"content/{_runtime_entry_resource_path(plan)}",
            "members": [
                {
                    "path": relative,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                }
                for relative, data in sorted(members.items())
            ],
        }
    )


def _runtime_entry_resource_path(plan: GeneratedAppLaunchPlan) -> str:
    """Return the path relative to the Runtime's sealed ``content`` root."""

    value = plan.runtime.entry_path
    from localmaxxing_lmxapp.static_records_contract import StaticRecordsRuntimePlan
    if isinstance(plan.runtime, (PythonHandlerWebRuntimePlan, StaticRecordsRuntimePlan)):
        path = PurePosixPath(value)
        if path.parts[:1] != ("content",) or len(path.parts) < 2:
            raise GeneratedAppRuntimeError(
                "cache_entry_binding_mismatch", field="entry_path"
            )
        return PurePosixPath(*path.parts[1:]).as_posix()
    return value


def _harden_cache_tree(root: Path) -> None:
    directories: list[Path] = []
    for directory, _names, filenames in os.walk(root):
        current = Path(directory)
        directories.append(current)
        for filename in filenames:
            os.chmod(current / filename, 0o444)
    for directory in sorted(
        directories, key=lambda path: len(path.parts), reverse=True
    ):
        os.chmod(directory, 0o700)


def _fsync_tree_files(root: Path) -> None:
    # Windows FlushFileBuffers requires a writable handle; O_RDONLY fsync fails
    # with errno 9 (Bad file descriptor) even for ordinary files.
    flags = os.O_RDWR if os.name == "nt" else os.O_RDONLY
    for directory, _names, filenames in os.walk(root):
        current = Path(directory)
        for filename in filenames:
            descriptor = os.open(current / filename, flags)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        _fsync_directory(current)


def _fsync_directory(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        # Windows often denies directory handles used only for durability flush.
        if os.name == "nt":
            return
        raise
    try:
        os.fsync(descriptor)
    except OSError:
        if os.name != "nt":
            raise
    finally:
        os.close(descriptor)


def _remove_cache_tree(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_cleanup_symlink_rejected", field="cache"
        )
    if stat.S_ISREG(metadata.st_mode):
        try:
            os.chmod(path, 0o600)
            path.unlink()
            return
        except OSError as exc:
            raise GeneratedAppRuntimeError(
                "cache_cleanup_failed", field="cache"
            ) from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppRuntimeError(
            "cache_cleanup_unsafe_type", field="cache"
        )
    try:
        for directory, names, filenames in os.walk(
            path, topdown=False, followlinks=False
        ):
            current = Path(directory)
            os.chmod(current, 0o700)
            for filename in filenames:
                child = current / filename
                if child.is_symlink():
                    child.unlink()
                else:
                    os.chmod(child, 0o600)
                    child.unlink()
            for name in names:
                child = current / name
                if child.is_symlink():
                    child.unlink()
                else:
                    os.chmod(child, 0o700)
                    child.rmdir()
        path.rmdir()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise GeneratedAppRuntimeError(
            "cache_cleanup_failed", field="cache"
        ) from exc


def _expected_digest(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise GeneratedAppRuntimeError(
            "invalid_expected_digest", field="artifact_sha256"
        )
    return value


def _identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
    )


def _after_archive_scan(scanned: ScannedGeneratedAppArchive) -> None:
    """Test seam for package replacement after the validated snapshot is read."""


def _before_cache_install(staging: Path, target: Path) -> None:
    """Test seam for a crash after validation but before atomic publication."""


__all__ = [
    "GENERATED_APP_CACHE_LAYOUT_VERSION",
    "GENERATED_APP_CACHE_MARKER",
    "GENERATED_APP_CACHE_SCHEMA_VERSION",
    "GeneratedAppCacheValidation",
    "GeneratedAppRuntimeError",
    "PreparedGeneratedAppRuntime",
    "prepare_generated_app_runtime",
    "revalidate_generated_app_cache",
]
