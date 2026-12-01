"""Confined, deterministic, atomic JSON state persistence.

The public helpers require an explicit allowed root. JSON documents are encoded as
UTF-8 with sorted keys, two-space indentation, and exactly one trailing newline.
Missing-file policy belongs to callers: :func:`read_json_state` deliberately lets
``FileNotFoundError`` propagate.
"""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypeAlias

try:
    import fcntl
except ImportError:  # pragma: no cover - unavailable on Windows
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - POSIX uses fcntl above.
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None  # type: ignore[assignment]


PathLike: TypeAlias = str | os.PathLike[str]
ValidationCallback: TypeAlias = Callable[[Any], Iterable[object] | bool | None]
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PROCESS_WRITE_LOCK = threading.RLock()


class AtomicStateError(Exception):
    """Base class for atomic JSON state failures."""

    def __init__(self, message: str, *, destination: Path) -> None:
        super().__init__(message)
        self.destination = destination


class UnsafeStatePathError(AtomicStateError):
    """The destination is not safely confined to the allowed root."""

    def __init__(
        self,
        destination: Path,
        allowed_root: Path,
        *,
        reason: str,
        error_class: str | None = None,
    ) -> None:
        detail = f" ({error_class})" if error_class else ""
        super().__init__(
            f"Unsafe JSON state path {destination} for allowed root "
            f"{allowed_root}: {reason}{detail}.",
            destination=destination,
        )
        self.allowed_root = allowed_root
        self.reason = reason
        self.error_class = error_class


class StateDecodeError(AtomicStateError):
    """A state file is not valid UTF-8 JSON."""

    def __init__(self, destination: Path, *, error_class: str) -> None:
        super().__init__(
            f"Could not decode JSON state at {destination} ({error_class}).",
            destination=destination,
        )
        self.error_class = error_class


class StateValidationError(AtomicStateError):
    """A decoded or proposed state payload failed validation."""

    def __init__(
        self,
        destination: Path,
        *,
        reason: str,
        error_class: str | None = None,
    ) -> None:
        detail = f" ({error_class})" if error_class else ""
        super().__init__(
            f"JSON state validation failed for {destination}: {reason}{detail}.",
            destination=destination,
        )
        self.reason = reason
        self.error_class = error_class


class StateWriteError(AtomicStateError):
    """An atomic state write failed."""

    def __init__(
        self,
        destination: Path,
        *,
        stage: str,
        error_class: str,
        prior_state_preserved: bool,
        cleanup_error_class: str | None = None,
    ) -> None:
        outcome = (
            "the destination was not replaced"
            if prior_state_preserved
            else "replacement completed, but durability confirmation failed"
        )
        cleanup = (
            f"; temporary-file cleanup also failed ({cleanup_error_class})"
            if cleanup_error_class
            else ""
        )
        super().__init__(
            f"Atomic JSON state write failed for {destination} during {stage} "
            f"({error_class}); {outcome}{cleanup}.",
            destination=destination,
        )
        self.stage = stage
        self.error_class = error_class
        self.prior_state_preserved = prior_state_preserved
        self.cleanup_error_class = cleanup_error_class


class StateConflictError(AtomicStateError):
    """The destination no longer matches an expected byte preimage/state."""

    def __init__(
        self,
        destination: Path,
        *,
        expected_preimage_sha256: str | None,
        actual_preimage_sha256: str | None,
        expected_missing: bool = False,
        actual_exists: bool | None = None,
    ) -> None:
        destination_exists = actual_preimage_sha256 is not None if actual_exists is None else actual_exists
        expected = "missing" if expected_missing else str(expected_preimage_sha256)
        actual = actual_preimage_sha256 or ("present" if destination_exists else "missing")
        super().__init__(
            f"Atomic JSON state conflict for {destination}: expected preimage "
            f"{expected}, found {actual}; destination was not replaced.",
            destination=destination,
        )
        self.expected_preimage_sha256 = expected_preimage_sha256
        self.actual_preimage_sha256 = actual_preimage_sha256
        self.expected_missing = expected_missing
        self.actual_exists = destination_exists
        self.prior_state_preserved = True


class _NonJsonNativeValue(TypeError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _NonFiniteJsonConstant(ValueError):
    pass


def read_json_state(
    destination: PathLike,
    *,
    allowed_root: PathLike,
    validate: ValidationCallback | None = None,
) -> Any:
    """Read and optionally validate JSON state confined to ``allowed_root``.

    Validation callbacks may return an iterable of issues (the existing runtime
    schema convention), ``None``, or a boolean. No issues, ``None``, or ``True``
    means valid. Issue text is intentionally excluded from raised exceptions.
    """

    path = _resolve_confined_destination(destination, allowed_root)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StateDecodeError(path, error_class=type(exc).__name__) from None

    try:
        payload = json.loads(text, parse_constant=_reject_non_finite_constant)
    except (json.JSONDecodeError, _NonFiniteJsonConstant) as exc:
        raise StateDecodeError(path, error_class=type(exc).__name__) from None

    _run_validation(payload, path, validate)
    return payload


def atomic_write_json_state(
    destination: PathLike,
    payload: Any,
    *,
    allowed_root: PathLike,
    validate: ValidationCallback | None = None,
    expected_preimage_sha256: str | None = None,
    expect_missing: bool = False,
    _storage_reserved: bool = False,
) -> Path:
    """Atomically write deterministic JSON state inside ``allowed_root``.

    The destination parent must already exist. Data is written to a unique
    same-directory temporary file, flushed and fsynced, replaced with
    :func:`os.replace`, and followed by a directory fsync where supported.
    ``expect_missing`` provides a create-only compare-and-swap precondition and
    is mutually exclusive with ``expected_preimage_sha256``.
    """

    path = _resolve_confined_destination(destination, allowed_root)
    _run_validation(payload, path, validate)
    encoded = _encode_payload(payload, path)
    expected_preimage = _normalize_expected_preimage(expected_preimage_sha256, path)
    if type(expect_missing) is not bool:
        raise StateValidationError(path, reason="expect_missing must be a boolean")
    if expect_missing and expected_preimage is not None:
        raise StateValidationError(
            path,
            reason="expect_missing and expected_preimage_sha256 are mutually exclusive",
        )

    from contextlib import nullcontext
    admission = nullcontext()
    # Storage admission locks are POSIX/fcntl-only. Windows still serializes
    # writers through `_state_write_lock` (process lock + msvcrt byte-range).
    if not _storage_reserved and os.name == "posix":
        from .storage_budget import category, reserve
        root = Path(allowed_root).resolve()
        relative = path.relative_to(root)
        kind = category(relative)
        if kind not in {"user", "developer", "metadata"}:
            admission = reserve(root, kind, len(encoded))
    # Keep capacity errors typed rather than disguising them as write failures.
    with admission:
        return _commit_json_state(path, encoded, expect_missing, expected_preimage)


def _commit_json_state(path, encoded, expect_missing, expected_preimage):
    try:
        with _state_write_lock(path.parent):
            if expect_missing:
                _assert_destination_missing(path)
            elif expected_preimage is not None:
                _assert_expected_preimage(path, expected_preimage)
            return _write_encoded_state(path, encoded)
    except (StateConflictError, StateWriteError):
        raise
    except Exception as exc:
        raise StateWriteError(
            path,
            stage="state write lock",
            error_class=type(exc).__name__,
            prior_state_preserved=True,
        ) from None


def json_state_sha256(
    destination: PathLike,
    *,
    allowed_root: PathLike,
) -> str:
    """Return the SHA-256 of the exact confined state-file bytes."""

    path = _resolve_confined_destination(destination, allowed_root)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_encoded_state(path: Path, encoded: bytes) -> Path:

    descriptor = -1
    temporary_path: Path | None = None
    stage = "temporary-file creation"
    replaced = False
    primary_error: Exception | None = None
    cleanup_error: OSError | None = None

    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
        )
        temporary_path = Path(temporary_name)

        stage = "temporary-file write"
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())

        stage = "pre-replace hook"
        _before_replace(temporary_path, path)

        stage = "atomic replace"
        # Windows antivirus/indexers and concurrent supervised writers briefly
        # lock the destination; retry replace without changing the CAS contract.
        replace_attempts = 40 if os.name == "nt" else 1
        for attempt in range(replace_attempts):
            try:
                os.replace(temporary_path, path)
                break
            except PermissionError:
                if attempt + 1 >= replace_attempts:
                    raise
                time.sleep(min(0.5, 0.05 * (attempt + 1)))
            except OSError as exc:
                # WinError 5/32 are share/lock races that surface as OSError.
                winerror = getattr(exc, "winerror", None)
                if os.name != "nt" or winerror not in {5, 32} or attempt + 1 >= replace_attempts:
                    raise
                time.sleep(min(0.5, 0.05 * (attempt + 1)))
        replaced = True
        temporary_path = None

        stage = "directory fsync"
        _fsync_directory(path.parent)
    except Exception as exc:
        primary_error = exc
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_error = exc

    if primary_error is not None:
        raise StateWriteError(
            path,
            stage=stage,
            error_class=type(primary_error).__name__,
            prior_state_preserved=not replaced,
            cleanup_error_class=(type(cleanup_error).__name__ if cleanup_error else None),
        ) from None
    if cleanup_error is not None:
        raise StateWriteError(
            path,
            stage="temporary-file cleanup",
            error_class=type(cleanup_error).__name__,
            prior_state_preserved=not replaced,
        ) from None

    return path


def _normalize_expected_preimage(value: str | None, destination: Path) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise StateValidationError(
            destination,
            reason="expected_preimage_sha256 must be a lowercase SHA-256 digest",
        )
    return value


def _assert_expected_preimage(destination: Path, expected: str) -> None:
    try:
        actual = hashlib.sha256(destination.read_bytes()).hexdigest()
    except FileNotFoundError:
        actual = None
    except OSError as exc:
        raise StateWriteError(
            destination,
            stage="preimage read",
            error_class=type(exc).__name__,
            prior_state_preserved=True,
        ) from None
    if actual != expected:
        raise StateConflictError(
            destination,
            expected_preimage_sha256=expected,
            actual_preimage_sha256=actual,
        )


def _assert_destination_missing(destination: Path) -> None:
    """Fail a create-only write when any directory entry already exists."""

    try:
        destination.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise StateWriteError(
            destination,
            stage="create-only precondition",
            error_class=type(exc).__name__,
            prior_state_preserved=True,
        ) from None

    try:
        actual = hashlib.sha256(destination.read_bytes()).hexdigest()
    except OSError:
        actual = None
    raise StateConflictError(
        destination,
        expected_preimage_sha256=None,
        actual_preimage_sha256=actual,
        expected_missing=True,
        actual_exists=True,
    )


@contextmanager
def _state_write_lock(directory: Path) -> Iterable[None]:
    """Serialize cooperating writers while compare-and-replace is in progress."""

    with _PROCESS_WRITE_LOCK:
        if fcntl is not None:
            descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            locked = False
            try:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX)
                    locked = True
                except OSError as exc:
                    unsupported = {
                        errno.EINVAL,
                        getattr(errno, "ENOTSUP", errno.EINVAL),
                        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
                    }
                    if exc.errno not in unsupported:
                        raise
                yield
            finally:
                if locked:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
            return

        # Windows: process lock plus a same-directory byte-range lock file.
        lock_path = directory / ".atomic-state.write.lock"
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(lock_path, flags, 0o600)
        locked = False
        try:
            if msvcrt is not None:  # pragma: no cover - exercised on Windows.
                msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
                locked = True
            yield
        finally:
            if locked and msvcrt is not None:  # pragma: no cover
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            os.close(descriptor)


def _resolve_confined_destination(
    destination: PathLike,
    allowed_root: PathLike,
) -> Path:
    raw_destination = Path(destination)
    raw_root = Path(allowed_root)

    try:
        root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UnsafeStatePathError(
            raw_destination,
            raw_root,
            reason="allowed root could not be resolved",
            error_class=type(exc).__name__,
        ) from None
    if not root.is_dir():
        raise UnsafeStatePathError(
            raw_destination,
            root,
            reason="allowed root is not a directory",
        )

    if ".." in raw_destination.parts:
        raise UnsafeStatePathError(
            raw_destination,
            root,
            reason="destination contains '..' traversal",
        )

    candidate = raw_destination if raw_destination.is_absolute() else root / raw_destination
    try:
        parent = candidate.parent.resolve(strict=False)
        path = parent / candidate.name
        resolved_destination = path.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise UnsafeStatePathError(
            raw_destination,
            root,
            reason="destination could not be resolved safely",
            error_class=type(exc).__name__,
        ) from None

    if path == root:
        raise UnsafeStatePathError(
            raw_destination,
            root,
            reason="destination must name a file below the allowed root",
        )
    if not _is_within(parent, root) or not _is_within(resolved_destination, root):
        raise UnsafeStatePathError(
            raw_destination,
            root,
            reason="destination resolves outside the allowed root",
        )

    return path


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _run_validation(
    payload: Any,
    destination: Path,
    validate: ValidationCallback | None,
) -> None:
    try:
        _assert_json_native(payload, active_containers=set())
    except _NonJsonNativeValue as exc:
        raise StateValidationError(
            destination,
            reason=exc.reason,
            error_class=type(exc).__name__,
        ) from None
    except RecursionError as exc:
        raise StateValidationError(
            destination,
            reason="payload nesting exceeds the supported depth",
            error_class=type(exc).__name__,
        ) from None

    if validate is None:
        return
    try:
        result = validate(payload)
        has_issues = _validation_has_issues(result)
    except Exception as exc:
        raise StateValidationError(
            destination,
            reason="validation callback raised an exception",
            error_class=type(exc).__name__,
        ) from None
    if has_issues:
        raise StateValidationError(
            destination,
            reason="validation callback reported one or more issues",
        )


def _assert_json_native(value: Any, *, active_containers: set[int]) -> None:
    value_type = type(value)
    if value is None or value_type in {str, bool, int}:
        return
    if value_type is float:
        if not math.isfinite(value):
            raise _NonJsonNativeValue("payload contains a non-finite float")
        return
    if value_type not in {list, dict}:
        raise _NonJsonNativeValue(
            f"payload contains unsupported value type {value_type.__name__}"
        )

    identity = id(value)
    if identity in active_containers:
        raise _NonJsonNativeValue("payload contains a cyclic container")
    active_containers.add(identity)
    try:
        if value_type is list:
            for item in value:
                _assert_json_native(item, active_containers=active_containers)
            return
        for key, item in value.items():
            if type(key) is not str:
                raise _NonJsonNativeValue("payload contains a non-string object key")
            _assert_json_native(item, active_containers=active_containers)
    finally:
        active_containers.remove(identity)


def _validation_has_issues(result: Iterable[object] | bool | None) -> bool:
    if result is None:
        return False
    if type(result) is bool:
        return not result
    iterator = iter(result)
    try:
        next(iterator)
    except StopIteration:
        return False
    return True


def _encode_payload(payload: Any, destination: Path) -> bytes:
    try:
        document = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            indent=2,
            sort_keys=True,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise StateValidationError(
            destination,
            reason="payload could not be encoded as strict JSON",
            error_class=type(exc).__name__,
        ) from None
    return (document + "\n").encode("utf-8")


def _reject_non_finite_constant(_value: str) -> None:
    raise _NonFiniteJsonConstant


def _before_replace(_temporary_path: Path, _destination: Path) -> None:
    """Deterministic fault-injection seam immediately before replacement."""


def _fsync_directory(directory: Path) -> None:
    # Windows directory handles (including CreateFileW backup-semantics fds)
    # do not support durable directory fsync the way POSIX does. Skip rather
    # than turning a successful replace into a post-commit StateWriteError.
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = -1
    try:
        descriptor = os.open(directory, flags)
        os.fsync(descriptor)
    except OSError as exc:
        unsupported = {
            errno.EINVAL,
            getattr(errno, "ENOTSUP", errno.EINVAL),
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
        }
        if exc.errno not in unsupported:
            raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)


__all__ = [
    "AtomicStateError",
    "StateConflictError",
    "StateDecodeError",
    "StateValidationError",
    "StateWriteError",
    "UnsafeStatePathError",
    "atomic_write_json_state",
    "json_state_sha256",
    "read_json_state",
]
