from __future__ import annotations

"""Closed, replay-safe IPC contract for generated Python handlers.

This module deliberately does not import or execute generated source.  The native
Runtime validates a bounded frame here and only then calls an already-admitted
handler adapter.  Transport is an inherited IPC stream/XPC equivalent; there is
no socket listener or unauthenticated loopback fallback in the V2 contract.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Callable, Iterator, Mapping, Protocol, Sequence


PYTHON_HANDLER_PROTOCOL_VERSION = 1
PYTHON_HANDLER_TRANSPORT = "bounded-ipc-v1"
PYTHON_HANDLER_JOURNAL_SCHEMA_VERSION = 1
DEFAULT_MAX_FRAME_BYTES = 1_048_576
MAX_PYTHON_HANDLER_FRAME_BYTES = DEFAULT_MAX_FRAME_BYTES
DEFAULT_MAX_VALUE_BYTES = 524_288
DEFAULT_MAX_PROGRESS_FRAMES = 128

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_SESSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_REQUEST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_METHOD = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")


class PythonHandlerProtocolError(ValueError):
    """Stable protocol failure safe to return to an untrusted peer."""

    def __init__(self, code: str, *, field: str = "", request_id: str = "") -> None:
        self.code = code
        self.field = field
        self.request_id = request_id
        super().__init__(":".join(part for part in (code, field) if part))

    @property
    def reason(self) -> str:
        return self.code

    def to_frame(self) -> dict[str, Any]:
        frame: dict[str, Any] = {
            "type": "error",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "code": self.code,
        }
        if self.field:
            frame["field"] = self.field
        if self.request_id:
            frame["request_id"] = self.request_id
        return frame


@dataclass(frozen=True)
class PythonHandlerLimits:
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    max_params_bytes: int = DEFAULT_MAX_VALUE_BYTES
    max_result_bytes: int = DEFAULT_MAX_VALUE_BYTES
    max_progress_frames: int = DEFAULT_MAX_PROGRESS_FRAMES
    ready_timeout_seconds: int = 20
    request_timeout_seconds: int = 30
    shutdown_grace_seconds: int = 3
    terminate_grace_seconds: int = 2

    def __post_init__(self) -> None:
        bounds = {
            "max_frame_bytes": (1_024, 16 * 1_048_576),
            "max_params_bytes": (1, 8 * 1_048_576),
            "max_result_bytes": (1, 8 * 1_048_576),
            "max_progress_frames": (0, 10_000),
            "ready_timeout_seconds": (1, 300),
            "request_timeout_seconds": (1, 3_600),
            "shutdown_grace_seconds": (0, 60),
            "terminate_grace_seconds": (0, 60),
        }
        for name, (minimum, maximum) in bounds.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-LIMITS", field=name
                )
        if self.max_params_bytes > self.max_frame_bytes:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-LIMITS", field="max_params_bytes"
            )
        # Reserve framing/correlation overhead so an admitted result can always
        # be serialized before a mutation result is committed.
        if self.max_result_bytes + 512 > self.max_frame_bytes:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-LIMITS", field="max_result_bytes"
            )

    def to_dict(self) -> dict[str, int]:
        return {
            name: getattr(self, name)
            for name in (
                "max_frame_bytes",
                "max_params_bytes",
                "max_result_bytes",
                "max_progress_frames",
                "ready_timeout_seconds",
                "request_timeout_seconds",
                "shutdown_grace_seconds",
                "terminate_grace_seconds",
            )
        }

    @classmethod
    def from_mapping(cls, value: object) -> "PythonHandlerLimits":
        if not isinstance(value, dict) or set(value) != set(cls().to_dict()):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="limits"
            )
        return cls(**value)  # type: ignore[arg-type]


@dataclass(frozen=True)
class PythonHandlerInitialization:
    artifact_sha256: str
    effective_app_identity: str
    session_id: str
    capability_manifest_sha256: str
    declared_methods: tuple[str, ...]
    mutating_methods: tuple[str, ...] | None = None
    limits: PythonHandlerLimits = field(default_factory=PythonHandlerLimits)
    protocol_version: int = PYTHON_HANDLER_PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if (
            type(self.protocol_version) is not int
            or self.protocol_version != PYTHON_HANDLER_PROTOCOL_VERSION
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-VERSION", field="protocol_version"
            )
        for name in ("artifact_sha256", "capability_manifest_sha256"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-INIT", field=name
                )
        if (
            not isinstance(self.effective_app_identity, str)
            or not _IDENTITY.fullmatch(self.effective_app_identity)
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IDENTITY", field="effective_app_identity"
            )
        if not isinstance(self.session_id, str) or not _SESSION.fullmatch(
            self.session_id
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="session_id"
            )
        if not isinstance(self.declared_methods, tuple) or any(
            not isinstance(item, str) for item in self.declared_methods
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="declared_methods"
            )
        methods = tuple(sorted(self.declared_methods))
        if (
            not methods
            or len(methods) > 256
            or len(set(methods)) != len(methods)
            or any(not isinstance(item, str) or not _METHOD.fullmatch(item) for item in methods)
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="declared_methods"
            )
        object.__setattr__(self, "declared_methods", methods)
        if self.mutating_methods is not None and (
            not isinstance(self.mutating_methods, tuple)
            or any(not isinstance(item, str) for item in self.mutating_methods)
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="mutating_methods"
            )
        mutating = methods if self.mutating_methods is None else tuple(
            sorted(self.mutating_methods)
        )
        if (
            len(set(mutating)) != len(mutating)
            or any(item not in methods for item in mutating)
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="mutating_methods"
            )
        object.__setattr__(self, "mutating_methods", mutating)
        if not isinstance(self.limits, PythonHandlerLimits):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="limits"
            )

    @property
    def package_sha256(self) -> str:
        """Contract vocabulary alias for ``artifact_sha256``."""

        return self.artifact_sha256

    def to_frame(self) -> dict[str, Any]:
        return {
            "type": "initialize",
            "protocol_version": self.protocol_version,
            "artifact_sha256": self.artifact_sha256,
            "effective_app_identity": self.effective_app_identity,
            "session_id": self.session_id,
            "capability_manifest_sha256": self.capability_manifest_sha256,
            "declared_methods": list(self.declared_methods),
            "mutating_methods": list(self.mutating_methods or ()),
            "limits": self.limits.to_dict(),
        }

    @classmethod
    def from_frame(cls, value: object) -> "PythonHandlerInitialization":
        expected = {
            "type",
            "protocol_version",
            "artifact_sha256",
            "effective_app_identity",
            "session_id",
            "capability_manifest_sha256",
            "declared_methods",
            "mutating_methods",
            "limits",
        }
        if not isinstance(value, dict) or set(value) != expected or value.get("type") != "initialize":
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-INIT")
        methods = value.get("declared_methods")
        mutating = value.get("mutating_methods")
        if not isinstance(methods, list) or not isinstance(mutating, list):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="declared_methods"
            )
        return cls(
            protocol_version=value.get("protocol_version"),  # type: ignore[arg-type]
            artifact_sha256=value.get("artifact_sha256"),  # type: ignore[arg-type]
            effective_app_identity=value.get("effective_app_identity"),  # type: ignore[arg-type]
            session_id=value.get("session_id"),  # type: ignore[arg-type]
            capability_manifest_sha256=value.get("capability_manifest_sha256"),  # type: ignore[arg-type]
            declared_methods=tuple(methods),
            mutating_methods=tuple(mutating),
            limits=PythonHandlerLimits.from_mapping(value.get("limits")),
        )


@dataclass(frozen=True)
class PythonHandlerRequest:
    request_id: str
    method: str
    params: Mapping[str, Any]
    mutation: bool


class PythonHandlerInvoker(Protocol):
    def __call__(
        self,
        method: str,
        params: Mapping[str, Any],
        context: "PythonHandlerRequestContext",
    ) -> Any: ...


class PythonHandlerMutationRecovery(Protocol):
    """Read-only lookup for an effect committed by a Runtime-owned service."""

    def __call__(
        self,
        method: str,
        params: Mapping[str, Any],
        request_id: str,
    ) -> tuple[bool, Any]: ...


class PythonHandlerRequestContext:
    """Narrow request context exposed to an admitted handler adapter."""

    def __init__(
        self,
        request: PythonHandlerRequest,
        *,
        cancellation: threading.Event,
        emit_progress: Callable[[Any], None],
    ) -> None:
        self.request_id = request.request_id
        self.mutation = request.mutation
        self.idempotency_key = request.request_id
        self._cancellation = cancellation
        self._emit_progress = emit_progress

    @property
    def cancelled(self) -> bool:
        return self._cancellation.is_set()

    def progress(self, value: Any) -> None:
        self._emit_progress(value)


class PythonHandlerRequestJournal:
    """Durable identity/session-bound mutation request and result journal."""

    def __init__(
        self,
        database_path: Path,
        *,
        effective_app_identity: str,
        session_id: str,
    ) -> None:
        if not _IDENTITY.fullmatch(effective_app_identity):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-IDENTITY")
        if not _SESSION.fullmatch(session_id):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-INIT", field="session_id")
        selected = Path(database_path).expanduser()
        if not selected.is_absolute():
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-JOURNAL", field="database_path"
            )
        try:
            selected.parent.lstat()
            resolved_parent = selected.parent.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-JOURNAL", field="database_path"
            ) from exc
        if (
            selected.parent.is_symlink()
            or not selected.parent.is_dir()
            or resolved_parent != selected.parent
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-JOURNAL", field="database_path"
            )
        _require_safe_optional_journal_file(selected)
        self.path = selected
        self.effective_app_identity = effective_app_identity
        self.session_id = session_id
        self._lock = threading.RLock()
        self._initialize()
        os.chmod(self.path, 0o600)

    def recover(self, request_id: str, request_sha256: str) -> Any | None:
        """Return a committed result, ``None`` for new, or fail closed in-doubt."""

        found, result = self._lookup(request_id, request_sha256)
        return result if found else None

    def _lookup(self, request_id: str, request_sha256: str) -> tuple[bool, Any]:
        """Distinguish a new request from a committed JSON ``null`` result."""

        _request_id(request_id)
        _digest(request_sha256, "request_sha256")
        with self._lock, self._journal_connection() as connection:
            row = connection.execute(
                "SELECT request_sha256, status, result_json FROM handler_requests "
                "WHERE effective_app_identity = ? AND session_id = ? AND request_id = ?",
                (self.effective_app_identity, self.session_id, request_id),
            ).fetchone()
        if row is None:
            return False, None
        if row[0] != request_sha256:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IDEMPOTENCY", request_id=request_id
            )
        if row[1] != "committed":
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IN-DOUBT", request_id=request_id
            )
        if not isinstance(row[2], str):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-JOURNAL-CORRUPT")
        try:
            result = json.loads(
                row[2],
                object_pairs_hook=_closed_json_object,
                parse_constant=_reject_json_constant,
            )
            _validate_json_depth(result)
        except (
            json.JSONDecodeError,
            PythonHandlerProtocolError,
            ValueError,
            RecursionError,
        ) as exc:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-JOURNAL-CORRUPT"
            ) from exc
        return True, result

    def begin(self, request_id: str, request_sha256: str) -> tuple[bool, Any]:
        found, recovered = self._lookup(request_id, request_sha256)
        if found:
            return True, recovered
        with self._lock, self._journal_connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO handler_requests("
                    "effective_app_identity, session_id, request_id, request_sha256, status, result_json"
                    ") VALUES (?, ?, ?, ?, 'started', NULL)",
                    (
                        self.effective_app_identity,
                        self.session_id,
                        request_id,
                        request_sha256,
                    ),
                )
                connection.commit()
            except sqlite3.IntegrityError:
                connection.rollback()
                found, recovered = self._lookup(request_id, request_sha256)
                if found:
                    return True, recovered
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-IN-DOUBT", request_id=request_id
                )
        return False, None

    def commit(self, request_id: str, request_sha256: str, result: Any) -> None:
        encoded = _json_bytes(result, code="LMXAPP-E-HANDLER-RESULT")
        with self._lock, self._journal_connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT request_sha256, status, result_json FROM handler_requests "
                "WHERE effective_app_identity = ? AND session_id = ? AND request_id = ?",
                (self.effective_app_identity, self.session_id, request_id),
            ).fetchone()
            if row is None or row[0] != request_sha256:
                connection.rollback()
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-IDEMPOTENCY", request_id=request_id
                )
            if row[1] == "committed":
                connection.rollback()
                if row[2] != encoded.decode("utf-8"):
                    raise PythonHandlerProtocolError(
                        "LMXAPP-E-HANDLER-IDEMPOTENCY", request_id=request_id
                    )
                return
            connection.execute(
                "UPDATE handler_requests SET status = 'committed', result_json = ? "
                "WHERE effective_app_identity = ? AND session_id = ? AND request_id = ?",
                (
                    encoded.decode("utf-8"),
                    self.effective_app_identity,
                    self.session_id,
                    request_id,
                ),
            )
            connection.commit()

    def record_committed(
        self, request_id: str, request_sha256: str, result: Any
    ) -> None:
        """Atomically seed a recovered committed result (crash-test/recovery API)."""

        _request_id(request_id)
        _digest(request_sha256, "request_sha256")
        encoded = _json_bytes(result, code="LMXAPP-E-HANDLER-RESULT").decode("utf-8")
        with self._lock, self._journal_connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT request_sha256, status, result_json FROM handler_requests "
                "WHERE effective_app_identity = ? AND session_id = ? AND request_id = ?",
                (self.effective_app_identity, self.session_id, request_id),
            ).fetchone()
            if row is not None and row != (request_sha256, "committed", encoded):
                connection.rollback()
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-IDEMPOTENCY", request_id=request_id
                )
            if row is None:
                connection.execute(
                    "INSERT INTO handler_requests VALUES (?, ?, ?, ?, 'committed', ?)",
                    (
                        self.effective_app_identity,
                        self.session_id,
                        request_id,
                        request_sha256,
                        encoded,
                    ),
                )
            connection.commit()

    def checkpoint(self) -> tuple[int, int, int]:
        with self._lock, self._journal_connection() as connection:
            row = connection.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
            return int(row[0]), int(row[1]), int(row[2])

    def _connect(self) -> sqlite3.Connection:
        _require_safe_optional_journal_file(self.path)
        try:
            connection = sqlite3.connect(self.path, timeout=30)
            connection.execute("PRAGMA busy_timeout = 30000")
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            return connection
        except sqlite3.Error as exc:
            try:
                connection.close()
            except (NameError, sqlite3.Error):
                pass
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-JOURNAL") from exc

    @contextmanager
    def _journal_connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except PythonHandlerProtocolError:
            connection.rollback()
            raise
        except sqlite3.Error as exc:
            connection.rollback()
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-JOURNAL") from exc
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock, self._journal_connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS handler_journal_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS handler_requests (
                    effective_app_identity TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('started', 'committed')),
                    result_json TEXT,
                    PRIMARY KEY(effective_app_identity, session_id, request_id)
                );
                """
            )
            expected = {
                "schema_version": str(PYTHON_HANDLER_JOURNAL_SCHEMA_VERSION),
                "effective_app_identity": self.effective_app_identity,
            }
            current = dict(
                connection.execute(
                    "SELECT key, value FROM handler_journal_metadata"
                ).fetchall()
            )
            if current and current != expected:
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-IDENTITY")
            if not current:
                connection.executemany(
                    "INSERT INTO handler_journal_metadata(key, value) VALUES (?, ?)",
                    sorted(expected.items()),
                )


class PythonHandlerProtocolSession:
    """One initialized, closed-set protocol session over an external IPC stream."""

    def __init__(
        self,
        initialization: PythonHandlerInitialization,
        *,
        invoker: PythonHandlerInvoker,
        journal: PythonHandlerRequestJournal | None = None,
        mutation_recovery: PythonHandlerMutationRecovery | None = None,
    ) -> None:
        if not isinstance(initialization, PythonHandlerInitialization):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-INIT")
        if not callable(invoker):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-INIT", field="invoker")
        if journal is not None and (
            journal.effective_app_identity != initialization.effective_app_identity
            or journal.session_id != initialization.session_id
        ):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-IDENTITY")
        self.initialization = initialization
        self.invoker = invoker
        self.journal = journal
        if mutation_recovery is not None and not callable(mutation_recovery):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-INIT", field="mutation_recovery"
            )
        self.mutation_recovery = mutation_recovery
        self._initialized = False
        self._closed = False
        self._active: dict[str, threading.Event] = {}
        self._completed_reads: set[str] = set()
        self._lock = threading.RLock()

    def handle_frame(self, value: bytes | str | Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
        """Validate and handle one frame, always returning stable protocol frames."""

        try:
            frame = decode_python_handler_frame(
                value, maximum_bytes=self.initialization.limits.max_frame_bytes
            )
            return self._handle(frame)
        except PythonHandlerProtocolError as exc:
            return (exc.to_frame(),)

    dispatch = handle_frame

    def process_frame(self, value: bytes) -> bytes:
        """IPC-stream adapter: one input frame to newline-delimited output frames."""

        return b"".join(
            encode_python_handler_frame(
                frame, maximum_bytes=self.initialization.limits.max_frame_bytes
            )
            for frame in self.handle_frame(value)
        )

    def _handle(self, frame: dict[str, Any]) -> tuple[dict[str, Any], ...]:
        kind = frame.get("type")
        if not self._initialized:
            if kind != "initialize":
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-NOT-INITIALIZED")
            received = PythonHandlerInitialization.from_frame(frame)
            if received != self.initialization:
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-INIT-BINDING")
            with self._lock:
                if self._initialized:
                    raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-DUPLICATE")
                self._initialized = True
            return (
                {
                    "type": "ready",
                    "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                    "session_id": self.initialization.session_id,
                    "effective_app_identity": self.initialization.effective_app_identity,
                    "artifact_sha256": self.initialization.artifact_sha256,
                    "capability_manifest_sha256": (
                        self.initialization.capability_manifest_sha256
                    ),
                    "declared_methods": list(
                        self.initialization.declared_methods
                    ),
                    "mutating_methods": list(
                        self.initialization.mutating_methods or ()
                    ),
                    "limits": self.initialization.limits.to_dict(),
                },
            )
        if kind == "initialize":
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-DUPLICATE")
        if self._closed:
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-CLOSED")
        if kind == "request":
            return self._request(frame)
        if kind == "cancel":
            return self._cancel(frame)
        if kind == "shutdown":
            return self._shutdown(frame)
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME-TYPE", field="type")

    def _request(self, frame: dict[str, Any]) -> tuple[dict[str, Any], ...]:
        expected = {"type", "protocol_version", "request_id", "method", "params", "mutation"}
        if (
            set(frame) != expected
            or type(frame.get("protocol_version")) is not int
            or frame.get("protocol_version") != PYTHON_HANDLER_PROTOCOL_VERSION
        ):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
        request_id = _request_id(frame.get("request_id"))
        method = frame.get("method")
        params = frame.get("params")
        mutation = frame.get("mutation")
        if not isinstance(method, str) or method not in self.initialization.declared_methods:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-METHOD", field="method", request_id=request_id
            )
        if not isinstance(params, dict):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-PARAMS", request_id=request_id
            )
        if len(_json_bytes(params, code="LMXAPP-E-HANDLER-PARAMS")) > self.initialization.limits.max_params_bytes:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-OVERSIZE", field="params", request_id=request_id
            )
        if type(mutation) is not bool:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-FRAME", field="mutation", request_id=request_id
            )
        authoritative_mutation = method in (
            self.initialization.mutating_methods or ()
        )
        if mutation is not authoritative_mutation:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-MUTATION-BINDING",
                field="mutation",
                request_id=request_id,
            )
        request = PythonHandlerRequest(request_id, method, params, mutation)
        request_sha256 = python_handler_request_digest(request)
        with self._lock:
            if self._closed:
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-CLOSED")
            if request_id in self._active or (
                not mutation and request_id in self._completed_reads
            ):
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-DUPLICATE", request_id=request_id
                )
            cancellation = threading.Event()
            self._active[request_id] = cancellation
        try:
            if mutation:
                if self.journal is None:
                    raise PythonHandlerProtocolError(
                        "LMXAPP-E-HANDLER-JOURNAL-REQUIRED",
                        request_id=request_id,
                    )
                try:
                    replayed, recovered = self.journal.begin(
                        request_id, request_sha256
                    )
                except PythonHandlerProtocolError as exc:
                    if (
                        exc.code != "LMXAPP-E-HANDLER-IN-DOUBT"
                        or self.mutation_recovery is None
                    ):
                        raise
                    replayed, recovered = self._recover_committed_mutation(
                        request, request_sha256=request_sha256
                    )
                if replayed:
                    return (
                        self._result_frame(
                            request_id, recovered, recovered=True
                        ),
                    )
            return self._invoke_registered_request(
                request,
                request_sha256=request_sha256,
                cancellation=cancellation,
            )
        finally:
            with self._lock:
                self._active.pop(request_id, None)

    def _recover_committed_mutation(
        self,
        request: PythonHandlerRequest,
        *,
        request_sha256: str,
    ) -> tuple[bool, Any]:
        """Finalize a trusted broker receipt without re-invoking handler code."""

        assert self.mutation_recovery is not None
        try:
            recovery = self.mutation_recovery(
                request.method,
                request.params,
                request.request_id,
            )
        except Exception as exc:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IN-DOUBT", request_id=request.request_id
            ) from exc
        if (
            not isinstance(recovery, tuple)
            or len(recovery) != 2
            or type(recovery[0]) is not bool
        ):
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IN-DOUBT", request_id=request.request_id
            )
        found, result = recovery
        if not found:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-IN-DOUBT", request_id=request.request_id
            )
        # Validate output bounds before turning the in-doubt reservation into a
        # committed protocol receipt.
        self._result_frame(request.request_id, result, recovered=True)
        assert self.journal is not None
        self.journal.commit(request.request_id, request_sha256, result)
        return True, result

    def _invoke_registered_request(
        self,
        request: PythonHandlerRequest,
        *,
        request_sha256: str,
        cancellation: threading.Event,
    ) -> tuple[dict[str, Any], ...]:
        emitted: list[dict[str, Any]] = []
        emitted_bytes = 0

        def progress(value: Any) -> None:
            nonlocal emitted_bytes
            if cancellation.is_set():
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-CANCELLED", request_id=request.request_id
                )
            if len(emitted) >= self.initialization.limits.max_progress_frames:
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-PROGRESS-LIMIT",
                    request_id=request.request_id,
                )
            encoded = _json_bytes(value, code="LMXAPP-E-HANDLER-PROGRESS")
            if len(encoded) > self.initialization.limits.max_result_bytes:
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-OVERSIZE",
                    field="progress",
                    request_id=request.request_id,
                )
            emitted_bytes += len(encoded)
            if emitted_bytes > self.initialization.limits.max_result_bytes * 4:
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-PROGRESS-LIMIT",
                    request_id=request.request_id,
                )
            emitted.append(
                {
                    "type": "progress",
                    "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                    "request_id": request.request_id,
                    "value": value,
                }
            )

        try:
            context = PythonHandlerRequestContext(
                request, cancellation=cancellation, emit_progress=progress
            )
            result = self.invoker(request.method, request.params, context)
            if cancellation.is_set():
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-CANCELLED",
                    request_id=request.request_id,
                )
            result_frame = self._result_frame(
                request.request_id, result, recovered=False
            )
            if request.mutation:
                assert self.journal is not None
                self.journal.commit(request.request_id, request_sha256, result)
            else:
                with self._lock:
                    self._completed_reads.add(request.request_id)
            return (*emitted, result_frame)
        except PythonHandlerProtocolError:
            raise
        except Exception as exc:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-APPLICATION",
                request_id=request.request_id,
            ) from exc

    def _result_frame(self, request_id: str, result: Any, *, recovered: bool) -> dict[str, Any]:
        encoded = _json_bytes(result, code="LMXAPP-E-HANDLER-RESULT")
        if len(encoded) > self.initialization.limits.max_result_bytes:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-OVERSIZE", field="result", request_id=request_id
            )
        return {
            "type": "result",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "request_id": request_id,
            "result": result,
            "recovered": recovered,
        }

    def _cancel(self, frame: dict[str, Any]) -> tuple[dict[str, Any], ...]:
        expected = {"type", "protocol_version", "request_id"}
        if (
            set(frame) != expected
            or type(frame.get("protocol_version")) is not int
            or frame.get("protocol_version") != PYTHON_HANDLER_PROTOCOL_VERSION
        ):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
        request_id = _request_id(frame.get("request_id"))
        with self._lock:
            cancellation = self._active.get(request_id)
            if cancellation is None or cancellation.is_set():
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-CANCEL-TARGET", request_id=request_id
                )
            cancellation.set()
        return (
            {
                "type": "cancelled",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": request_id,
            },
        )

    def _shutdown(self, frame: dict[str, Any]) -> tuple[dict[str, Any], ...]:
        expected = {"type", "protocol_version", "session_id"}
        if (
            set(frame) != expected
            or type(frame.get("protocol_version")) is not int
            or frame.get("protocol_version") != PYTHON_HANDLER_PROTOCOL_VERSION
            or frame.get("session_id") != self.initialization.session_id
        ):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-SHUTDOWN")
        with self._lock:
            for cancellation in self._active.values():
                cancellation.set()
            self._closed = True
        return (
            {
                "type": "shutdown_complete",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "session_id": self.initialization.session_id,
            },
        )


def decode_python_handler_frame(
    value: bytes | str | Mapping[str, Any], *, maximum_bytes: int = DEFAULT_MAX_FRAME_BYTES
) -> dict[str, Any]:
    if type(maximum_bytes) is not int or maximum_bytes < 1:
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-LIMITS")
    try:
        if isinstance(value, bytes):
            encoded = value
        elif isinstance(value, str):
            encoded = value.encode("utf-8")
        elif isinstance(value, Mapping):
            if not isinstance(value, dict):
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
            encoded = _json_bytes(value, code="LMXAPP-E-HANDLER-FRAME")
        else:
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
        if len(encoded) > maximum_bytes:
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-OVERSIZE", field="frame")
        decoded = json.loads(
            encoded,
            object_pairs_hook=_closed_json_object,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(decoded, dict):
            raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
        _validate_json_depth(decoded)
    except PythonHandlerProtocolError:
        raise
    except (
        UnicodeEncodeError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-MALFORMED") from exc
    return decoded


def encode_python_handler_frame(
    frame: Mapping[str, Any], *, maximum_bytes: int = DEFAULT_MAX_FRAME_BYTES
) -> bytes:
    encoded = _json_bytes(frame, code="LMXAPP-E-HANDLER-FRAME") + b"\n"
    if len(encoded) > maximum_bytes:
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-OVERSIZE", field="frame")
    return encoded


def python_handler_request_digest(request: PythonHandlerRequest) -> str:
    if not isinstance(request, PythonHandlerRequest):
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-FRAME")
    return hashlib.sha256(
        _json_bytes(
            {
                "request_id": request.request_id,
                "method": request.method,
                "params": request.params,
                "mutation": request.mutation,
            },
            code="LMXAPP-E-HANDLER-FRAME",
        )
    ).hexdigest()


def _closed_json_object(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-MALFORMED", field=key
            )
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise PythonHandlerProtocolError(
        "LMXAPP-E-HANDLER-MALFORMED", field=value
    )


def _validate_json_depth(value: Any, *, depth: int = 0) -> None:
    if depth > 32:
        raise PythonHandlerProtocolError(
            "LMXAPP-E-HANDLER-MALFORMED", field="depth"
        )
    if isinstance(value, dict):
        for child in value.values():
            _validate_json_depth(child, depth=depth + 1)
    elif isinstance(value, list):
        for child in value:
            _validate_json_depth(child, depth=depth + 1)


def _request_id(value: object) -> str:
    if not isinstance(value, str) or not _REQUEST.fullmatch(value):
        raise PythonHandlerProtocolError(
            "LMXAPP-E-HANDLER-REQUEST-ID", field="request_id"
        )
    return value


def _require_safe_optional_journal_file(path: Path) -> None:
    try:
        path.lstat()
    except FileNotFoundError:
        return
    if path.is_symlink() or not path.is_file():
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-JOURNAL")


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-JOURNAL", field=field)
    return value


def _json_bytes(value: Any, *, code: str) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise PythonHandlerProtocolError(code) from exc


def _verify_contract() -> int:
    """Cheap installed-runtime verifier used by generated V2 task contracts."""

    initialization = PythonHandlerInitialization(
        artifact_sha256="a" * 64,
        effective_app_identity="runtime-app-" + "b" * 64,
        session_id="verify-session-0001",
        capability_manifest_sha256="c" * 64,
        declared_methods=("verify.contract",),
    )
    encoded = encode_python_handler_frame(initialization.to_frame())
    PythonHandlerInitialization.from_frame(decode_python_handler_frame(encoded))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the closed Python handler IPC contract")
    parser.add_argument("action", choices=("verify",))
    arguments = parser.parse_args(argv)
    if arguments.action == "verify":
        return _verify_contract()
    return 2


__all__ = [
    "DEFAULT_MAX_FRAME_BYTES",
    "PYTHON_HANDLER_PROTOCOL_VERSION",
    "PYTHON_HANDLER_TRANSPORT",
    "MAX_PYTHON_HANDLER_FRAME_BYTES",
    "PythonHandlerInitialization",
    "PythonHandlerInvoker",
    "PythonHandlerMutationRecovery",
    "PythonHandlerLimits",
    "PythonHandlerProtocolError",
    "PythonHandlerProtocolSession",
    "PythonHandlerRequest",
    "PythonHandlerRequestContext",
    "PythonHandlerRequestJournal",
    "decode_python_handler_frame",
    "encode_python_handler_frame",
    "main",
    "python_handler_request_digest",
]


# Short public name retained for callers that treat the session as the protocol.
PythonHandlerProtocol = PythonHandlerProtocolSession
__all__.append("PythonHandlerProtocol")


if __name__ == "__main__":
    raise SystemExit(main())
