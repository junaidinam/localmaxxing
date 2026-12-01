from __future__ import annotations

"""Privacy-preserving Runtime crash evidence."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any


_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class RuntimeDiagnosticError(ValueError):
    pass


@dataclass(frozen=True)
class RuntimeCrashRecord:
    schema_version: int
    kind: str
    occurred_at: str
    effective_app_identity: str
    component: str
    failure_code: str
    exception_class: str
    artifact_sha256: str
    session_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "occurred_at": self.occurred_at,
            "effective_app_identity": self.effective_app_identity,
            "component": self.component,
            "failure_code": self.failure_code,
            "exception_class": self.exception_class,
            "artifact_sha256": self.artifact_sha256,
            "session_sha256": self.session_sha256,
        }


def write_runtime_crash_record(
    crash_root: Path,
    *,
    effective_app_identity: str,
    component: str,
    failure_code: str,
    exception: BaseException,
    artifact_sha256: str,
    session_id: str,
    occurred_at: datetime | None = None,
) -> Path:
    """Persist selected crash facts without exception messages or host data."""

    if not _IDENTITY.fullmatch(effective_app_identity):
        raise RuntimeDiagnosticError("runtime_identity_invalid")
    if not _TOKEN.fullmatch(component) or not _TOKEN.fullmatch(failure_code):
        raise RuntimeDiagnosticError("diagnostic_token_invalid")
    if not _SHA256.fullmatch(artifact_sha256):
        raise RuntimeDiagnosticError("artifact_digest_invalid")
    root = crash_root.resolve(strict=True)
    if not root.is_dir():
        raise RuntimeDiagnosticError("crash_root_invalid")
    app_root = _private_directory(root, effective_app_identity)
    instant = occurred_at or datetime.now(timezone.utc)
    if instant.tzinfo is None:
        raise RuntimeDiagnosticError("diagnostic_time_unzoned")
    timestamp = instant.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    session_sha256 = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    record = RuntimeCrashRecord(
        schema_version=1,
        kind="runtime_crash",
        occurred_at=timestamp,
        effective_app_identity=effective_app_identity,
        component=component,
        failure_code=failure_code,
        exception_class=type(exception).__name__[:128],
        artifact_sha256=artifact_sha256,
        session_sha256=session_sha256,
    )
    digest = hashlib.sha256(_json_bytes(record.to_dict())).hexdigest()
    destination = app_root / f"{timestamp.replace(':', '-')}-{digest[:16]}.json"
    _atomic_write(destination, _json_bytes(record.to_dict()) + b"\n")
    return destination


def _private_directory(root: Path, name: str) -> Path:
    destination = root / name
    if destination.exists() and (
        destination.is_symlink() or not destination.is_dir()
    ):
        raise RuntimeDiagnosticError("crash_root_invalid")
    destination.mkdir(mode=0o700, exist_ok=True)
    os.chmod(destination, 0o700)
    if destination.resolve(strict=True).parent != root:
        raise RuntimeDiagnosticError("crash_root_invalid")
    return destination


def _atomic_write(destination: Path, payload: bytes) -> None:
    descriptor, name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        dir=destination.parent,
    )
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


__all__ = [
    "RuntimeCrashRecord",
    "RuntimeDiagnosticError",
    "write_runtime_crash_record",
]
