"""Canonical per-app data roots and transactional generated-app migrations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import tempfile
from typing import Any, Mapping

from filelock import FileLock, Timeout

from localmaxxing_lmxapp.generated_app_profiles import (
    PythonHandlerWebRuntimePlan,
    PythonStdlibWebRuntimePlan,
)
from .generated_app_runtime import (
    PreparedGeneratedAppRuntime,
    revalidate_generated_app_cache,
)
from .runtime_trust import RuntimeTrustDecision, derive_v2_effective_app_identity
from localmaxxing_shared.paths import generated_app_data_root


GENERATED_APP_DATA_STATE_SCHEMA_VERSION = 1
PYTHON_HANDLER_DATA_STATE_SCHEMA_VERSION = 2
GENERATED_APP_DATABASE_FILENAME = "app.sqlite3"
GENERATED_APP_DATA_STATE_FILENAME = ".localmaxxing-data.json"
GENERATED_APP_MIGRATION_LOCK_FILENAME = ".localmaxxing-migration.lock"
GENERATED_APP_MIGRATION_TABLE = "_localmaxxing_schema_migrations"
MAX_MIGRATION_BYTES = 4 * 1024 * 1024

_APP_ID = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+){2,}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_EFFECTIVE_APP_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_FORBIDDEN_MIGRATION_KEYWORDS = frozenset(
    {"ATTACH", "BEGIN", "COMMIT", "DETACH", "PRAGMA", "RELEASE", "ROLLBACK", "SAVEPOINT", "VACUUM"}
)


class GeneratedAppDataError(ValueError):
    """A typed persistent-data or migration failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class AppliedGeneratedAppMigration:
    ordinal: int
    path: str
    sha256: str
    schema_version: int
    applied_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "ordinal": self.ordinal,
            "path": self.path,
            "sha256": self.sha256,
            "schema_version": self.schema_version,
            "applied_at": self.applied_at,
        }


@dataclass(frozen=True)
class PreparedGeneratedAppData:
    app_id: str
    data_dir: Path
    database_path: Path
    metadata_path: Path
    schema_version: int
    applied_migrations: tuple[AppliedGeneratedAppMigration, ...]
    newly_applied: tuple[str, ...]
    metadata_sha256: str


@dataclass(frozen=True)
class PreparedPythonHandlerData:
    """Persistent V2 data bound to the admitted signer/application identity."""

    effective_app_identity: str
    data_dir: Path
    database_path: Path
    metadata_path: Path
    schema_version: int
    applied_migrations: tuple[AppliedGeneratedAppMigration, ...]
    newly_applied: tuple[str, ...]
    metadata_sha256: str


@dataclass(frozen=True)
class _PackagedMigration:
    ordinal: int
    path: str
    sha256: str
    sql: str


def generated_app_data_directory(
    app_id: str,
    *,
    project_root: Path | None = None,
    data_root: Path | None = None,
) -> Path:
    """Create and return one canonical app-id directory without following links."""

    if not isinstance(app_id, str) or not _APP_ID.fullmatch(app_id):
        raise GeneratedAppDataError("invalid_app_id", field="app_id")
    root = _private_root(
        data_root
        if data_root is not None
        else generated_app_data_root(project_root)
    )
    return _private_child_directory(root, app_id)


def python_handler_data_directory(
    effective_app_identity: str,
    *,
    project_root: Path | None = None,
    data_root: Path | None = None,
) -> Path:
    """Return the canonical V2 directory keyed only by effective identity."""

    if (
        not isinstance(effective_app_identity, str)
        or not _EFFECTIVE_APP_IDENTITY.fullmatch(effective_app_identity)
    ):
        raise GeneratedAppDataError(
            "invalid_effective_app_identity", field="effective_app_identity"
        )
    root = _private_root(
        data_root if data_root is not None else generated_app_data_root(project_root)
    )
    apps = _private_child_directory(root, "apps")
    identity = _private_child_directory(apps, effective_app_identity)
    return _private_child_directory(identity, "data")


def prepare_generated_app_data(
    runtime: PreparedGeneratedAppRuntime,
    *,
    project_root: Path | None = None,
    data_root: Path | None = None,
    expected_data_dir: Path | None = None,
) -> PreparedGeneratedAppData:
    """Apply the append-only migration chain atomically before backend launch."""

    if not isinstance(runtime, PreparedGeneratedAppRuntime):
        raise GeneratedAppDataError("prepared_runtime_required", field="runtime")
    if not isinstance(runtime.plan.runtime, PythonStdlibWebRuntimePlan):
        raise GeneratedAppDataError("python_runtime_required", field="runtime_profile")
    revalidate_generated_app_cache(
        runtime.cache_path,
        expected_artifact_sha256=runtime.artifact_sha256,
        expected_cache_manifest_sha256=runtime.cache_manifest_sha256,
    )
    data_dir = generated_app_data_directory(
        runtime.plan.app_id,
        project_root=project_root,
        data_root=data_root,
    )
    if expected_data_dir is not None:
        expected = Path(expected_data_dir).expanduser().resolve(strict=True)
        if expected != data_dir:
            raise GeneratedAppDataError("data_directory_binding_mismatch", field="data_dir")
    migrations = _load_packaged_migrations(runtime)
    database_path = data_dir / GENERATED_APP_DATABASE_FILENAME
    metadata_path = data_dir / GENERATED_APP_DATA_STATE_FILENAME
    lock_path = data_dir / GENERATED_APP_MIGRATION_LOCK_FILENAME
    _require_safe_optional_file(database_path, "database")
    _require_safe_optional_file(metadata_path, "metadata")
    _require_safe_optional_file(lock_path, "migration_lock")
    _validate_existing_metadata(metadata_path, runtime.plan.app_id)

    lock = FileLock(str(lock_path), timeout=30)
    try:
        with lock:
            os.chmod(lock_path, 0o600)
            _create_private_database_file(database_path)
            applied, newly_applied = _apply_migrations(
                database_path,
                app_id=runtime.plan.app_id,
                target_schema_version=runtime.plan.data_schema_version,
                migrations=migrations,
            )
            os.chmod(database_path, 0o600)
            metadata = _metadata_payload(
                runtime,
                database_path=database_path,
                applied=applied,
            )
            encoded = _json_bytes(metadata)
            _atomic_private_write(metadata_path, encoded)
    except Timeout as exc:
        raise GeneratedAppDataError("migration_lock_timeout", field="data_dir") from exc

    return PreparedGeneratedAppData(
        app_id=runtime.plan.app_id,
        data_dir=data_dir,
        database_path=database_path,
        metadata_path=metadata_path,
        schema_version=runtime.plan.data_schema_version,
        applied_migrations=applied,
        newly_applied=newly_applied,
        metadata_sha256=hashlib.sha256(encoded).hexdigest(),
    )


def prepare_python_handler_data(
    runtime: PreparedGeneratedAppRuntime,
    *,
    effective_app_identity: str,
    trust_decision: RuntimeTrustDecision,
    project_root: Path | None = None,
    data_root: Path | None = None,
    expected_data_dir: Path | None = None,
) -> PreparedPythonHandlerData:
    """Apply a V2 migration chain under its admitted signer/app identity.

    Raw ``app_id`` is retained in the sealed plan for display and compatibility,
    but it never selects this data root or migration ledger.
    """

    if not isinstance(runtime, PreparedGeneratedAppRuntime):
        raise GeneratedAppDataError("prepared_runtime_required", field="runtime")
    if not isinstance(runtime.plan.runtime, PythonHandlerWebRuntimePlan):
        raise GeneratedAppDataError(
            "python_handler_runtime_required", field="runtime_profile"
        )
    if runtime.plan.runtime.data_mode != "runtime-sqlite-v1":
        raise GeneratedAppDataError(
            "persistent_data_mode_required", field="data_mode"
        )
    expected_identity = derive_v2_effective_app_identity(
        runtime.plan.runtime.publisher_identity_sha256,
        runtime.plan.app_id,
    )
    if effective_app_identity != expected_identity:
        raise GeneratedAppDataError(
            "effective_app_identity_mismatch", field="effective_app_identity"
        )
    if (
        not isinstance(trust_decision, RuntimeTrustDecision)
        or not trust_decision.allowed
        or trust_decision.artifact_sha256 != runtime.artifact_sha256
        or trust_decision.effective_app_identity != effective_app_identity
        or trust_decision.effective_publisher
        != f"publisher-sha256:{runtime.plan.runtime.publisher_identity_sha256}"
    ):
        raise GeneratedAppDataError(
            "runtime_trust_admission_required", field="trust_decision"
        )
    revalidate_generated_app_cache(
        runtime.cache_path,
        expected_artifact_sha256=runtime.artifact_sha256,
        expected_cache_manifest_sha256=runtime.cache_manifest_sha256,
    )
    data_dir = python_handler_data_directory(
        effective_app_identity,
        project_root=project_root,
        data_root=data_root,
    )
    if expected_data_dir is not None:
        expected = Path(expected_data_dir).expanduser().resolve(strict=True)
        if expected != data_dir:
            raise GeneratedAppDataError(
                "data_directory_binding_mismatch", field="data_dir"
            )
    migrations = _load_packaged_migrations(runtime)
    database_path = data_dir / GENERATED_APP_DATABASE_FILENAME
    metadata_path = data_dir / GENERATED_APP_DATA_STATE_FILENAME
    lock_path = data_dir / GENERATED_APP_MIGRATION_LOCK_FILENAME
    _require_safe_optional_file(database_path, "database")
    _require_safe_optional_file(metadata_path, "metadata")
    _require_safe_optional_file(lock_path, "migration_lock")
    _validate_existing_python_handler_metadata(
        metadata_path,
        effective_app_identity=effective_app_identity,
        publisher_identity_sha256=runtime.plan.runtime.publisher_identity_sha256,
    )

    lock = FileLock(str(lock_path), timeout=30)
    try:
        with lock:
            os.chmod(lock_path, 0o600)
            _create_private_database_file(database_path)
            applied, newly_applied = _apply_migrations(
                database_path,
                app_id=effective_app_identity,
                target_schema_version=runtime.plan.data_schema_version,
                migrations=migrations,
                identity_binding={
                    "effective_app_identity": effective_app_identity,
                    "publisher_identity_sha256": (
                        runtime.plan.runtime.publisher_identity_sha256
                    ),
                },
            )
            os.chmod(database_path, 0o600)
            metadata = _python_handler_metadata_payload(
                runtime,
                effective_app_identity=effective_app_identity,
                applied=applied,
            )
            encoded = _json_bytes(metadata)
            _atomic_private_write(metadata_path, encoded)
    except Timeout as exc:
        raise GeneratedAppDataError("migration_lock_timeout", field="data_dir") from exc

    return PreparedPythonHandlerData(
        effective_app_identity=effective_app_identity,
        data_dir=data_dir,
        database_path=database_path,
        metadata_path=metadata_path,
        schema_version=runtime.plan.data_schema_version,
        applied_migrations=applied,
        newly_applied=newly_applied,
        metadata_sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _load_packaged_migrations(
    runtime: PreparedGeneratedAppRuntime,
) -> tuple[_PackagedMigration, ...]:
    result: list[_PackagedMigration] = []
    for index, relative in enumerate(runtime.plan.data_migrations, start=1):
        path = runtime.content_root_path.joinpath(*PurePosixPath(relative).parts)
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(runtime.content_root_path)
            metadata = resolved.lstat()
        except (OSError, RuntimeError, ValueError) as exc:
            raise GeneratedAppDataError("migration_cache_escape", field=relative) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise GeneratedAppDataError("migration_regular_file_required", field=relative)
        if metadata.st_size > MAX_MIGRATION_BYTES:
            raise GeneratedAppDataError("migration_too_large", field=relative)
        try:
            data = resolved.read_bytes()
            sql = data.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise GeneratedAppDataError("migration_unreadable", field=relative) from exc
        if not sql.strip():
            raise GeneratedAppDataError("migration_sql_empty", field=relative)
        _migration_statements(sql, field=relative)
        result.append(
            _PackagedMigration(
                ordinal=index,
                path=relative,
                sha256=hashlib.sha256(data).hexdigest(),
                sql=sql,
            )
        )
    return tuple(result)


def _apply_migrations(
    database_path: Path,
    *,
    app_id: str,
    target_schema_version: int,
    migrations: tuple[_PackagedMigration, ...],
    identity_binding: Mapping[str, str] | None = None,
) -> tuple[tuple[AppliedGeneratedAppMigration, ...], tuple[str, ...]]:
    connection = sqlite3.connect(str(database_path), timeout=30, isolation_level=None)
    connection.execute("PRAGMA busy_timeout = 30000")
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        connection.execute("BEGIN IMMEDIATE")
        if identity_binding is not None:
            expected_binding = dict(sorted(identity_binding.items()))
            if (
                set(expected_binding)
                != {
                    "effective_app_identity",
                    "publisher_identity_sha256",
                }
                or not _EFFECTIVE_APP_IDENTITY.fullmatch(
                    expected_binding["effective_app_identity"]
                )
                or not _SHA256.fullmatch(
                    expected_binding["publisher_identity_sha256"]
                )
            ):
                raise GeneratedAppDataError(
                    "data_identity_binding_invalid", field="effective_app_identity"
                )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS _localmaxxing_data_identity (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )"""
            )
            current_binding = dict(
                connection.execute(
                    "SELECT key, value FROM _localmaxxing_data_identity"
                ).fetchall()
            )
            if current_binding and current_binding != expected_binding:
                raise GeneratedAppDataError(
                    "data_identity_binding_mismatch",
                    field="effective_app_identity",
                )
            if not current_binding:
                connection.executemany(
                    "INSERT INTO _localmaxxing_data_identity(key, value) VALUES (?, ?)",
                    sorted(expected_binding.items()),
                )
        connection.execute(
            f"""CREATE TABLE IF NOT EXISTS {GENERATED_APP_MIGRATION_TABLE} (
                ordinal INTEGER PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                applied_at TEXT NOT NULL
            )"""
        )
        existing = tuple(
            AppliedGeneratedAppMigration(
                ordinal=int(row[0]),
                path=str(row[1]),
                sha256=str(row[2]),
                schema_version=int(row[3]),
                applied_at=str(row[4]),
            )
            for row in connection.execute(
                f"SELECT ordinal, path, sha256, schema_version, applied_at "
                f"FROM {GENERATED_APP_MIGRATION_TABLE} ORDER BY ordinal"
            )
        )
        current_schema_version = int(
            connection.execute("PRAGMA user_version").fetchone()[0]
        )
        _validate_migration_history(
            existing,
            migrations,
            current_schema_version=current_schema_version,
            target_schema_version=target_schema_version,
        )
        pending = migrations[len(existing) :]
        if pending and target_schema_version <= current_schema_version:
            raise GeneratedAppDataError(
                "schema_version_not_advanced", field="data_schema_version"
            )
        if (
            target_schema_version > current_schema_version
            and not pending
            and not (current_schema_version == 0 and target_schema_version == 1)
        ):
            raise GeneratedAppDataError(
                "schema_migration_required", field="data_migrations"
            )
        newly_applied: list[str] = []
        applied = list(existing)
        for migration in pending:
            for statement in _migration_statements(migration.sql, field=migration.path):
                try:
                    connection.execute(statement)
                except sqlite3.Error as exc:
                    raise GeneratedAppDataError(
                        "migration_statement_failed", field=migration.path
                    ) from exc
            applied_at = _utc_now()
            connection.execute(
                f"INSERT INTO {GENERATED_APP_MIGRATION_TABLE} "
                "(ordinal, path, sha256, schema_version, applied_at) VALUES (?, ?, ?, ?, ?)",
                (
                    migration.ordinal,
                    migration.path,
                    migration.sha256,
                    target_schema_version,
                    applied_at,
                ),
            )
            applied.append(
                AppliedGeneratedAppMigration(
                    migration.ordinal,
                    migration.path,
                    migration.sha256,
                    target_schema_version,
                    applied_at,
                )
            )
            newly_applied.append(migration.path)
        connection.execute(f"PRAGMA user_version = {target_schema_version}")
        connection.execute("COMMIT")
        return tuple(applied), tuple(newly_applied)
    except GeneratedAppDataError:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    except sqlite3.Error as exc:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise GeneratedAppDataError("migration_database_failed", field=app_id) from exc
    finally:
        connection.close()


def _validate_migration_history(
    existing: tuple[AppliedGeneratedAppMigration, ...],
    migrations: tuple[_PackagedMigration, ...],
    *,
    current_schema_version: int,
    target_schema_version: int,
) -> None:
    if current_schema_version > target_schema_version:
        raise GeneratedAppDataError("schema_downgrade_rejected", field="data_schema_version")
    if len(existing) > len(migrations):
        raise GeneratedAppDataError("migration_history_not_append_only", field="data_migrations")
    for index, applied in enumerate(existing):
        selected = migrations[index]
        if (
            applied.ordinal != selected.ordinal
            or applied.path != selected.path
            or applied.sha256 != selected.sha256
        ):
            raise GeneratedAppDataError(
                "migration_history_mismatch", field=selected.path
            )
    if existing and existing[-1].schema_version != current_schema_version:
        raise GeneratedAppDataError(
            "database_schema_state_mismatch", field="data_schema_version"
        )


def _migration_statements(sql: str, *, field: str) -> tuple[str, ...]:
    statements: list[str] = []
    buffer = ""
    for character in sql:
        buffer += character
        if character == ";" and sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            buffer = ""
            if statement:
                _validate_migration_statement(statement, field=field)
                statements.append(statement)
    if buffer.strip() and not _comment_only_sql(buffer, field=field):
        raise GeneratedAppDataError("migration_statement_incomplete", field=field)
    if not statements:
        raise GeneratedAppDataError("migration_sql_empty", field=field)
    return tuple(statements)


def _comment_only_sql(value: str, *, field: str) -> bool:
    selected = value.lstrip()
    while selected:
        if selected.startswith("--"):
            newline = selected.find("\n")
            selected = "" if newline < 0 else selected[newline + 1 :].lstrip()
            continue
        if selected.startswith("/*"):
            end = selected.find("*/", 2)
            if end < 0:
                raise GeneratedAppDataError("migration_comment_incomplete", field=field)
            selected = selected[end + 2 :].lstrip()
            continue
        return False
    return True


def _validate_migration_statement(statement: str, *, field: str) -> None:
    lowered = statement.casefold()
    if "_localmaxxing_" in lowered:
        raise GeneratedAppDataError("migration_reserved_table_rejected", field=field)
    selected = statement.lstrip()
    while True:
        if selected.startswith("--"):
            newline = selected.find("\n")
            selected = "" if newline < 0 else selected[newline + 1 :].lstrip()
            continue
        if selected.startswith("/*"):
            end = selected.find("*/", 2)
            if end < 0:
                raise GeneratedAppDataError("migration_comment_incomplete", field=field)
            selected = selected[end + 2 :].lstrip()
            continue
        break
    keyword_match = re.match(r"([A-Za-z]+)", selected)
    if keyword_match is None:
        raise GeneratedAppDataError("migration_statement_invalid", field=field)
    if keyword_match.group(1).upper() in _FORBIDDEN_MIGRATION_KEYWORDS:
        raise GeneratedAppDataError("migration_statement_rejected", field=field)


def _metadata_payload(
    runtime: PreparedGeneratedAppRuntime,
    *,
    database_path: Path,
    applied: tuple[AppliedGeneratedAppMigration, ...],
) -> dict[str, Any]:
    return {
        "schema_version": GENERATED_APP_DATA_STATE_SCHEMA_VERSION,
        "app_id": runtime.plan.app_id,
        "database_filename": database_path.name,
        "data_schema_version": runtime.plan.data_schema_version,
        "applied_migrations": [item.to_dict() for item in applied],
        "last_artifact_sha256": runtime.artifact_sha256,
        "last_launch_plan_sha256": runtime.plan.digest(),
        "updated_at": _utc_now(),
    }


def _python_handler_metadata_payload(
    runtime: PreparedGeneratedAppRuntime,
    *,
    effective_app_identity: str,
    applied: tuple[AppliedGeneratedAppMigration, ...],
) -> dict[str, object]:
    assert isinstance(runtime.plan.runtime, PythonHandlerWebRuntimePlan)
    return {
        "schema_version": PYTHON_HANDLER_DATA_STATE_SCHEMA_VERSION,
        "effective_app_identity": effective_app_identity,
        "publisher_identity_sha256": runtime.plan.runtime.publisher_identity_sha256,
        "python_capability_manifest_sha256": (
            runtime.plan.runtime.python_capability_manifest_sha256
        ),
        "database_filename": GENERATED_APP_DATABASE_FILENAME,
        "data_schema_version": runtime.plan.data_schema_version,
        "applied_migrations": [item.to_dict() for item in applied],
        "last_artifact_sha256": runtime.artifact_sha256,
        "last_launch_plan_sha256": runtime.plan.digest(),
        "updated_at": _utc_now(),
    }


def _validate_existing_metadata(path: Path, app_id: str) -> None:
    if not path.exists():
        return
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GeneratedAppDataError("data_metadata_invalid", field=path.name) from exc
    required = {
        "schema_version", "app_id", "database_filename", "data_schema_version",
        "applied_migrations", "last_artifact_sha256", "last_launch_plan_sha256",
        "updated_at",
    }
    if (
        not isinstance(value, dict)
        or set(value) != required
        or value.get("schema_version") != GENERATED_APP_DATA_STATE_SCHEMA_VERSION
        or value.get("app_id") != app_id
        or value.get("database_filename") != GENERATED_APP_DATABASE_FILENAME
        or not isinstance(value.get("applied_migrations"), list)
        or not _SHA256.fullmatch(str(value.get("last_artifact_sha256", "")))
        or not _SHA256.fullmatch(str(value.get("last_launch_plan_sha256", "")))
    ):
        raise GeneratedAppDataError("data_metadata_invalid", field=path.name)


def _validate_existing_python_handler_metadata(
    path: Path,
    *,
    effective_app_identity: str,
    publisher_identity_sha256: str,
) -> None:
    if not path.exists():
        return
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GeneratedAppDataError("data_metadata_invalid", field=path.name) from exc
    required = {
        "schema_version",
        "effective_app_identity",
        "publisher_identity_sha256",
        "python_capability_manifest_sha256",
        "database_filename",
        "data_schema_version",
        "applied_migrations",
        "last_artifact_sha256",
        "last_launch_plan_sha256",
        "updated_at",
    }
    if (
        not isinstance(value, dict)
        or set(value) != required
        or value.get("schema_version") != PYTHON_HANDLER_DATA_STATE_SCHEMA_VERSION
        or value.get("effective_app_identity") != effective_app_identity
        or value.get("publisher_identity_sha256") != publisher_identity_sha256
        or not _SHA256.fullmatch(
            str(value.get("python_capability_manifest_sha256", ""))
        )
        or value.get("database_filename") != GENERATED_APP_DATABASE_FILENAME
        or not isinstance(value.get("applied_migrations"), list)
        or not _SHA256.fullmatch(str(value.get("last_artifact_sha256", "")))
        or not _SHA256.fullmatch(str(value.get("last_launch_plan_sha256", "")))
    ):
        raise GeneratedAppDataError("data_metadata_invalid", field=path.name)


def _private_root(value: Path | None) -> Path:
    selected = Path(value).expanduser() if value is not None else generated_app_data_root()
    if not selected.is_absolute():
        selected = selected.resolve()
    selected.mkdir(parents=True, mode=0o700, exist_ok=True)
    metadata = selected.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppDataError("data_root_directory_required", field="data_root")
    os.chmod(selected, 0o700)
    return selected.resolve(strict=True)


def _private_child_directory(root: Path, name: str) -> Path:
    selected = root / name
    try:
        metadata = selected.lstat()
    except FileNotFoundError:
        selected.mkdir(mode=0o700)
        metadata = selected.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppDataError("app_data_directory_required", field=name)
    resolved = selected.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise GeneratedAppDataError("app_data_directory_escape", field=name) from exc
    os.chmod(selected, 0o700)
    return resolved


def _require_safe_optional_file(path: Path, field: str) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppDataError("regular_data_file_required", field=field)


def _create_private_database_file(path: Path) -> None:
    if path.exists():
        _require_safe_optional_file(path, "database")
        os.chmod(path, 0o600)
        return
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)


def _atomic_private_write(path: Path, data: bytes) -> None:
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


__all__ = [
    "GENERATED_APP_DATABASE_FILENAME",
    "GENERATED_APP_DATA_STATE_FILENAME",
    "AppliedGeneratedAppMigration",
    "GeneratedAppDataError",
    "PreparedGeneratedAppData",
    "PreparedPythonHandlerData",
    "generated_app_data_directory",
    "prepare_python_handler_data",
    "prepare_generated_app_data",
    "python_handler_data_directory",
]


# Descriptive alias used by Runtime callers that already hold admitted identity.
generated_app_identity_data_directory = python_handler_data_directory
__all__.append("generated_app_identity_data_directory")
