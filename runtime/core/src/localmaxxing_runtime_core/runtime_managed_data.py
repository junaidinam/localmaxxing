from __future__ import annotations

"""Runtime-owned typed managed-data service with no SQL or path surface."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import threading
from typing import Any, Iterator, Mapping

from filelock import FileLock, Timeout

from .runtime_capabilities import RuntimeCapabilityError


MANAGED_DATA_SCHEMA_VERSION = 1
MAX_JSON_BYTES = 1_048_576
MAX_MANAGED_BACKUP_BYTES = 1_073_741_824
MAX_TRANSACTION_OPERATIONS = 100
MAX_QUERY_ROWS = 1_000
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")
_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_FIELD_TYPES = frozenset(
    {"array", "boolean", "integer", "null", "number", "object", "string"}
)


class ManagedDataError(ValueError):
    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(":".join(part for part in (code, field) if part))


@dataclass(frozen=True)
class ManagedField:
    name: str
    type: str
    required: bool = False

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name) or self.type not in _FIELD_TYPES:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=self.name)
        if type(self.required) is not bool:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=self.name)


@dataclass(frozen=True)
class ManagedCollection:
    name: str
    primary_key: str
    fields: tuple[ManagedField, ...]

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name) or not _NAME.fullmatch(self.primary_key):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=self.name)
        names = [field.name for field in self.fields]
        if (
            not self.fields
            or len(names) != len(set(names))
            or self.primary_key not in names
        ):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=self.name)
        primary = next(field for field in self.fields if field.name == self.primary_key)
        if primary.type != "string" or not primary.required:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=self.primary_key)


@dataclass(frozen=True)
class ManagedDataSchema:
    version: int
    collections: tuple[ManagedCollection, ...]

    def __post_init__(self) -> None:
        names = [collection.name for collection in self.collections]
        if (
            type(self.version) is not int
            or self.version < 1
            or not self.collections
            or len(self.collections) > 64
            or len(names) != len(set(names))
        ):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field="schema")

    def digest(self) -> str:
        return hashlib.sha256(_json_bytes(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "collections": [
                {
                    "name": collection.name,
                    "primary_key": collection.primary_key,
                    "fields": [
                        {
                            "name": field.name,
                            "type": field.type,
                            "required": field.required,
                        }
                        for field in collection.fields
                    ],
                }
                for collection in self.collections
            ],
        }


class ManagedDataService:
    def __init__(
        self,
        data_root: Path,
        *,
        effective_app_identity: str,
        schema: ManagedDataSchema,
    ) -> None:
        if not _IDENTITY.fullmatch(effective_app_identity):
            raise ManagedDataError(
                "LMXAPP-E-DATA-IDENTITY-CONFLICT",
                field="effective_app_identity",
            )
        root = data_root.resolve(strict=True)
        if not root.is_dir():
            raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
        self.identity = effective_app_identity
        self.schema = schema
        self.root = root
        self.data_dir = root / "apps" / effective_app_identity / "data"
        _private_directory(root, self.data_dir)
        self.database_path = self.data_dir / "managed.sqlite3"
        _safe_optional_file(self.database_path)
        self._writer_lock_path = self.data_dir / ".managed-writer.lock"
        _safe_optional_file(self._writer_lock_path)
        self._collections = {
            collection.name: collection for collection in schema.collections
        }
        # One Runtime-owned writer/checkpoint lease protects mutations, WAL
        # checkpoints, backup, and restore from overlapping within the service.
        # SQLite remains the durable cross-process serialization boundary.
        self._writer_lock = threading.RLock()
        self._writer_file_lock = FileLock(str(self._writer_lock_path), timeout=30)
        self._initialize()

    def handler(self, operation: str, payload: Mapping[str, Any]) -> Any:
        try:
            return self.execute(operation, payload)
        except ManagedDataError as exc:
            raise RuntimeCapabilityError(exc.code) from exc

    def execute(self, operation: str, payload: Mapping[str, Any]) -> Any:
        if not isinstance(payload, dict) or len(_json_bytes(payload)) > MAX_JSON_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        if operation in {"put", "delete", "transaction"}:
            return self._mutate(operation, payload)
        with self._connect() as connection:
            if operation == "get":
                return self._get(connection, payload)
            if operation in {"list", "query"}:
                return self._query(connection, payload)
        raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")

    def recover_mutation(
        self,
        operation: str,
        payload: Mapping[str, Any],
        request_id: str,
    ) -> tuple[bool, Any]:
        """Look up one exact committed mutation without applying an effect."""

        if operation not in {"put", "delete", "transaction"}:
            raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")
        if not isinstance(payload, dict) or not isinstance(request_id, str):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        if not _IDEMPOTENCY.fullmatch(request_id):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        bound_payload = dict(payload)
        declared_key = bound_payload.get("idempotency_key")
        if declared_key is not None and declared_key != request_id:
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        bound_payload["idempotency_key"] = request_id
        if len(_json_bytes(bound_payload)) > MAX_JSON_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        request_sha = hashlib.sha256(
            _json_bytes({"operation": operation, "payload": bound_payload})
        ).hexdigest()
        try:
            with self._connect_readonly() as connection:
                row = connection.execute(
                    "SELECT request_sha256, result_json FROM managed_idempotency "
                    "WHERE idempotency_key = ?",
                    (request_id,),
                ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
        if row is None:
            return False, None
        if row[0] != request_sha or not isinstance(row[1], str):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        try:
            return True, json.loads(row[1])
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def integrity(self) -> bool:
        try:
            with self._connect() as connection:
                return connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def backup(self, destination: Path) -> str:
        with self._writer_lease():
            target = _new_destination(destination)
            temporary = _temporary_peer(target)
            try:
                with self._connect() as source:
                    source.execute("PRAGMA wal_checkpoint(FULL)")
                    with sqlite3.connect(temporary) as output:
                        source.backup(output)
                os.chmod(temporary, 0o600)
                _validate_backup(
                    temporary,
                    identity=self.identity,
                    schema_digest=self.schema.digest(),
                )
                os.replace(temporary, target)
            finally:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
        return hashlib.sha256(target.read_bytes()).hexdigest()

    def export_json(self, destination: Path) -> str:
        target = _new_destination(destination)
        with self._connect() as connection:
            records = [
                {
                    "collection": row[0],
                    "key": row[1],
                    "record": json.loads(row[2]),
                    "revision": row[3],
                }
                for row in connection.execute(
                    "SELECT collection, record_key, value_json, revision "
                    "FROM managed_records ORDER BY collection, record_key"
                )
            ]
        content = {
            "schema_version": 1,
            "effective_app_identity": self.identity,
            "managed_schema_sha256": self.schema.digest(),
            "records": records,
        }
        content_digest = hashlib.sha256(_json_bytes(content)).hexdigest()
        encoded = _json_bytes({"content": content, "sha256": content_digest}) + b"\n"
        temporary = _temporary_peer(target)
        try:
            temporary.write_bytes(encoded)
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        return hashlib.sha256(encoded).hexdigest()

    def restore(self, backup: Path) -> None:
        with self._writer_lease():
            source = Path(backup).expanduser().absolute()
            snapshot = _snapshot_regular_file(
                source,
                destination_directory=self.data_dir,
            )
            try:
                _validate_backup(
                    snapshot,
                    identity=self.identity,
                    schema_digest=self.schema.digest(),
                )
                _after_restore_snapshot_validated(snapshot, source)
                with sqlite3.connect(snapshot) as input_db, self._connect() as output:
                    input_db.backup(output)
                    output.commit()
                    output.execute("PRAGMA wal_checkpoint(FULL)")
            except sqlite3.DatabaseError as exc:
                raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
            finally:
                try:
                    snapshot.unlink()
                except FileNotFoundError:
                    pass
            _validate_backup(
                self.database_path,
                identity=self.identity,
                schema_digest=self.schema.digest(),
            )

    def checkpoint(self) -> tuple[int, int, int]:
        """Acquire the writer lease and complete one SQLite WAL checkpoint."""

        with self._writer_lease(), self._connect() as connection:
            try:
                row = connection.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
            except sqlite3.DatabaseError as exc:
                raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
        return int(row[0]), int(row[1]), int(row[2])

    def _connect(self) -> sqlite3.Connection:
        _validate_database_file(self.database_path)
        try:
            connection = sqlite3.connect(self.database_path, timeout=30)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            return connection
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def _connect_readonly(self) -> sqlite3.Connection:
        _validate_database_file(self.database_path)
        try:
            connection = sqlite3.connect(
                f"{self.database_path.as_uri()}?mode=ro",
                uri=True,
                timeout=30,
            )
            connection.execute("PRAGMA query_only = ON")
            return connection
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def _initialize(self) -> None:
        try:
            with self._writer_lease(), self._connect() as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS managed_metadata (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS managed_records (
                        collection TEXT NOT NULL,
                        record_key TEXT NOT NULL,
                        value_json TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        PRIMARY KEY (collection, record_key)
                    );
                    CREATE TABLE IF NOT EXISTS managed_idempotency (
                        idempotency_key TEXT PRIMARY KEY,
                        request_sha256 TEXT NOT NULL,
                        result_json TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS managed_events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        collection TEXT NOT NULL,
                        record_key TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        revision INTEGER NOT NULL
                    );
                    """
                )
                metadata = dict(
                    connection.execute(
                        "SELECT key, value FROM managed_metadata"
                    ).fetchall()
                )
                expected = {
                    "effective_app_identity": self.identity,
                    "managed_schema_sha256": self.schema.digest(),
                    "managed_schema_version": str(self.schema.version),
                }
                if metadata and metadata != expected:
                    raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
                if not metadata:
                    connection.executemany(
                        "INSERT INTO managed_metadata(key, value) VALUES (?, ?)",
                        sorted(expected.items()),
                    )
            os.chmod(self.database_path, 0o600)
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def _mutate(self, operation: str, payload: Mapping[str, Any]) -> Any:
        key = payload.get("idempotency_key")
        if not isinstance(key, str) or not _IDEMPOTENCY.fullmatch(key):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        request_sha = hashlib.sha256(
            _json_bytes({"operation": operation, "payload": payload})
        ).hexdigest()
        with self._writer_lease(), self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT request_sha256, result_json FROM managed_idempotency "
                "WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
            if existing is not None:
                if existing[0] != request_sha:
                    raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
                connection.rollback()
                return json.loads(existing[1])
            if operation == "put":
                result = self._put(connection, payload)
            elif operation == "delete":
                result = self._delete(connection, payload)
            else:
                operations = payload.get("operations")
                if (
                    not isinstance(operations, list)
                    or not 1 <= len(operations) <= MAX_TRANSACTION_OPERATIONS
                ):
                    raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
                result = []
                for item in operations:
                    if not isinstance(item, dict):
                        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
                    nested = item.get("operation")
                    if nested == "put":
                        result.append(self._put(connection, item))
                    elif nested == "delete":
                        result.append(self._delete(connection, item))
                    else:
                        raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")
            result_json = _json_bytes(result).decode("utf-8")
            connection.execute(
                "INSERT INTO managed_idempotency("
                "idempotency_key, request_sha256, result_json) VALUES (?, ?, ?)",
                (key, request_sha, result_json),
            )
            connection.commit()
            return result

    @contextmanager
    def _writer_lease(self) -> Iterator[None]:
        """Serialize writers/checkpoints in-process and across Runtime processes."""

        with self._writer_lock:
            _safe_optional_file(self._writer_lock_path)
            try:
                with self._writer_file_lock:
                    try:
                        os.chmod(self._writer_lock_path, 0o600)
                    except FileNotFoundError:
                        pass
                    yield
            except Timeout as exc:
                raise ManagedDataError("LMXAPP-E-DATA-BUSY") from exc

    def _get(
        self,
        connection: sqlite3.Connection,
        payload: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        collection = self._collection(payload.get("collection"))
        key = _record_key(payload.get("key"))
        row = connection.execute(
            "SELECT value_json, revision FROM managed_records "
            "WHERE collection = ? AND record_key = ?",
            (collection.name, key),
        ).fetchone()
        if row is None:
            return None
        return {"record": json.loads(row[0]), "revision": int(row[1])}

    def _query(
        self,
        connection: sqlite3.Connection,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        collection = self._collection(payload.get("collection"))
        limit = payload.get("limit", 100)
        if type(limit) is not int or not 1 <= limit <= MAX_QUERY_ROWS:
            raise ManagedDataError("LMXAPP-E-DATA-QUERY")
        filters = payload.get("filter", {})
        if not isinstance(filters, dict) or any(
            field not in {item.name for item in collection.fields}
            for field in filters
        ):
            raise ManagedDataError("LMXAPP-E-DATA-QUERY")
        rows = []
        for row in connection.execute(
            "SELECT value_json, revision FROM managed_records "
            "WHERE collection = ? ORDER BY record_key LIMIT ?",
            (collection.name, MAX_QUERY_ROWS + 1),
        ):
            record = json.loads(row[0])
            if all(record.get(field) == value for field, value in filters.items()):
                rows.append({"record": record, "revision": int(row[1])})
                if len(rows) >= limit:
                    break
        return {"rows": rows, "next_cursor": None}

    def _put(
        self,
        connection: sqlite3.Connection,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        collection = self._collection(payload.get("collection"))
        record = payload.get("record")
        if not isinstance(record, dict):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        self._validate_record(collection, record)
        key = _record_key(record.get(collection.primary_key))
        existing = connection.execute(
            "SELECT revision FROM managed_records "
            "WHERE collection = ? AND record_key = ?",
            (collection.name, key),
        ).fetchone()
        current = 0 if existing is None else int(existing[0])
        _expected_revision(payload.get("expected_revision"), current)
        revision = current + 1
        value_json = _json_bytes(record).decode("utf-8")
        connection.execute(
            "INSERT INTO managed_records(collection, record_key, value_json, revision) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(collection, record_key) DO UPDATE "
            "SET value_json = excluded.value_json, revision = excluded.revision",
            (collection.name, key, value_json, revision),
        )
        connection.execute(
            "INSERT INTO managed_events(collection, record_key, operation, revision) "
            "VALUES (?, ?, 'put', ?)",
            (collection.name, key, revision),
        )
        return {"key": key, "revision": revision}

    def _delete(
        self,
        connection: sqlite3.Connection,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        collection = self._collection(payload.get("collection"))
        key = _record_key(payload.get("key"))
        existing = connection.execute(
            "SELECT revision FROM managed_records "
            "WHERE collection = ? AND record_key = ?",
            (collection.name, key),
        ).fetchone()
        current = 0 if existing is None else int(existing[0])
        _expected_revision(payload.get("expected_revision"), current)
        if existing is not None:
            connection.execute(
                "DELETE FROM managed_records WHERE collection = ? AND record_key = ?",
                (collection.name, key),
            )
        revision = current + 1
        connection.execute(
            "INSERT INTO managed_events(collection, record_key, operation, revision) "
            "VALUES (?, ?, 'delete', ?)",
            (collection.name, key, revision),
        )
        return {"key": key, "revision": revision, "deleted": existing is not None}

    def _collection(self, value: object) -> ManagedCollection:
        if not isinstance(value, str) or value not in self._collections:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field="collection")
        return self._collections[value]

    @staticmethod
    def _validate_record(
        collection: ManagedCollection,
        record: Mapping[str, Any],
    ) -> None:
        fields = {field.name: field for field in collection.fields}
        if set(record) - set(fields):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        for field in fields.values():
            if field.required and field.name not in record:
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=field.name)
            if field.name in record and not _matches_type(record[field.name], field.type):
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field=field.name)
        if len(_json_bytes(record)) > MAX_JSON_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")


def _expected_revision(value: object, current: int) -> None:
    if value is None:
        return
    if type(value) is not int or value != current:
        raise ManagedDataError("LMXAPP-E-DATA-REVISION-CONFLICT")


def _matches_type(value: Any, expected: str) -> bool:
    return {
        "array": isinstance(value, list),
        "boolean": type(value) is bool,
        "integer": type(value) is int,
        "null": value is None,
        "number": type(value) in {int, float},
        "object": isinstance(value, dict),
        "string": isinstance(value, str),
    }[expected]


def _record_key(value: object) -> str:
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field="key")
    return value


def _json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA") from exc


def _private_directory(root: Path, destination: Path) -> None:
    current = root
    for part in destination.relative_to(root).parts:
        current = current / part
        if current.exists() and current.is_symlink():
            raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
        current.mkdir(exist_ok=True, mode=0o700)
        os.chmod(current, 0o700)


def _safe_optional_file(path: Path) -> None:
    try:
        path.lstat()
    except FileNotFoundError:
        return
    if path.is_symlink() or not path.is_file():
        raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")


def _validate_database_file(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    try:
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT")
        if metadata.st_size:
            with path.open("rb") as handle:
                if handle.read(16) != b"SQLite format 3\x00":
                    raise ManagedDataError("LMXAPP-E-DATA-CORRUPT")
    except OSError as exc:
        raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc


def _regular_file(path: Path) -> Path:
    try:
        metadata = path.lstat()
        selected = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ManagedDataError("LMXAPP-E-DATA-MIGRATION") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
    return selected


def _snapshot_regular_file(path: Path, *, destination_directory: Path) -> Path:
    source_descriptor = destination_descriptor = -1
    snapshot: Path | None = None
    completed = False
    try:
        expected = path.lstat()
        if (
            stat.S_ISLNK(expected.st_mode)
            or not stat.S_ISREG(expected.st_mode)
            or expected.st_size < 0
            or expected.st_size > MAX_MANAGED_BACKUP_BYTES
        ):
            raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
        source_descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        before = os.fstat(source_descriptor)
        if _managed_file_identity(expected) != _managed_file_identity(before):
            raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
        destination_descriptor, name = tempfile.mkstemp(
            prefix=".restore-snapshot.",
            suffix=".sqlite3",
            dir=destination_directory,
        )
        snapshot = Path(name)
        remaining = before.st_size
        copied = 0
        while remaining:
            chunk = os.read(source_descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(destination_descriptor, view)
                if written <= 0:
                    raise OSError("managed restore snapshot write stalled")
                view = view[written:]
                copied += written
            remaining -= len(chunk)
        after = os.fstat(source_descriptor)
        if (
            copied != before.st_size
            or _managed_file_identity(before) != _managed_file_identity(after)
        ):
            raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
        os.fchmod(destination_descriptor, 0o600)
        os.fsync(destination_descriptor)
        completed = True
        return snapshot
    except ManagedDataError:
        raise
    except (OSError, RuntimeError) as exc:
        raise ManagedDataError("LMXAPP-E-DATA-MIGRATION") from exc
    finally:
        for descriptor in (destination_descriptor, source_descriptor):
            if descriptor >= 0:
                os.close(descriptor)
        if snapshot is not None and not completed:
            try:
                snapshot.unlink()
            except FileNotFoundError:
                pass


def _managed_file_identity(
    metadata: os.stat_result,
) -> tuple[int, int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _after_restore_snapshot_validated(snapshot: Path, source: Path) -> None:
    """Test seam after stable-copy validation and before SQLite restore."""


def _new_destination(path: Path) -> Path:
    target = path.expanduser().absolute()
    if not target.parent.is_dir() or target.parent.is_symlink():
        raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
    if target.exists() and (target.is_symlink() or not target.is_file()):
        raise ManagedDataError("LMXAPP-E-DATA-MIGRATION")
    return target


def _temporary_peer(path: Path) -> Path:
    descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    os.close(descriptor)
    return Path(name)


def _validate_backup(
    path: Path,
    *,
    identity: str,
    schema_digest: str,
) -> None:
    try:
        with sqlite3.connect(path) as connection:
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ManagedDataError("LMXAPP-E-DATA-CORRUPT")
            metadata = dict(
                connection.execute(
                    "SELECT key, value FROM managed_metadata"
                ).fetchall()
            )
    except sqlite3.DatabaseError as exc:
        raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
    if (
        metadata.get("effective_app_identity") != identity
        or metadata.get("managed_schema_sha256") != schema_digest
    ):
        raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")


__all__ = [
    "ManagedCollection",
    "ManagedDataError",
    "ManagedDataSchema",
    "ManagedDataService",
    "ManagedField",
]
