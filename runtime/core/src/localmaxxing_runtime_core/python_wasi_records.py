from __future__ import annotations

"""Schema-free, typed Runtime record port for sealed V2 handlers.

The V2 public contract deliberately exposes records, not SQL or database
handles. Collection names and JSON records stay bounded while the Runtime owns
the physical tables, identity binding, revisions, and idempotency receipts.
"""

from contextlib import contextmanager
import base64
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import stat
import threading
from uuid import uuid4
from typing import Any, Iterator, Mapping

from filelock import FileLock, Timeout

from .runtime_managed_data import ManagedDataError


MAX_JSON_BYTES = 1_048_576
MAX_QUERY_ROWS = 1_000
MAX_TRANSACTION_OPERATIONS = 100
MAX_QUALIFICATION_RECORDS = 1_000
MAX_USE_STORAGE_SNAPSHOT_BYTES = 48 * 1024
MAX_SCAN_BYTES = 48 * 1024
MAX_COMMAND_BYTES = 32 * 1024
MAX_COMMAND_JOURNAL_BYTES = 16 * 1024 * 1024
_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_COLLECTION = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")
_FIELD = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")


class PythonWasiRecordService:
    """Runtime-owned record store over an identity-bound V2 SQLite file."""

    def __init__(self, database_path: Path, *, effective_app_identity: str) -> None:
        if not isinstance(effective_app_identity, str) or not _IDENTITY.fullmatch(
            effective_app_identity
        ):
            raise ManagedDataError(
                "LMXAPP-E-DATA-IDENTITY-CONFLICT",
                field="effective_app_identity",
            )
        selected = Path(database_path).expanduser()
        if not selected.is_absolute():
            raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
        try:
            parent = selected.parent.resolve(strict=True)
            metadata = selected.lstat()
        except OSError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT") from exc
        if (
            parent != selected.parent
            or selected.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
        ):
            raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
        self.identity = effective_app_identity
        self.database_path = selected
        self._lock_path = selected.parent / ".python-wasi-records.lock"
        self._thread_lock = threading.RLock()
        self._file_lock = FileLock(str(self._lock_path), timeout=30)
        self._initialize()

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
            if operation == "scan_page_v1":
                return self._scan_page(connection, payload)
        raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")

    def prepare_command(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        """Host-only intent retention, before guest execution. Never dedupe inputs."""
        if not isinstance(envelope, dict) or len(_json_bytes(envelope)) > MAX_COMMAND_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        encoded = _json_bytes(envelope).decode()
        command_id = str(uuid4())
        with self._writer(), self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            size, pending = connection.execute(
                "SELECT COALESCE(SUM(length(envelope_json)+COALESCE(length(outcome_json),0)),0), "
                "SUM(CASE WHEN outcome_json IS NULL THEN 1 ELSE 0 END) FROM _localmaxxing_commands"
            ).fetchone()
            if size + len(encoded) > MAX_COMMAND_JOURNAL_BYTES or (pending or 0) >= 128:
                raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
            connection.execute("INSERT INTO _localmaxxing_commands VALUES (?, ?, ?, NULL)",
                               (command_id, hashlib.sha256(encoded.encode()).hexdigest(), encoded))
            connection.commit()
        return {"command_id": command_id, "status": "pending", "envelope": json.loads(encoded)}

    def command_status(self, command_id: str) -> dict[str, Any]:
        _key(command_id)
        with self._connect(readonly=True) as connection:
            row = connection.execute("SELECT envelope_json,outcome_json FROM _localmaxxing_commands "
                                     "WHERE command_id=?", (command_id,)).fetchone()
        if row is None:
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        return {"command_id": command_id, "status": "pending" if row[1] is None else "committed",
                "envelope": json.loads(row[0]), "outcome": None if row[1] is None else json.loads(row[1])}

    def pending_commands(self) -> list[dict[str, Any]]:
        with self._connect(readonly=True) as connection:
            ids = [row[0] for row in connection.execute(
                "SELECT command_id FROM _localmaxxing_commands WHERE outcome_json IS NULL ORDER BY rowid LIMIT 129")]
        if len(ids) > 128:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        return [{"command_id": identifier, "status": "pending"} for identifier in ids]

    def bind_command(self, request_id: str, command_id: str) -> dict[str, Any]:
        """Only the Runtime owner binds a transport to a durable command."""
        if not isinstance(request_id, str) or not _IDEMPOTENCY.fullmatch(request_id):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        status = self.command_status(command_id)
        with self._writer(), self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            prior = connection.execute("SELECT command_id FROM _localmaxxing_command_transports "
                                       "WHERE request_id=?", (request_id,)).fetchone()
            if prior and prior[0] != command_id:
                raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
            connection.execute("INSERT OR IGNORE INTO _localmaxxing_command_transports VALUES (?, ?)",
                               (request_id, command_id))
            connection.commit()
        return self.command_status(command_id)

    def commit_command(self, request_id: str, payload: Mapping[str, Any]) -> Any:
        """Atomic business diff, sentinel and outcome; guest cannot select identity."""
        if not isinstance(payload, dict) or set(payload) != {"operations", "outcome"}:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        if len(_json_bytes(payload)) > MAX_SCAN_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        operations, outcome = payload["operations"], payload["outcome"]
        if not isinstance(outcome, dict) or len(_json_bytes(outcome)) > MAX_COMMAND_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        with self._writer(), self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT c.command_id,c.envelope_json,c.outcome_json FROM _localmaxxing_commands c "
                "JOIN _localmaxxing_command_transports t ON t.command_id=c.command_id "
                "WHERE t.request_id=?", (request_id,)).fetchone()
            if row is None:
                raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
            if row[2] is not None:
                return json.loads(row[2])
            envelope = json.loads(row[1])
            if not isinstance(operations, list) or not 1 <= len(operations) <= MAX_TRANSACTION_OPERATIONS:
                raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
            sentinels = [item for item in operations if isinstance(item, dict) and item.get("collection") == "kernel_meta"]
            if (len(sentinels) != 1 or sentinels[0].get("operation") != "put"
                    or sentinels[0].get("key") != "head"):
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
            sentinel = sentinels[0]
            revision = sentinel.get("expected_revision")
            if (type(revision) is not int or sentinel.get("record") != {"id": "head", "generation": revision + 1}
                    or type(outcome.get("state_generation")) is not int
                    or outcome.get("state_generation") != revision + 1):
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
            allowed = envelope.get("collections", [])
            for item in operations:
                if (not isinstance(item, dict) or item.get("collection") not in [*allowed, "kernel_meta"]
                        or type(item.get("expected_revision")) is not int):
                    raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
            self._apply_operations(connection, operations)
            encoded = _json_bytes(outcome).decode()
            size = connection.execute("SELECT COALESCE(SUM(length(envelope_json)+COALESCE(length(outcome_json),0)),0) "
                                      "FROM _localmaxxing_commands").fetchone()[0]
            if size + len(encoded) > MAX_COMMAND_JOURNAL_BYTES:
                raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
            connection.execute("UPDATE _localmaxxing_commands SET outcome_json=? WHERE command_id=?", (encoded, row[0]))
            connection.commit()
            return json.loads(encoded)

    def recover_mutation(
        self,
        operation: str,
        payload: Mapping[str, Any],
        request_id: str,
    ) -> tuple[bool, Any]:
        if operation not in {"put", "delete", "transaction"}:
            raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")
        if not isinstance(payload, dict) or not _IDEMPOTENCY.fullmatch(request_id):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        bound = dict(payload)
        declared = bound.get("idempotency_key")
        if declared is not None and declared != request_id:
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        bound["idempotency_key"] = request_id
        request_sha256 = _request_digest(operation, bound)
        with self._connect(readonly=True) as connection:
            row = connection.execute(
                "SELECT request_sha256, result_json "
                "FROM _localmaxxing_record_idempotency WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            return False, None
        if row[0] != request_sha256:
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        try:
            return True, json.loads(row[1])
        except (TypeError, ValueError) as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def install_qualification_snapshot(
        self,
        collections: Mapping[str, list[Mapping[str, Any]]],
    ) -> None:
        """Replace records with one controller-owned native-use fixture.

        The caller provides the isolated qualification database. This port
        still validates every collection, key, record, quota, and transaction
        before replacing data; generated application code cannot call it.
        """

        if not isinstance(collections, dict):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        normalized: list[tuple[str, str, str]] = []
        for raw_collection, raw_records in collections.items():
            collection = _collection(raw_collection)
            if not isinstance(raw_records, list):
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
            for raw_record in raw_records:
                if not isinstance(raw_record, dict):
                    raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
                encoded = _json_bytes(raw_record)
                if len(encoded) > MAX_JSON_BYTES:
                    raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
                key = _key(raw_record.get("id"))
                normalized.append(
                    (collection, key, encoded.decode("utf-8"))
                )
        if len(normalized) > MAX_QUALIFICATION_RECORDS:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        if len({(collection, key) for collection, key, _ in normalized}) != len(
            normalized
        ):
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        try:
            with self._writer(), self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM _localmaxxing_records")
                connection.execute("DELETE FROM _localmaxxing_record_idempotency")
                connection.execute("DELETE FROM _localmaxxing_command_transports")
                connection.execute("DELETE FROM _localmaxxing_commands")
                connection.executemany(
                    "INSERT INTO _localmaxxing_records("
                    "collection, record_key, value_json, revision) "
                    "VALUES (?, ?, ?, 1)",
                    normalized,
                )
                connection.commit()
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def use_storage_snapshot(self) -> dict[str, list[dict[str, Any]]]:
        """Return one bounded, canonical native-use view of stored records.

        This intentionally exposes logical record collections rather than the
        SQLite file, revisions, metadata, idempotency receipts, or host paths.
        It is consumed only by the controller-owned native use-proof bridge.
        """

        snapshot: dict[str, list[dict[str, Any]]] = {}
        try:
            with self._connect(readonly=True) as connection:
                rows = connection.execute(
                    "SELECT collection, value_json FROM _localmaxxing_records "
                    "ORDER BY collection, record_key LIMIT ?",
                    (MAX_QUALIFICATION_RECORDS + 1,),
                ).fetchall()
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
        if len(rows) > MAX_QUALIFICATION_RECORDS:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        try:
            for collection, value_json in rows:
                record = json.loads(value_json)
                if not isinstance(record, dict):
                    raise ManagedDataError("LMXAPP-E-DATA-CORRUPT")
                snapshot.setdefault(collection, []).append(record)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
        if len(_json_bytes(snapshot)) > MAX_USE_STORAGE_SNAPSHOT_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
        return snapshot

    def _initialize(self) -> None:
        try:
            with self._writer(), self._connect() as connection:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS _localmaxxing_record_metadata (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS _localmaxxing_records (
                        collection TEXT NOT NULL,
                        record_key TEXT NOT NULL,
                        value_json TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        PRIMARY KEY(collection, record_key)
                    );
                    CREATE TABLE IF NOT EXISTS _localmaxxing_record_idempotency (
                        request_id TEXT PRIMARY KEY,
                        request_sha256 TEXT NOT NULL,
                        result_json TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS _localmaxxing_commands (
                        command_id TEXT PRIMARY KEY, envelope_sha256 TEXT NOT NULL,
                        envelope_json TEXT NOT NULL, outcome_json TEXT
                    );
                    CREATE TABLE IF NOT EXISTS _localmaxxing_command_transports (
                        request_id TEXT PRIMARY KEY, command_id TEXT NOT NULL
                    );
                    """
                )
                metadata = dict(
                    connection.execute(
                        "SELECT key, value FROM _localmaxxing_record_metadata"
                    ).fetchall()
                )
                expected = {
                    "effective_app_identity": self.identity,
                    "record_contract": "runtime-records-v1",
                }
                if metadata and metadata != expected:
                    raise ManagedDataError("LMXAPP-E-DATA-IDENTITY-CONFLICT")
                if not metadata:
                    connection.executemany(
                        "INSERT INTO _localmaxxing_record_metadata(key, value) "
                        "VALUES (?, ?)",
                        sorted(expected.items()),
                    )
                connection.commit()
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def _mutate(self, operation: str, payload: Mapping[str, Any]) -> Any:
        request_id = payload.get("idempotency_key")
        if not isinstance(request_id, str) or not _IDEMPOTENCY.fullmatch(request_id):
            raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
        request_sha256 = _request_digest(operation, payload)
        try:
            with self._writer(), self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    "SELECT request_sha256, result_json "
                    "FROM _localmaxxing_record_idempotency WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if existing is not None:
                    if existing[0] != request_sha256:
                        raise ManagedDataError("LMXAPP-E-DATA-IDEMPOTENCY")
                    connection.rollback()
                    return json.loads(existing[1])
                if operation == "put":
                    result: Any = self._put(connection, payload)
                elif operation == "delete":
                    result = self._delete(connection, payload)
                else:
                    items = payload.get("operations")
                    if (
                        not isinstance(items, list)
                        or not 1 <= len(items) <= MAX_TRANSACTION_OPERATIONS
                    ):
                        raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
                    result = self._apply_operations(connection, items)
                result_json = _json_bytes(result).decode("utf-8")
                connection.execute(
                    "INSERT INTO _localmaxxing_record_idempotency(" 
                    "request_id, request_sha256, result_json) VALUES (?, ?, ?)",
                    (request_id, request_sha256, result_json),
                )
                connection.commit()
                return result
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc

    def _apply_operations(self, connection: sqlite3.Connection, items: list[Any]) -> list[Any]:
        result = []
        for item in items:
            if not isinstance(item, dict):
                raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
            if item.get("operation") == "put":
                result.append(self._put(connection, item))
            elif item.get("operation") == "delete":
                result.append(self._delete(connection, item))
            else:
                raise ManagedDataError("LMXAPP-E-DATA-CAPABILITY")
        return result

    def _scan_page(self, connection: sqlite3.Connection, payload: Mapping[str, Any]) -> dict[str, Any]:
        if set(payload) - {"collection", "cursor", "limit", "max_bytes"}:
            raise ManagedDataError("LMXAPP-E-DATA-QUERY")
        collection = _collection(payload.get("collection"))
        limit, max_bytes = payload.get("limit", 100), payload.get("max_bytes", 16384)
        if (type(limit) is not int or not 1 <= limit <= MAX_QUERY_ROWS
                or type(max_bytes) is not int or not 1024 <= max_bytes <= MAX_SCAN_BYTES):
            raise ManagedDataError("LMXAPP-E-DATA-QUERY")
        # One SQLite read transaction binds the page and sentinel consistently.
        connection.execute("BEGIN")
        head = self._get(connection, {"collection": "kernel_meta", "key": "head"})
        generation = head["revision"] if head else 0
        after = ""
        if payload.get("cursor") is not None:
            try:
                cursor = payload["cursor"]
                if not isinstance(cursor, str) or len(cursor) > 2048:
                    raise ValueError()
                decoded = json.loads(base64.b64decode(cursor, altchars=b'-_', validate=True))
                if set(decoded) != {"collection", "after", "generation"} or decoded["collection"] != collection:
                    raise ValueError()
                after = _key(decoded["after"])
                if type(decoded["generation"]) is not int or decoded["generation"] != generation:
                    raise ManagedDataError("LMXAPP-E-DATA-REVISION-CONFLICT")
            except ManagedDataError:
                raise
            except (TypeError, ValueError, KeyError) as exc:
                raise ManagedDataError("LMXAPP-E-DATA-QUERY") from exc
        rows = []
        for key, value, revision in connection.execute(
                "SELECT record_key,value_json,revision FROM _localmaxxing_records "
                "WHERE collection=? AND record_key>? ORDER BY record_key LIMIT ?", (collection, after, limit + 1)):
            candidate = {"key": key, "record": json.loads(value), "revision": revision}
            if len(rows) == limit or len(_json_bytes(rows + [candidate])) + 768 > max_bytes:
                if not rows:
                    raise ManagedDataError("LMXAPP-E-DATA-QUOTA")
                cursor = base64.urlsafe_b64encode(_json_bytes({"collection": collection, "after": rows[-1]["key"],
                                                             "generation": generation})).decode()
                return {"rows": rows, "next_cursor": cursor, "generation": generation}
            rows.append(candidate)
        return {"rows": rows, "next_cursor": None, "generation": generation}

    def _get(
        self, connection: sqlite3.Connection, payload: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        collection = _collection(payload.get("collection"))
        key = _key(payload.get("key"))
        row = connection.execute(
            "SELECT value_json, revision FROM _localmaxxing_records "
            "WHERE collection = ? AND record_key = ?",
            (collection, key),
        ).fetchone()
        if row is None:
            return None
        return {"record": json.loads(row[0]), "revision": int(row[1])}

    def _query(
        self, connection: sqlite3.Connection, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        collection = _collection(payload.get("collection"))
        limit = payload.get("limit", 100)
        filters = payload.get("filter", {})
        if (
            type(limit) is not int
            or not 1 <= limit <= MAX_QUERY_ROWS
            or not isinstance(filters, dict)
            or any(not isinstance(name, str) or not _FIELD.fullmatch(name) for name in filters)
        ):
            raise ManagedDataError("LMXAPP-E-DATA-QUERY")
        rows: list[dict[str, Any]] = []
        for value_json, revision in connection.execute(
            "SELECT value_json, revision FROM _localmaxxing_records "
            "WHERE collection = ? ORDER BY record_key LIMIT ?",
            (collection, MAX_QUERY_ROWS + 1),
        ):
            record = json.loads(value_json)
            if all(record.get(name) == value for name, value in filters.items()):
                rows.append({"record": record, "revision": int(revision)})
                if len(rows) >= limit:
                    break
        return {"rows": rows, "next_cursor": None}

    def _put(
        self, connection: sqlite3.Connection, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        collection = _collection(payload.get("collection"))
        record = payload.get("record")
        if not isinstance(record, dict) or len(_json_bytes(record)) > MAX_JSON_BYTES:
            raise ManagedDataError("LMXAPP-E-DATA-SCHEMA")
        key = _key(payload.get("key", record.get("id")))
        existing = connection.execute(
            "SELECT revision FROM _localmaxxing_records "
            "WHERE collection = ? AND record_key = ?",
            (collection, key),
        ).fetchone()
        current = 0 if existing is None else int(existing[0])
        _expected_revision(payload.get("expected_revision"), current)
        revision = current + 1
        connection.execute(
            "INSERT INTO _localmaxxing_records(" 
            "collection, record_key, value_json, revision) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(collection, record_key) DO UPDATE SET "
            "value_json = excluded.value_json, revision = excluded.revision",
            (collection, key, _json_bytes(record).decode("utf-8"), revision),
        )
        return {"key": key, "revision": revision}

    def _delete(
        self, connection: sqlite3.Connection, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        collection = _collection(payload.get("collection"))
        key = _key(payload.get("key"))
        existing = connection.execute(
            "SELECT revision FROM _localmaxxing_records "
            "WHERE collection = ? AND record_key = ?",
            (collection, key),
        ).fetchone()
        current = 0 if existing is None else int(existing[0])
        _expected_revision(payload.get("expected_revision"), current)
        if existing is not None:
            connection.execute(
                "DELETE FROM _localmaxxing_records "
                "WHERE collection = ? AND record_key = ?",
                (collection, key),
            )
        return {"key": key, "revision": current + 1, "deleted": existing is not None}

    @contextmanager
    def _connect(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        connection = None
        try:
            if readonly:
                connection = sqlite3.connect(
                    f"{self.database_path.as_uri()}?mode=ro", uri=True, timeout=30
                )
                connection.execute("PRAGMA query_only = ON")
            else:
                connection = sqlite3.connect(self.database_path, timeout=30)
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA synchronous = FULL")
            with connection:
                yield connection
        except sqlite3.DatabaseError as exc:
            raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc
        finally:
            if connection is not None:
                connection.close()

    @contextmanager
    def _writer(self) -> Iterator[None]:
        with self._thread_lock:
            try:
                with self._file_lock:
                    try:
                        self._lock_path.chmod(0o600)
                    except FileNotFoundError:
                        pass
                    yield
            except Timeout as exc:
                raise ManagedDataError("LMXAPP-E-DATA-BUSY") from exc
            except sqlite3.DatabaseError as exc:
                raise ManagedDataError("LMXAPP-E-DATA-CORRUPT") from exc


def _collection(value: object) -> str:
    if not isinstance(value, str) or not _COLLECTION.fullmatch(value):
        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field="collection")
    return value


def _key(value: object) -> str:
    if not isinstance(value, str) or not _KEY.fullmatch(value):
        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA", field="key")
    return value


def _expected_revision(value: object, current: int) -> None:
    if value is not None and (type(value) is not int or value != current):
        raise ManagedDataError("LMXAPP-E-DATA-REVISION-CONFLICT")


def _json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ManagedDataError("LMXAPP-E-DATA-SCHEMA") from exc


def _request_digest(operation: str, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        _json_bytes({"operation": operation, "payload": payload})
    ).hexdigest()


__all__ = ["PythonWasiRecordService"]
