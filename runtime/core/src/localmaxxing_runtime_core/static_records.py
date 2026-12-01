"""Bounded records for an already authenticated static application.

The native admission boundary supplies publisher/app identity. Model requests
contain collection names, keys and JSON values only; never paths or SQL.
"""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

try:  # pragma: no cover - Windows uses msvcrt below.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - POSIX uses fcntl above.
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None  # type: ignore[assignment]

MAX_BYTES = 1_048_576
MAX_RECORDS = 1000
MAX_REQUESTS = 128
_NAME = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")


class StaticRecordsError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError) as exc:
        raise StaticRecordsError("records_json_invalid") from exc


def _decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise StaticRecordsError("records_json_invalid")
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(StaticRecordsError("records_json_invalid")))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise StaticRecordsError("records_json_invalid") from exc


def _fields(value, required):
    if not isinstance(value, dict) or set(value) != set(required):
        raise StaticRecordsError("records_fields_invalid")


def _name(value, pattern=_NAME):
    if not isinstance(value, str) or not pattern.fullmatch(value) or value in {"__proto__", "constructor", "prototype"}:
        raise StaticRecordsError("records_identifier_invalid")
    return value


def storage_identity(publisher, app_id):
    if not isinstance(publisher, str) or not _DIGEST.fullmatch(publisher) or publisher == "0" * 64:
        raise StaticRecordsError("records_publisher_invalid")
    if not isinstance(app_id, str) or not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+){2,}", app_id) or len(app_id) > 200:
        raise StaticRecordsError("records_app_id_invalid")
    return "static-app-" + hashlib.sha256((publisher + "\0" + app_id).encode()).hexdigest()


def validate_migration(value):
    from localmaxxing_lmxapp.static_records_migrations import validate_migration as validate, RecordsMigrationError
    try:
        return validate(value)
    except RecordsMigrationError as exc:
        raise StaticRecordsError(exc.reason) from exc


class StaticRecordStore:
    def __init__(self, root, *, publisher, app_id, schema_version=1, migrations=(), ephemeral=False):
        self.identity = storage_identity(publisher, app_id)
        if type(schema_version) is not int or not 1 <= schema_version <= 1_000_000 or type(ephemeral) is not bool:
            raise StaticRecordsError("records_schema_invalid")
        self.schema_version = schema_version
        self.migrations = tuple(deepcopy(validate_migration(m)) for m in migrations)
        if len(self.migrations) > 64 or len({m["to_version"] for m in self.migrations}) != len(self.migrations):
            raise StaticRecordsError("records_migration_chain_invalid")
        if any(m["to_version"] > schema_version for m in self.migrations):
            raise StaticRecordsError("records_migration_chain_invalid")
        if ephemeral and (schema_version != 1 or migrations):
            raise StaticRecordsError("records_ephemeral_migrations_forbidden")
        self.ephemeral = ephemeral
        self._memory = self._empty()
        self._directory = None
        if not ephemeral:
            root = Path(root).resolve(strict=True)
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                try:
                    os.mkdir(self.identity, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                self._directory = os.open(self.identity, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                info = os.fstat(self._directory)
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    self.close()
                    raise StaticRecordsError("records_directory_not_private")
            finally:
                os.close(descriptor)
        try:
            with self._lock():
                state = self._read()
                migrated = self._rehearse_migration(state)
                if state != migrated:
                    self._write(migrated)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._directory is not None:
            os.close(self._directory)
            self._directory = None

    def _rehearse_migration(self, state):
        """Qualify an isolated copy under the writer lock before touching records.

        Exercise the same serialization and reopen path as persistent storage.
        Neither record values nor their hashes leave the private Runtime store.
        A failed rehearsal cannot publish a partial migration.
        """
        before = canonical(state)
        migrated = self._migrate(deepcopy(state))
        self._validate(migrated)
        raw = canonical({**migrated, "checksum": hashlib.sha256(canonical(migrated)).hexdigest()})
        if len(raw) > MAX_BYTES:
            raise StaticRecordsError("records_quota_exceeded")
        reopened = _decode(raw)
        checksum = reopened.pop("checksum")
        if checksum != hashlib.sha256(canonical(reopened)).hexdigest():
            raise StaticRecordsError("records_migration_rehearsal_failed")
        self._validate(reopened)
        if self._migrate(deepcopy(reopened)) != migrated or canonical(state) != before:
            raise StaticRecordsError("records_migration_rehearsal_failed")
        self.migration_rehearsal = {
            "status": "passed", "from_version": state["data_schema_version"],
            "to_version": migrated["data_schema_version"],
            "source_revision": state["revision"], "result_revision": migrated["revision"],
            "basis": "locked_private_copy_serialization_and_reopen",
        }
        return migrated

    @contextmanager
    def _lock(self):
        if self.ephemeral:
            yield
            return
        if self._directory is None:
            raise StaticRecordsError("records_store_closed")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        open_kwargs = {"dir_fd": self._directory} if hasattr(os, "O_DIRECTORY") else {}
        try:
            fd = os.open("writer.lock", flags, 0o600, **open_kwargs)
        except TypeError:
            # Windows Python without dir_fd support opens beside an absolute store path.
            raise StaticRecordsError("records_lock_unavailable")
        locked = ""
        try:
            info = os.fstat(fd)
            owner_ok = True
            getuid = getattr(os, "getuid", None)
            if getuid is not None:
                owner_ok = info.st_uid == getuid()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not owner_ok:
                raise StaticRecordsError("records_lock_invalid")
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = "fcntl"
                elif msvcrt is not None:  # pragma: no cover - exercised on Windows.
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = "msvcrt"
                else:
                    raise StaticRecordsError("records_lock_unavailable")
            except (BlockingIOError, OSError) as exc:
                raise StaticRecordsError("records_writer_busy") from exc
            yield
        finally:
            if locked == "fcntl" and fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            elif locked == "msvcrt" and msvcrt is not None:  # pragma: no cover
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            os.close(fd)

    def _empty(self):
        return {"schema_version": 1, "app_identity": self.identity, "data_schema_version": 1,
                "revision": 0, "collections": {}, "requests": [], "migrations": {}}

    def _read(self):
        if self.ephemeral:
            return deepcopy(self._memory)
        try:
            fd = os.open("records.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self._directory)
        except FileNotFoundError:
            return self._empty()
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_size > MAX_BYTES:
                raise StaticRecordsError("records_file_invalid")
            raw = b""
            while len(raw) <= MAX_BYTES:
                chunk = os.read(fd, min(65_536, MAX_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw += chunk
            if len(raw) > MAX_BYTES:
                raise StaticRecordsError("records_file_invalid")
        finally:
            os.close(fd)
        try:
            value = _decode(raw)
            _fields(value, set(self._empty()) | {"checksum"})
            checksum = value.pop("checksum")
            if checksum != hashlib.sha256(canonical(value)).hexdigest() or value["app_identity"] != self.identity:
                raise StaticRecordsError("records_checksum_invalid")
            self._validate(value)
            return value
        except (ValueError, KeyError, TypeError) as exc:
            raise StaticRecordsError("records_corrupt") from exc

    def _validate(self, value):
        if type(value["schema_version"]) is not int or value["schema_version"] != 1 or type(value["revision"]) is not int or value["revision"] < 0 or type(value["data_schema_version"]) is not int or not 1 <= value["data_schema_version"] <= 1_000_000:
            raise StaticRecordsError("records_state_invalid")
        collections = value["collections"]
        if not isinstance(collections, dict) or len(collections) > 64 or not isinstance(value["requests"], list) or len(value["requests"]) > MAX_REQUESTS or not isinstance(value["migrations"], dict):
            raise StaticRecordsError("records_state_invalid")
        for receipt in value["requests"]:
            _fields(receipt, {"request_id", "sha256", "revision"})
            _name(receipt["request_id"], _KEY)
            if not isinstance(receipt["sha256"], str) or not _DIGEST.fullmatch(receipt["sha256"]) or type(receipt["revision"]) is not int or not 1 <= receipt["revision"] <= value["revision"]:
                raise StaticRecordsError("records_receipt_invalid")
        if len({r["request_id"] for r in value["requests"]}) != len(value["requests"]):
            raise StaticRecordsError("records_receipt_invalid")
        for version, digest in value["migrations"].items():
            if not isinstance(version, str) or not version.isascii() or not version.isdigit() or str(int(version)) != version or not 2 <= int(version) <= value["data_schema_version"] or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                raise StaticRecordsError("records_migration_history_invalid")
        count = 0
        for collection, records in collections.items():
            _name(collection)
            if not isinstance(records, dict):
                raise StaticRecordsError("records_state_invalid")
            for key, record in records.items():
                _name(key, _KEY)
                if not isinstance(record, dict):
                    raise StaticRecordsError("records_object_required")
                if len(canonical(record)) > 65_536:
                    raise StaticRecordsError("record_too_large")
            count += len(records)
        if count > MAX_RECORDS:
            raise StaticRecordsError("records_quota_exceeded")

    def _write(self, value):
        self._validate(value)
        raw = canonical({**value, "checksum": hashlib.sha256(canonical(value)).hexdigest()})
        if len(raw) > MAX_BYTES:
            raise StaticRecordsError("records_quota_exceeded")
        if self.ephemeral:
            self._memory = deepcopy(value)
            return
        name = ".pending-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self._directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            self._before_commit(value)
            os.replace(name, "records.json", src_dir_fd=self._directory, dst_dir_fd=self._directory)
            os.fsync(self._directory)
        except OSError as exc:
            raise StaticRecordsError("records_storage_unavailable") from exc
        finally:
            try:
                os.unlink(name, dir_fd=self._directory)
            except FileNotFoundError:
                pass

    def _before_commit(self, value):
        """Fault-injection seam; production has no pre-commit effects."""

    def _migrate(self, state):
        if state["data_schema_version"] > self.schema_version:
            raise StaticRecordsError("records_schema_downgrade")
        by_version = {m["to_version"]: m for m in self.migrations}
        for version, digest in state["migrations"].items():
            item = by_version.get(int(version))
            if item is None or hashlib.sha256(canonical(item)).hexdigest() != digest:
                raise StaticRecordsError("records_migration_history_changed")
        while state["data_schema_version"] < self.schema_version:
            version = state["data_schema_version"] + 1
            migration = by_version.get(version)
            if migration is None:
                raise StaticRecordsError("records_migration_missing")
            for op in migration["operations"]:
                collections = state["collections"]
                if op["op"] == "rename_collection":
                    if op["to"] in collections:
                        raise StaticRecordsError("records_migration_collision")
                    if op["from"] in collections:
                        collections[op["to"]] = collections.pop(op["from"])
                else:
                    for record in collections.get(op["collection"], {}).values():
                        for key, value in op["values"].items():
                            record.setdefault(key, deepcopy(value))
            state["migrations"][str(version)] = hashlib.sha256(canonical(migration)).hexdigest()
            state["data_schema_version"] = version
            state["revision"] += 1
        return state

    def invoke(self, request):
        if len(canonical(request)) > 131_072:
            raise StaticRecordsError("records_request_too_large")
        if not isinstance(request, dict):
            raise StaticRecordsError("records_request_invalid")
        with self._lock():
            state = self._read()
            if state["data_schema_version"] != self.schema_version:
                raise StaticRecordsError("records_session_schema_changed")
            op = request.get("op")
            if op == "snapshot":
                _fields(request, {"op"})
                return {"schema_version": state["data_schema_version"], "revision": state["revision"], "collections": deepcopy(state["collections"])}
            if op != "transaction":
                raise StaticRecordsError("records_operation_invalid")
            _fields(request, {"op", "request_id", "expected_revision", "operations"})
            request_id = _name(request["request_id"], _KEY)
            fingerprint = hashlib.sha256(canonical(request)).hexdigest()
            for receipt in state["requests"]:
                if receipt["request_id"] == request_id:
                    if receipt["sha256"] != fingerprint:
                        raise StaticRecordsError("records_request_id_conflict")
                    return {"revision": receipt["revision"], "replayed": True}
            if type(request["expected_revision"]) is not int or request["expected_revision"] != state["revision"]:
                raise StaticRecordsError("records_revision_conflict")
            operations = request["operations"]
            if not isinstance(operations, list) or not 1 <= len(operations) <= 100:
                raise StaticRecordsError("records_operations_invalid")
            for item in operations:
                if not isinstance(item, dict) or item.get("op") not in {"put", "delete"}:
                    raise StaticRecordsError("records_operation_invalid")
                _fields(item, {"op", "collection", "key", "value"} if item["op"] == "put" else {"op", "collection", "key"})
                collection, key = _name(item["collection"]), _name(item["key"], _KEY)
                if item["op"] == "put":
                    if not isinstance(item["value"], dict):
                        raise StaticRecordsError("records_object_required")
                    state["collections"].setdefault(collection, {})[key] = deepcopy(item["value"])
                elif collection in state["collections"]:
                    state["collections"][collection].pop(key, None)
            state["revision"] += 1
            state["requests"].append({"request_id": request_id, "sha256": fingerprint, "revision": state["revision"]})
            state["requests"] = state["requests"][-MAX_REQUESTS:]
            self._write(state)
            return {"revision": state["revision"], "replayed": False}
