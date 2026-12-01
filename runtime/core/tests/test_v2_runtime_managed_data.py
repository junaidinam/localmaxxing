from __future__ import annotations

from pathlib import Path
import os
import threading
import time

import pytest

import localmaxxing_runtime_core.runtime_managed_data as managed_data_module
from localmaxxing_runtime_core.runtime_managed_data import (
    ManagedCollection,
    ManagedDataError,
    ManagedDataSchema,
    ManagedDataService,
    ManagedField,
)


IDENTITY = "runtime-app-" + "a" * 64


def schema() -> ManagedDataSchema:
    return ManagedDataSchema(
        version=1,
        collections=(
            ManagedCollection(
                name="notes",
                primary_key="id",
                fields=(
                    ManagedField("id", "string", True),
                    ManagedField("title", "string", True),
                ),
            ),
        ),
    )


def service(tmp_path: Path) -> ManagedDataService:
    return ManagedDataService(
        tmp_path.resolve(),
        effective_app_identity=IDENTITY,
        schema=schema(),
    )


def put(data: ManagedDataService, key: str, title: str, request_id: str):
    return data.execute(
        "put",
        {
            "collection": "notes",
            "record": {"id": key, "title": title},
            "idempotency_key": request_id,
        },
    )


def test_managed_mutation_replay_and_identity_scoped_path(tmp_path: Path) -> None:
    data = service(tmp_path)
    first = put(data, "one", "First", "handler-request-0001")
    replay = put(data, "one", "First", "handler-request-0001")

    assert first == replay == {"key": "one", "revision": 1}
    assert data.data_dir == tmp_path.resolve() / "apps" / IDENTITY / "data"


def test_managed_mutation_has_read_only_commit_recovery_adapter(tmp_path: Path) -> None:
    data = service(tmp_path)
    put(data, "one", "First", "handler-request-0001")

    found, result = data.recover_mutation(
        "put",
        {"collection": "notes", "record": {"id": "one", "title": "First"}},
        "handler-request-0001",
    )
    missing = data.recover_mutation(
        "delete",
        {"collection": "notes", "key": "missing"},
        "handler-request-0002",
    )

    assert found is True
    assert result == {"key": "one", "revision": 1}
    assert missing == (False, None)
    with pytest.raises(ManagedDataError, match="IDEMPOTENCY"):
        data.recover_mutation(
            "put",
            {"collection": "notes", "record": {"id": "one", "title": "Changed"}},
            "handler-request-0001",
        )


def test_checkpoint_and_sqlite_backup_restore_preserve_committed_wal_state(
    tmp_path: Path,
) -> None:
    data = service(tmp_path)
    put(data, "one", "Before", "handler-request-0001")
    checkpoint = data.checkpoint()
    backup = (tmp_path / "backup.sqlite3").resolve()

    assert len(checkpoint) == 3
    assert len(data.backup(backup)) == 64
    data.execute(
        "delete",
        {
            "collection": "notes",
            "key": "one",
            "idempotency_key": "handler-request-0002",
        },
    )
    data.restore(backup)

    restored = data.execute("get", {"collection": "notes", "key": "one"})
    assert restored == {
        "record": {"id": "one", "title": "Before"},
        "revision": 1,
    }
    assert data.integrity() is True


def test_restore_uses_validated_private_snapshot_after_source_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = service(tmp_path)
    put(data, "one", "Before", "handler-request-0001")
    backup = (tmp_path / "before.sqlite3").resolve()
    data.backup(backup)
    put(data, "one", "After", "handler-request-0002")
    attacker = (tmp_path / "after.sqlite3").resolve()
    data.backup(attacker)

    def swap_source(_snapshot: Path, source: Path) -> None:
        os.replace(attacker, source)

    monkeypatch.setattr(
        managed_data_module,
        "_after_restore_snapshot_validated",
        swap_source,
    )

    data.restore(backup)

    restored = data.execute("get", {"collection": "notes", "key": "one"})
    assert restored == {
        "record": {"id": "one", "title": "Before"},
        "revision": 1,
    }


def test_checkpoint_waits_for_runtime_owned_writer_lease(
    tmp_path: Path, monkeypatch
) -> None:
    data = service(tmp_path)
    entered = threading.Event()
    release = threading.Event()
    checkpoint_finished = threading.Event()
    original_put = data._put

    def blocking_put(connection, payload):
        entered.set()
        assert release.wait(2)
        return original_put(connection, payload)

    monkeypatch.setattr(data, "_put", blocking_put)
    writer = threading.Thread(
        target=lambda: put(data, "one", "First", "handler-request-0001")
    )
    checkpoint = threading.Thread(
        target=lambda: (data.checkpoint(), checkpoint_finished.set())
    )

    writer.start()
    assert entered.wait(1)
    checkpoint.start()
    time.sleep(0.05)
    assert checkpoint_finished.is_set() is False
    release.set()
    writer.join(timeout=2)
    checkpoint.join(timeout=2)
    assert checkpoint_finished.is_set() is True


def test_writer_lock_file_is_private_and_outside_generated_handler_surface(
    tmp_path: Path,
) -> None:
    data = service(tmp_path)
    put(data, "one", "First", "handler-request-0001")

    assert data._writer_lock_path.parent == data.data_dir
    assert data._writer_lock_path.stat().st_mode & 0o777 == 0o600


def test_dangling_lock_and_database_symlinks_fail_closed(tmp_path: Path) -> None:
    lock_root = tmp_path / "lock-case"
    lock_root.mkdir()
    lock_case = service(lock_root)
    lock_case._writer_lock_path.unlink()
    lock_case._writer_lock_path.symlink_to(
        tmp_path / "outside" / "writer.lock"
    )
    with pytest.raises(ManagedDataError, match="IDENTITY-CONFLICT"):
        put(lock_case, "one", "First", "handler-request-0001")

    database_root = tmp_path / "database-case"
    database_root.mkdir()
    database_case = service(database_root)
    database_case.database_path.unlink()
    database_case.database_path.symlink_to(
        tmp_path / "outside" / "managed.sqlite3"
    )
    with pytest.raises(ManagedDataError, match="DATA-CORRUPT"):
        database_case.integrity()
