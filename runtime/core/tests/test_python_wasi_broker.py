from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import threading
import time

import pytest

from localmaxxing_runtime_core.python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerLimits,
    PythonHandlerProtocolError,
    PythonHandlerProtocolSession,
    PythonHandlerRequest,
    PythonHandlerRequestContext,
    PythonHandlerRequestJournal,
    python_handler_request_digest,
)
from localmaxxing_runtime_core.python_wasi_broker import (
    PythonWasiBrokerError,
    PythonWasiHandlerAdapter,
    PythonWasiHostBroker,
    WASI_STATUS_CANCELLED,
    WASI_STATUS_CAPABILITY_DENIED,
    WASI_STATUS_IN_DOUBT,
    WASI_STATUS_INVALID_REQUEST,
    WASI_STATUS_QUOTA_EXCEEDED,
    WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL,
    WASI_STATUS_SESSION_CLOSED,
)
from localmaxxing_runtime_core.python_wasi_host_abi import (
    PythonWasiHostAbi,
    load_python_wasi_host_abi,
)
from localmaxxing_runtime_core.runtime_managed_data import (
    ManagedCollection,
    ManagedDataSchema,
    ManagedDataService,
    ManagedField,
)


CORE_ROOT = Path(__file__).resolve().parents[1]
ABI_PATH = CORE_ROOT / "resources/python-wasi-host-abi-v1.json"
IDENTITY = "runtime-app-" + "d" * 64
CONTROL_GRANTS = (
    "cancellation.check.v1",
    "request.read.v1",
    "result.write.v1",
    "shutdown.request.v1",
)


def abi() -> PythonWasiHostAbi:
    return load_python_wasi_host_abi(ABI_PATH)


def initialization() -> PythonHandlerInitialization:
    return PythonHandlerInitialization(
        artifact_sha256="a" * 64,
        effective_app_identity=IDENTITY,
        session_id="session-wasi-broker-0001",
        capability_manifest_sha256="c" * 64,
        declared_methods=("notes.get", "notes.put"),
        mutating_methods=("notes.put",),
        limits=PythonHandlerLimits(
            max_frame_bytes=65_536,
            max_params_bytes=32_768,
            max_result_bytes=32_768,
        ),
    )


def managed_data(tmp_path: Path) -> ManagedDataService:
    return ManagedDataService(
        tmp_path.resolve(),
        effective_app_identity=IDENTITY,
        schema=ManagedDataSchema(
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
        ),
    )


def request_frame(
    request_id: str,
    *,
    method: str,
    params: dict[str, object],
    mutation: bool,
) -> dict[str, object]:
    return {
        "type": "request",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": request_id,
        "method": method,
        "params": params,
        "mutation": mutation,
    }


def initialized_session(
    init: PythonHandlerInitialization,
    adapter: PythonWasiHandlerAdapter,
    journal: PythonHandlerRequestJournal,
) -> PythonHandlerProtocolSession:
    session = PythonHandlerProtocolSession(init, invoker=adapter, journal=journal)
    assert session.handle_frame(init.to_frame())[0]["type"] == "ready"
    return session


def host_call(
    broker: PythonWasiHostBroker,
    name: str,
    value: object,
    *,
    response_capacity: int | None = None,
) -> object:
    contract = broker.abi
    result = broker.invoke(
        name,
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode(),
        response_capacity or contract.maximum_response_bytes,
    )
    assert result.ok, (name, result.status)
    assert result.status == len(result.response)
    return json.loads(result.response)


def direct_broker(
    tmp_path: Path,
    *,
    mutation: bool = False,
    grants: tuple[str, ...] = CONTROL_GRANTS,
    cancellation: threading.Event | None = None,
    maximum_calls: int = 256,
) -> tuple[PythonWasiHostBroker, PythonHandlerRequestJournal]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    init = initialization()
    request = PythonHandlerRequest(
        request_id="request-wasi-direct-0001",
        method="notes.put" if mutation else "notes.get",
        params={"key": "one"},
        mutation=mutation,
    )
    journal = PythonHandlerRequestJournal(
        (tmp_path / "direct-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    if mutation:
        assert journal.begin(
            request.request_id, python_handler_request_digest(request)
        ) == (False, None)
    context = PythonHandlerRequestContext(
        request,
        cancellation=cancellation or threading.Event(),
        emit_progress=lambda _value: None,
    )
    broker = PythonWasiHostBroker(
        abi=abi(),
        initialization=init,
        request=request,
        context=context,
        journal=journal,
        grants=grants,
        maximum_calls=maximum_calls,
    )
    return broker, journal


def test_broker_is_closed_default_deny_and_enforces_call_lifecycle(
    tmp_path: Path,
) -> None:
    broker, _journal = direct_broker(tmp_path, maximum_calls=1)
    maximum = broker.abi.maximum_response_bytes

    assert broker.invoke("host_shell", b"{}", maximum).status == (
        WASI_STATUS_CAPABILITY_DENIED
    )
    assert broker.invoke("request_read", b'{"x":1,"x":2}', maximum).status == (
        WASI_STATUS_INVALID_REQUEST
    )
    # Rejected calls consume the finite call budget too.
    assert broker.invoke("request_read", b"{}", maximum).status == (
        WASI_STATUS_QUOTA_EXCEEDED
    )
    shutdown = broker.invoke("shutdown_request", b"{}", maximum)
    assert shutdown.ok
    assert broker.invoke("request_read", b"{}", maximum).status == (
        WASI_STATUS_SESSION_CLOSED
    )
    with pytest.raises(PythonWasiBrokerError, match="result_missing"):
        broker.finish()


def test_buffer_cancellation_and_mutation_binding_fail_before_effect(
    tmp_path: Path,
) -> None:
    cancelled = threading.Event()
    cancelled.set()
    broker, _journal = direct_broker(tmp_path, cancellation=cancelled)
    maximum = broker.abi.maximum_response_bytes

    assert broker.invoke("cancellation_check", b"{}", maximum).status == (
        WASI_STATUS_CANCELLED
    )
    assert broker.invoke("request_read", b"{}", 1).status == WASI_STATUS_CANCELLED
    assert broker.invoke("shutdown_request", b"{}", maximum).ok

    active, _journal = direct_broker(tmp_path / "active")
    assert active.invoke("request_read", b"{}", 1).status == (
        WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL
    )
    assert active.invoke("request_read", b"{}", maximum + 1).status == (
        WASI_STATUS_INVALID_REQUEST
    )
    assert active.invoke("records_mutate", b"{}", maximum).status == (
        WASI_STATUS_CAPABILITY_DENIED
    )


def test_all_host_services_use_host_owned_identity_and_closed_payloads(
    tmp_path: Path,
) -> None:
    init = initialization()
    selected_reads: list[tuple[str, int, int]] = []
    logs: list[str] = []
    migrations: list[int] = []
    data = managed_data(tmp_path)
    request = PythonHandlerRequest(
        "request-wasi-full-0001",
        "notes.put",
        {"source": "test"},
        True,
    )
    journal = PythonHandlerRequestJournal(
        (tmp_path / "full-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    assert journal.begin(request.request_id, python_handler_request_digest(request)) == (
        False,
        None,
    )
    context = PythonHandlerRequestContext(
        request,
        cancellation=threading.Event(),
        emit_progress=lambda _value: None,
    )
    broker = PythonWasiHostBroker(
        abi=abi(),
        initialization=init,
        request=request,
        context=context,
        journal=journal,
        grants=tuple(item.capability_import for item in abi().operations),
        managed_data=data,
        log_sink=logs.append,
        migration_applier=lambda version: (
            migrations.append(version) or {"applied": True, "version": version}
        ),
        selected_file_reader=lambda grant, offset, length: (
            selected_reads.append((grant, offset, length)) or b"abc"
        ),
        clock_provider=lambda: 1_786_291_200_000,
        identifier_provider=lambda: "00000000-0000-4000-8000-000000000875",
    )

    envelope = host_call(broker, "request_read", {})
    assert envelope == {
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": request.request_id,
        "method": "notes.put",
        "params": {"source": "test"},
        "mutation": True,
    }
    assert host_call(broker, "clock_now", {}) == {
        "unix_milliseconds": 1_786_291_200_000
    }
    assert host_call(broker, "identifiers_new", {}) == {
        "identifier": "00000000-0000-4000-8000-000000000875"
    }
    assert host_call(broker, "log_emit", {"message": "bounded"}) == {
        "accepted": True
    }
    assert host_call(broker, "migrations_apply", {"version": 1}) == {
        "applied": True,
        "version": 1,
    }
    mutation = host_call(
        broker,
        "records_mutate",
        {
            "operation": "put",
            "payload": {
                "collection": "notes",
                "record": {"id": "one", "title": "First"},
            },
        },
    )
    assert mutation == {"key": "one", "revision": 1}
    assert host_call(
        broker,
        "records_read",
        {
            "operation": "get",
            "payload": {"collection": "notes", "key": "one"},
        },
    ) == {"record": {"id": "one", "title": "First"}, "revision": 1}
    assert broker.invoke(
        "selected_file_read",
        b'{"path":"/etc/passwd","offset":0,"length":8}',
        broker.abi.maximum_response_bytes,
    ).status == WASI_STATUS_INVALID_REQUEST
    assert host_call(
        broker,
        "selected_file_read",
        {"grant_id": "grant-file-0001", "offset": 0, "length": 8},
    ) == {"data_base64": "YWJj", "eof": True}
    assert host_call(broker, "serialization_json", {"value": [1, "two"]}) == {
        "value": [1, "two"]
    }
    assert broker.invoke(
        "records_mutate",
        (
            b'{"operation":"delete","payload":{"collection":"notes",'
            b'"key":"one","idempotency_key":"guest-owned"}}'
        ),
        broker.abi.maximum_response_bytes,
    ).status == WASI_STATUS_INVALID_REQUEST
    assert broker.invoke(
        "records_mutate",
        b'{"operation":"delete","payload":{"collection":"notes","key":"one"}}',
        broker.abi.maximum_response_bytes,
    ).status == WASI_STATUS_IN_DOUBT
    assert host_call(broker, "result_write", {"result": mutation}) == {
        "accepted": True
    }
    # No effect may follow the final durable result.
    assert broker.invoke(
        "log_emit", b'{"message":"late"}', broker.abi.maximum_response_bytes
    ).status == (
        WASI_STATUS_INVALID_REQUEST
    )
    assert host_call(broker, "shutdown_request", {}) == {"closed": True}
    assert broker.finish() == mutation
    assert logs == ["bounded"]
    assert migrations == [1]
    assert selected_reads == [("grant-file-0001", 0, 8)]


def test_successful_mutation_replays_without_a_second_guest_or_effect(
    tmp_path: Path,
) -> None:
    init = initialization()
    data = managed_data(tmp_path)
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    runs = 0

    def runner(broker: PythonWasiHostBroker) -> None:
        nonlocal runs
        runs += 1
        mutation = host_call(
            broker,
            "records_mutate",
            {
                "operation": "put",
                "payload": {
                    "collection": "notes",
                    "record": {"id": "one", "title": "First"},
                },
            },
        )
        host_call(broker, "result_write", {"result": mutation})
        host_call(broker, "shutdown_request", {})

    adapter = PythonWasiHandlerAdapter(
        abi=abi(),
        initialization=init,
        journal=journal,
        grants=(*CONTROL_GRANTS, "records.mutate.v1"),
        runner=runner,
        managed_data=data,
    )
    first = initialized_session(init, adapter, journal)
    frame = request_frame(
        "request-wasi-mutation-0001",
        method="notes.put",
        params={"id": "one"},
        mutation=True,
    )
    assert first.handle_frame(frame)[-1]["recovered"] is False

    replay = initialized_session(init, adapter, journal).handle_frame(frame)
    assert replay[-1]["result"] == {"key": "one", "revision": 1}
    assert replay[-1]["recovered"] is True
    assert runs == 1


def test_result_write_closes_lost_reply_window_before_guest_failure(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    runs = 0

    def lost_reply(broker: PythonWasiHostBroker) -> None:
        nonlocal runs
        runs += 1
        host_call(broker, "result_write", {"result": {"revision": 9}})
        raise RuntimeError("guest failed after durable result")

    adapter = PythonWasiHandlerAdapter(
        abi=abi(),
        initialization=init,
        journal=journal,
        grants=CONTROL_GRANTS,
        runner=lost_reply,
    )
    frame = request_frame(
        "request-wasi-result-0001",
        method="notes.put",
        params={"id": "one"},
        mutation=True,
    )
    first = initialized_session(init, adapter, journal).handle_frame(frame)
    assert first[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"

    replay = initialized_session(init, adapter, journal).handle_frame(frame)
    assert replay[-1]["result"] == {"revision": 9}
    assert replay[-1]["recovered"] is True
    assert runs == 1


def test_result_limit_is_checked_before_mutation_journal_commit(
    tmp_path: Path,
) -> None:
    broker, journal = direct_broker(tmp_path, mutation=True)
    request = broker.request
    result = broker.invoke(
        "result_write",
        json.dumps({"result": "x" * 33_000}, separators=(",", ":")).encode(),
        broker.abi.maximum_response_bytes,
    )

    assert result.status == WASI_STATUS_QUOTA_EXCEEDED
    with pytest.raises(PythonHandlerProtocolError, match="IN-DOUBT"):
        journal.recover(request.request_id, python_handler_request_digest(request))
    assert host_call(broker, "shutdown_request", {}) == {"closed": True}
    with pytest.raises(PythonWasiBrokerError, match="result_missing"):
        broker.finish()


def test_protocol_cancel_reaches_broker_and_shutdown_remains_available(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    entered = threading.Event()
    broker_closed = threading.Event()

    def runner(broker: PythonWasiHostBroker) -> None:
        entered.set()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            status = broker.invoke(
                "cancellation_check", b"{}", broker.abi.maximum_response_bytes
            ).status
            if status == WASI_STATUS_CANCELLED:
                assert host_call(broker, "shutdown_request", {}) == {"closed": True}
                broker_closed.set()
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-CANCELLED",
                    request_id=broker.request.request_id,
                )
            time.sleep(0.005)
        raise AssertionError("cancellation did not reach broker")

    adapter = PythonWasiHandlerAdapter(
        abi=abi(),
        initialization=init,
        journal=journal,
        grants=CONTROL_GRANTS,
        runner=runner,
    )
    session = initialized_session(init, adapter, journal)
    outcome: list[tuple[dict[str, object], ...]] = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            session.handle_frame(
                request_frame(
                    "request-wasi-cancel-0001",
                    method="notes.get",
                    params={},
                    mutation=False,
                )
            )
        )
    )
    worker.start()
    assert entered.wait(1)
    cancelled = session.handle_frame(
        {
            "type": "cancel",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "request_id": "request-wasi-cancel-0001",
        }
    )
    worker.join(timeout=2)

    assert cancelled[0]["type"] == "cancelled"
    assert outcome[0][0]["code"] == "LMXAPP-E-HANDLER-CANCELLED"
    assert broker_closed.is_set()
    assert not worker.is_alive()


def test_crash_after_data_commit_before_result_stays_in_doubt_without_replay(
    tmp_path: Path,
) -> None:
    init = initialization()
    data = managed_data(tmp_path)
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    runs = 0

    def crash_before_result(broker: PythonWasiHostBroker) -> None:
        nonlocal runs
        runs += 1
        host_call(
            broker,
            "records_mutate",
            {
                "operation": "put",
                "payload": {
                    "collection": "notes",
                    "record": {"id": "one", "title": "First"},
                },
            },
        )
        raise RuntimeError("guest failed before final result")

    adapter = PythonWasiHandlerAdapter(
        abi=abi(),
        initialization=init,
        journal=journal,
        grants=(*CONTROL_GRANTS, "records.mutate.v1"),
        runner=crash_before_result,
        managed_data=data,
    )
    frame = request_frame(
        "request-wasi-indoubt-0001",
        method="notes.put",
        params={"id": "one"},
        mutation=True,
    )
    first = initialized_session(init, adapter, journal).handle_frame(frame)
    assert first[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
    retry = initialized_session(init, adapter, journal).handle_frame(frame)

    assert retry[0]["code"] == "LMXAPP-E-HANDLER-IN-DOUBT"
    assert runs == 1
    assert data.execute("get", {"collection": "notes", "key": "one"}) == {
        "record": {"id": "one", "title": "First"},
        "revision": 1,
    }


def test_configuration_rejects_missing_services_and_identity_mismatch(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    request = PythonHandlerRequest("request-wasi-config-0001", "notes.get", {}, False)
    context = PythonHandlerRequestContext(
        request,
        cancellation=threading.Event(),
        emit_progress=lambda _value: None,
    )

    with pytest.raises(PythonWasiBrokerError, match="service_missing:records"):
        PythonWasiHostBroker(
            abi=abi(),
            initialization=init,
            request=request,
            context=context,
            journal=journal,
            grants=(*CONTROL_GRANTS, "records.read.v1"),
        )
    with pytest.raises(PythonWasiBrokerError, match="abi_invalid"):
        PythonWasiHostBroker(
            abi=replace(abi(), module_name="env"),
            initialization=init,
            request=request,
            context=context,
            journal=journal,
            grants=CONTROL_GRANTS,
        )
    other_root = tmp_path / "other"
    other_root.mkdir()
    other = ManagedDataService(
        other_root.resolve(),
        effective_app_identity="runtime-app-" + "e" * 64,
        schema=ManagedDataSchema(
            1,
            (
                ManagedCollection(
                    "notes",
                    "id",
                    (ManagedField("id", "string", True),),
                ),
            ),
        ),
    )
    with pytest.raises(PythonWasiBrokerError, match="identity_invalid"):
        PythonWasiHostBroker(
            abi=abi(),
            initialization=init,
            request=request,
            context=context,
            journal=journal,
            grants=CONTROL_GRANTS,
            managed_data=other,
        )
