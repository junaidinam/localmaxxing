from __future__ import annotations

import json
from pathlib import Path
import threading
import time

import pytest

from localmaxxing_runtime_core.python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerLimits,
    PythonHandlerProtocolSession,
    PythonHandlerProtocolError,
    PythonHandlerRequest,
    PythonHandlerRequestJournal,
    encode_python_handler_frame,
    python_handler_request_digest,
)
from localmaxxing_runtime_core.runtime_managed_data import (
    ManagedCollection,
    ManagedDataSchema,
    ManagedDataService,
    ManagedField,
)


IDENTITY = "runtime-app-" + "b" * 64


def initialization(**overrides: object) -> PythonHandlerInitialization:
    values: dict[str, object] = {
        "artifact_sha256": "a" * 64,
        "effective_app_identity": IDENTITY,
        "session_id": "session-handler-0001",
        "capability_manifest_sha256": "c" * 64,
        "declared_methods": ("notes.get", "notes.put"),
        "mutating_methods": ("notes.put",),
        "limits": PythonHandlerLimits(
            max_frame_bytes=2048,
            max_params_bytes=1024,
            max_result_bytes=1024,
        ),
    }
    values.update(overrides)
    return PythonHandlerInitialization(**values)  # type: ignore[arg-type]


def request(
    request_id: str = "request-handler-0001",
    *,
    method: str = "notes.put",
    params: dict[str, object] | None = None,
    mutation: bool = True,
) -> dict[str, object]:
    return {
        "type": "request",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": request_id,
        "method": method,
        "params": params or {"value": 1},
        "mutation": mutation,
    }


def initialized_session(
    init: PythonHandlerInitialization,
    invoker,
    *,
    journal: PythonHandlerRequestJournal | None = None,
    mutation_recovery=None,
) -> PythonHandlerProtocolSession:
    session = PythonHandlerProtocolSession(
        init,
        invoker=invoker,
        journal=journal,
        mutation_recovery=mutation_recovery,
    )
    ready = session.handle_frame(init.to_frame())
    assert ready[0]["type"] == "ready"
    return session


def test_initialization_binds_every_security_input_and_rejects_duplicate() -> None:
    init = initialization()
    session = PythonHandlerProtocolSession(init, invoker=lambda *_: None)

    ready = session.handle_frame(encode_python_handler_frame(init.to_frame()))
    duplicate = session.handle_frame(init.to_frame())

    assert ready == (
        {
            "type": "ready",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "session_id": init.session_id,
            "effective_app_identity": init.effective_app_identity,
            "artifact_sha256": init.artifact_sha256,
            "capability_manifest_sha256": init.capability_manifest_sha256,
            "declared_methods": list(init.declared_methods),
            "mutating_methods": list(init.mutating_methods or ()),
            "limits": init.limits.to_dict(),
        },
    )
    assert duplicate[0]["code"] == "LMXAPP-E-HANDLER-DUPLICATE"
    assert init.package_sha256 == init.artifact_sha256
    assert init.to_frame()["limits"] == init.limits.to_dict()


def test_invalid_frames_and_undeclared_methods_never_invoke_handler() -> None:
    calls = 0

    def invoke(*_args):
        nonlocal calls
        calls += 1

    init = initialization()
    session = initialized_session(init, invoke)

    malformed = session.handle_frame(b"{not-json")
    invalid_unicode = session.handle_frame("\ud800")
    duplicate_key = session.handle_frame(
        b'{"type":"shutdown","type":"shutdown","protocol_version":1,"session_id":"session-handler-0001"}'
    )
    oversize = session.handle_frame(b"{" + b"x" * 4096)
    unknown = session.handle_frame(
        {"type": "socket", "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION}
    )
    undeclared = session.handle_frame(request(method="host.shell", mutation=False))
    mutation_bypass = session.handle_frame(request(mutation=False))

    assert malformed[0]["code"] == "LMXAPP-E-HANDLER-MALFORMED"
    assert invalid_unicode[0]["code"] == "LMXAPP-E-HANDLER-MALFORMED"
    assert duplicate_key[0]["code"] == "LMXAPP-E-HANDLER-MALFORMED"
    assert oversize[0]["code"] == "LMXAPP-E-HANDLER-OVERSIZE"
    assert unknown[0]["code"] == "LMXAPP-E-HANDLER-FRAME-TYPE"
    assert undeclared[0]["code"] == "LMXAPP-E-HANDLER-METHOD"
    assert mutation_bypass[0]["code"] == "LMXAPP-E-HANDLER-MUTATION-BINDING"
    assert calls == 0


def test_large_integer_and_deep_json_return_stable_errors() -> None:
    init = initialization(
        limits=PythonHandlerLimits(
            max_frame_bytes=16_384,
            max_params_bytes=1024,
            max_result_bytes=1024,
        )
    )
    session = initialized_session(init, lambda *_args: None)

    large_integer = session.handle_frame(
        b'{"type":' + (b"9" * 5_000) + b"}"
    )
    deeply_nested = session.handle_frame(
        b'{"type":' + (b"[" * 1_500) + b"0" + (b"]" * 1_500) + b"}"
    )

    assert large_integer[0]["code"] == "LMXAPP-E-HANDLER-MALFORMED"
    assert deeply_nested[0]["code"] == "LMXAPP-E-HANDLER-MALFORMED"


def test_committed_mutation_replays_after_lost_reply_without_duplicate_effect(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal_path = (tmp_path / "journal.sqlite3").resolve()
    calls = 0

    def invoke(method, params, context):
        nonlocal calls
        calls += 1
        assert method == "notes.put"
        assert context.idempotency_key == "request-handler-0001"
        return {"revision": calls, "value": params["value"]}

    first = initialized_session(
        init,
        invoke,
        journal=PythonHandlerRequestJournal(
            journal_path,
            effective_app_identity=init.effective_app_identity,
            session_id=init.session_id,
        ),
    )
    committed_but_reply_lost = first.handle_frame(request())
    assert committed_but_reply_lost[-1]["recovered"] is False

    reopened = initialized_session(
        init,
        invoke,
        journal=PythonHandlerRequestJournal(
            journal_path,
            effective_app_identity=init.effective_app_identity,
            session_id=init.session_id,
        ),
    )
    replay = reopened.handle_frame(request())

    assert replay[-1] == {
        "type": "result",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0001",
        "result": {"revision": 1, "value": 1},
        "recovered": True,
    }
    assert calls == 1


def test_request_id_conflict_and_in_doubt_reservation_fail_closed(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    calls = 0

    def invoke(_method, params, _context):
        nonlocal calls
        calls += 1
        return params

    session = initialized_session(init, invoke, journal=journal)
    assert session.handle_frame(request())[-1]["type"] == "result"
    conflict = session.handle_frame(request(params={"value": 2}))
    assert conflict[0]["code"] == "LMXAPP-E-HANDLER-IDEMPOTENCY"
    assert calls == 1

    pending = request("request-handler-0002")
    digest = python_handler_request_digest(
        PythonHandlerRequest(
            request_id=pending["request_id"],  # type: ignore[arg-type]
            method=pending["method"],  # type: ignore[arg-type]
            params=pending["params"],  # type: ignore[arg-type]
            mutation=True,
        )
    )
    assert journal.begin("request-handler-0002", digest) == (False, None)
    in_doubt = session.handle_frame(pending)
    assert in_doubt[0]["code"] == "LMXAPP-E-HANDLER-IN-DOUBT"
    assert calls == 1


def test_progress_cancellation_duplicate_read_and_shutdown_are_bounded() -> None:
    init = initialization()
    entered = threading.Event()

    def invoke(method, params, context):
        if method == "notes.get" and params.get("wait"):
            entered.set()
            deadline = time.monotonic() + 2
            while not context.cancelled and time.monotonic() < deadline:
                time.sleep(0.005)
            return {"cancelled": context.cancelled}
        context.progress({"step": 1})
        return {"ok": True}

    session = initialized_session(init, invoke)
    frames = session.handle_frame(
        request(
            "request-handler-0003",
            method="notes.get",
            params={"wait": False},
            mutation=False,
        )
    )
    assert [frame["type"] for frame in frames] == ["progress", "result"]
    duplicate = session.handle_frame(
        request(
            "request-handler-0003",
            method="notes.get",
            params={"wait": False},
            mutation=False,
        )
    )
    assert duplicate[0]["code"] == "LMXAPP-E-HANDLER-DUPLICATE"

    outcome: list[tuple[dict[str, object], ...]] = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            session.handle_frame(
                request(
                    "request-handler-0004",
                    method="notes.get",
                    params={"wait": True},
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
            "request_id": "request-handler-0004",
        }
    )
    worker.join(timeout=2)
    assert cancelled[0]["type"] == "cancelled"
    assert outcome[0][0]["code"] == "LMXAPP-E-HANDLER-CANCELLED"

    shutdown = session.handle_frame(
        {
            "type": "shutdown",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "session_id": init.session_id,
        }
    )
    after = session.handle_frame(
        request("request-handler-0005", method="notes.get", mutation=False)
    )
    assert shutdown[0]["type"] == "shutdown_complete"
    assert after[0]["code"] == "LMXAPP-E-HANDLER-CLOSED"


def test_non_finite_json_and_wrong_initialization_binding_fail_closed() -> None:
    init = initialization()
    session = PythonHandlerProtocolSession(init, invoker=lambda *_: None)
    wrong = init.to_frame()
    wrong["artifact_sha256"] = "d" * 64

    assert session.handle_frame(wrong)[0]["code"] == "LMXAPP-E-HANDLER-INIT-BINDING"
    fresh = initialized_session(init, lambda *_: None)
    non_finite = json.dumps(request(mutation=False)).replace("1}", "NaN}")
    assert fresh.handle_frame(non_finite)[0]["code"] in {
        "LMXAPP-E-HANDLER-MALFORMED",
        "LMXAPP-E-HANDLER-FRAME",
    }


def test_untyped_initialization_and_bool_protocol_version_return_stable_errors() -> None:
    init = initialization()
    session = PythonHandlerProtocolSession(init, invoker=lambda *_: None)
    mixed = init.to_frame()
    mixed["declared_methods"] = ["notes.get", 1]
    bool_version = init.to_frame()
    bool_version["protocol_version"] = True

    assert session.handle_frame(mixed)[0]["code"] == "LMXAPP-E-HANDLER-INIT"
    assert session.handle_frame(bool_version)[0]["code"] == "LMXAPP-E-HANDLER-VERSION"
    with pytest.raises(PythonHandlerProtocolError, match="HANDLER-INIT"):
        PythonHandlerInitialization(
            artifact_sha256=123,  # type: ignore[arg-type]
            effective_app_identity=IDENTITY,
            session_id="session-handler-0001",
            capability_manifest_sha256="c" * 64,
            declared_methods=("notes.get",),
        )


def test_in_doubt_managed_effect_is_finalized_by_read_only_recovery(
    tmp_path: Path,
) -> None:
    init = initialization()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    frame = request("request-handler-0006")
    digest = python_handler_request_digest(
        PythonHandlerRequest(
            request_id="request-handler-0006",
            method="notes.put",
            params={"value": 1},
            mutation=True,
        )
    )
    assert journal.begin("request-handler-0006", digest) == (False, None)
    invocations = 0

    def forbidden_invoker(*_args):
        nonlocal invocations
        invocations += 1
        raise AssertionError("in-doubt handler must not be invoked")

    session = initialized_session(
        init,
        forbidden_invoker,
        journal=journal,
        mutation_recovery=lambda method, params, request_id: (
            True,
            {"revision": 7},
        ),
    )
    recovered = session.handle_frame(frame)

    assert recovered[-1]["result"] == {"revision": 7}
    assert recovered[-1]["recovered"] is True
    assert invocations == 0
    assert journal.recover("request-handler-0006", digest) == {"revision": 7}


def test_in_doubt_protocol_request_recovers_from_managed_data_receipt(
    tmp_path: Path,
) -> None:
    init = PythonHandlerInitialization(
        artifact_sha256="a" * 64,
        effective_app_identity=IDENTITY,
        session_id="session-managed-0001",
        capability_manifest_sha256="c" * 64,
        declared_methods=("put",),
        mutating_methods=("put",),
        limits=PythonHandlerLimits(
            max_frame_bytes=4096,
            max_params_bytes=2048,
            max_result_bytes=1024,
        ),
    )
    managed = ManagedDataService(
        tmp_path.resolve(),
        effective_app_identity=IDENTITY,
        schema=ManagedDataSchema(
            version=1,
            collections=(
                ManagedCollection(
                    "notes",
                    "id",
                    (
                        ManagedField("id", "string", True),
                        ManagedField("title", "string", True),
                    ),
                ),
            ),
        ),
    )
    params = {
        "collection": "notes",
        "record": {"id": "one", "title": "First"},
    }
    request_id = "request-managed-0001"
    committed = managed.execute(
        "put", {**params, "idempotency_key": request_id}
    )
    protocol_request = PythonHandlerRequest(request_id, "put", params, True)
    request_sha256 = python_handler_request_digest(protocol_request)
    journal = PythonHandlerRequestJournal(
        (tmp_path / "journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    assert journal.begin(request_id, request_sha256) == (False, None)

    def forbidden_invoker(*_args):
        raise AssertionError("recovery must not invoke the handler")

    session = initialized_session(
        init,
        forbidden_invoker,
        journal=journal,
        mutation_recovery=managed.recover_mutation,
    )

    recovered = session.handle_frame(
        {
            "type": "request",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "request_id": request_id,
            "method": "put",
            "params": params,
            "mutation": True,
        }
    )

    assert recovered[-1]["result"] == committed
    assert recovered[-1]["recovered"] is True


def test_dangling_journal_symlink_is_rejected(tmp_path: Path) -> None:
    journal_path = (tmp_path / "journal.sqlite3").resolve()
    journal_path.symlink_to(tmp_path / "outside" / "created.sqlite3")
    with pytest.raises(PythonHandlerProtocolError, match="HANDLER-JOURNAL"):
        PythonHandlerRequestJournal(
            journal_path,
            effective_app_identity=IDENTITY,
            session_id="session-handler-0001",
        )
