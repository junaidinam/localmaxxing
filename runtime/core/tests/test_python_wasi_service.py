from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import queue
import threading
import time

import pytest

from localmaxxing_runtime_core.generated_app_backend import PythonHandlerCrashLimiter
from localmaxxing_runtime_core.python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerLimits,
    PythonHandlerProtocolSession,
    PythonHandlerRequest,
    PythonHandlerRequestContext,
    PythonHandlerRequestJournal,
)
from localmaxxing_runtime_core.python_wasi_broker import (
    PythonWasiHandlerAdapter,
    PythonWasiHostBroker,
    PythonWasiHostResult,
    WASI_STATUS_CANCELLED,
)
from localmaxxing_runtime_core.python_wasi_host_abi import (
    PythonWasiHostAbi,
    load_python_wasi_host_abi,
)
from localmaxxing_runtime_core.python_wasi_service import (
    PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
    PYTHON_WASI_TEST_LAUNCH_POLICY,
    PythonWasiNativeCall,
    PythonWasiNativeServiceSession,
    PythonWasiFailureRecorder,
    PythonWasiProcessTransport,
    PythonWasiServiceError,
    PythonWasiServiceLaunchSpec,
    PythonWasiServiceTransport,
    decode_python_wasi_service_call,
    encode_python_wasi_service_call,
    encode_python_wasi_service_result,
)
from localmaxxing_runtime_core.runtime_managed_data import (
    ManagedCollection,
    ManagedDataSchema,
    ManagedDataService,
    ManagedField,
)


CORE_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
ABI_PATH = CORE_ROOT / "resources/python-wasi-host-abi-v1.json"
SOFTWARE_COHORT_PATH = (
    REPOSITORY_ROOT / "engineering/tools/canaries/lmxapp-software-heldout-v2.json"
)
IDENTITY = "runtime-app-" + "e" * 64
CONTROL_GRANTS = (
    "cancellation.check.v1",
    "request.read.v1",
    "result.write.v1",
    "shutdown.request.v1",
)


def abi() -> PythonWasiHostAbi:
    return load_python_wasi_host_abi(ABI_PATH)


def initialization(
    *,
    timeout_seconds: int = 2,
    declared_methods: tuple[str, ...] = ("echo.read",),
    mutating_methods: tuple[str, ...] = (),
    effective_app_identity: str = IDENTITY,
    session_id: str = "session-wasi-native-0001",
) -> PythonHandlerInitialization:
    return PythonHandlerInitialization(
        artifact_sha256="a" * 64,
        effective_app_identity=effective_app_identity,
        session_id=session_id,
        capability_manifest_sha256="c" * 64,
        declared_methods=declared_methods,
        mutating_methods=mutating_methods,
        limits=PythonHandlerLimits(
            max_frame_bytes=65_536,
            max_params_bytes=32_768,
            max_result_bytes=32_768,
            ready_timeout_seconds=timeout_seconds,
            request_timeout_seconds=timeout_seconds,
            shutdown_grace_seconds=1,
            terminate_grace_seconds=1,
        ),
    )


def operation_index(contract: PythonWasiHostAbi, name: str) -> int:
    return next(
        index
        for index, operation in enumerate(contract.operations)
        if operation.function_name == name
    )


def native_call(
    contract: PythonWasiHostAbi,
    name: str,
    value: object,
) -> PythonWasiNativeCall:
    return PythonWasiNativeCall(
        operation_index(contract, name),
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode(),
        contract.maximum_response_bytes,
    )


class FakeTransport:
    def __init__(self, calls: list[PythonWasiNativeCall]) -> None:
        self.calls = deque(calls)
        self.results: list[tuple[int, PythonWasiHostResult]] = []
        self.ready_count = 0
        self.close_count = 0
        self.stderr_tail = b""
        self.exit_code: int | None = None

    def confirm_ready(self, timeout_seconds: float) -> None:
        assert timeout_seconds > 0
        self.ready_count += 1

    def receive_call(self, timeout_seconds: float) -> PythonWasiNativeCall:
        assert timeout_seconds > 0
        if not self.calls:
            raise PythonWasiServiceError("python_wasi_service_eof")
        return self.calls.popleft()

    def send_result(
        self,
        operation_index: int,
        result: PythonWasiHostResult,
    ) -> None:
        self.results.append((operation_index, result))

    def close(
        self,
        shutdown_grace_seconds: float,
        terminate_grace_seconds: float,
    ) -> None:
        assert shutdown_grace_seconds >= 0
        assert terminate_grace_seconds >= 0
        self.close_count += 1
        self.exit_code = 0


class BlockingTransport(FakeTransport):
    def __init__(self) -> None:
        super().__init__([])
        self.pending: queue.Queue[PythonWasiNativeCall] = queue.Queue()
        self.receive_entered = threading.Event()

    def receive_call(self, timeout_seconds: float) -> PythonWasiNativeCall:
        self.receive_entered.set()
        try:
            return self.pending.get(timeout=timeout_seconds)
        except queue.Empty as exc:
            raise PythonWasiServiceError("python_wasi_service_timeout") from exc


class TimeoutTransport(FakeTransport):
    def receive_call(self, timeout_seconds: float) -> PythonWasiNativeCall:
        assert timeout_seconds > 0
        raise PythonWasiServiceError("python_wasi_service_timeout")


@dataclass(frozen=True)
class RestartDecision:
    restart_allowed: bool


class FailureRecorder:
    def __init__(self) -> None:
        self.observations = 0

    def record_crash(
        self,
        *,
        exit_code: int,
        stderr_tail: bytes = b"",
    ) -> RestartDecision:
        assert isinstance(exit_code, int)
        assert isinstance(stderr_tail, bytes)
        self.observations += 1
        return RestartDecision(self.observations <= 2)


def request_frame(
    request_id: str,
    value: int,
    *,
    method: str = "echo.read",
    mutation: bool = False,
    params: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "type": "request",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": request_id,
        "method": method,
        "params": {"value": value} if params is None else params,
        "mutation": mutation,
    }


def protocol_session(
    tmp_path: Path,
    transport: PythonWasiServiceTransport,
    *,
    failure_recorder: PythonWasiFailureRecorder | None = None,
    init: PythonHandlerInitialization | None = None,
) -> tuple[
    PythonHandlerProtocolSession,
    PythonWasiNativeServiceSession,
    PythonHandlerRequestJournal,
]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    init = init or initialization()
    contract = abi()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    native = PythonWasiNativeServiceSession(
        abi=contract,
        initialization=init,
        transport=transport,
        failure_recorder=failure_recorder,
    )
    adapter = PythonWasiHandlerAdapter(
        abi=contract,
        initialization=init,
        journal=journal,
        grants=CONTROL_GRANTS,
        runner=native,
    )
    session = PythonHandlerProtocolSession(init, invoker=adapter, journal=journal)
    assert session.handle_frame(init.to_frame())[0]["type"] == "ready"
    return session, native, journal


def test_binary_callback_frames_are_closed_and_echo_operation_identity() -> None:
    call = PythonWasiNativeCall(7, b"{}", 65_536)
    assert decode_python_wasi_service_call(
        encode_python_wasi_service_call(call)
    ) == call
    with pytest.raises(PythonWasiServiceError, match="call_invalid"):
        decode_python_wasi_service_call(
            encode_python_wasi_service_call(call) + b"trailing"
        )
    encoded = encode_python_wasi_service_result(
        7,
        PythonWasiHostResult(2, b"{}"),
    )
    assert encoded[:4] == bytes([1, 3, 0, 7])
    with pytest.raises(PythonWasiServiceError, match="result_invalid"):
        encode_python_wasi_service_result(7, PythonWasiHostResult(1, b"{}"))


def test_launch_spec_binds_absolute_regular_files_and_exact_digests(
    tmp_path: Path,
) -> None:
    executable = tmp_path / "service"
    executable.write_bytes(b"native-service")
    executable.chmod(0o700)
    python_wasm = tmp_path / "python.wasm"
    python_wasm.write_bytes(b"\0asm")
    executable_digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    wasm_digest = hashlib.sha256(python_wasm.read_bytes()).hexdigest()

    spec = PythonWasiServiceLaunchSpec(
        executable=executable.resolve(),
        python_wasm=python_wasm.resolve(),
        executable_sha256=executable_digest,
        python_wasm_sha256=wasm_digest,
        instruction_limit=10,
        guest_arguments=("python.wasm", "-S", "-c", "pass"),
        cwd=tmp_path.resolve(),
        launch_policy=PYTHON_WASI_TEST_LAUNCH_POLICY,
    )

    assert spec.popen_kwargs()["shell"] is False
    assert spec.popen_kwargs()["env"] == {}
    assert tuple(spec.popen_kwargs()["args"]) == spec.argv

    runtime_spec = PythonWasiServiceLaunchSpec(
        executable=executable.resolve(),
        python_wasm=python_wasm.resolve(),
        executable_sha256=executable_digest,
        python_wasm_sha256=wasm_digest,
        instruction_limit=10,
        guest_arguments=("python.wasm", "-S", "-c", "pass"),
        cwd=tmp_path.resolve(),
        launch_policy=PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
    )
    assert runtime_spec.launch_argv == runtime_spec.argv
    with pytest.raises(PythonWasiServiceError, match="digest_mismatch"):
        PythonWasiServiceLaunchSpec(
            executable=executable.resolve(),
            python_wasm=python_wasm.resolve(),
            executable_sha256="0" * 64,
            python_wasm_sha256=wasm_digest,
            instruction_limit=10,
            guest_arguments=("python.wasm",),
            cwd=tmp_path.resolve(),
            launch_policy=PYTHON_WASI_TEST_LAUNCH_POLICY,
        )


def test_persistent_service_composes_two_requests_with_one_ready_session(
    tmp_path: Path,
) -> None:
    contract = abi()
    calls = []
    for value in (1, 2):
        calls.extend(
            (
                native_call(contract, "request_read", {}),
                native_call(
                    contract,
                    "result_write",
                    {"result": {"value": value}},
                ),
                native_call(contract, "shutdown_request", {}),
            )
        )
    transport = FakeTransport(calls)
    session, native, _journal = protocol_session(tmp_path, transport)

    first = session.handle_frame(request_frame("request-native-wasi-0001", 1))
    second = session.handle_frame(request_frame("request-native-wasi-0002", 2))

    assert first[-1]["result"] == {"value": 1}
    assert second[-1]["result"] == {"value": 2}
    assert native.request_count == 2
    assert transport.ready_count == 1
    assert transport.close_count == 0
    assert len(transport.results) == 6
    native.close()
    assert transport.close_count == 1


def test_protocol_cancellation_reaches_native_callback_and_allows_shutdown(
    tmp_path: Path,
) -> None:
    contract = abi()
    transport = BlockingTransport()
    session, native, _journal = protocol_session(tmp_path, transport)
    outcome: list[tuple[dict[str, object], ...]] = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            session.handle_frame(request_frame("request-native-cancel-0001", 1))
        )
    )
    worker.start()
    assert transport.receive_entered.wait(1)
    cancelled = session.handle_frame(
        {
            "type": "cancel",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "request_id": "request-native-cancel-0001",
        }
    )
    transport.pending.put(native_call(contract, "cancellation_check", {}))
    transport.pending.put(native_call(contract, "shutdown_request", {}))
    worker.join(timeout=2)

    assert not worker.is_alive()
    assert cancelled[0]["type"] == "cancelled"
    assert outcome[0][0]["code"] == "LMXAPP-E-HANDLER-CANCELLED"
    assert transport.results[0][1].status == WASI_STATUS_CANCELLED
    assert transport.results[1][1].ok
    assert native.request_count == 1


def test_invalid_native_operation_closes_service_and_records_failure(
    tmp_path: Path,
) -> None:
    recorder = FailureRecorder()
    transport = FakeTransport([PythonWasiNativeCall(12, b"{}", 65_536)])
    session, native, _journal = protocol_session(
        tmp_path,
        transport,
        failure_recorder=recorder,
    )

    outcome = session.handle_frame(request_frame("request-native-bad-0001", 1))

    assert outcome[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
    assert native.failed is True
    assert transport.close_count == 1
    assert recorder.observations == 1
    assert native.last_restart_decision == RestartDecision(True)


def test_native_transport_timeout_terminates_the_service(
    tmp_path: Path,
) -> None:
    recorder = FailureRecorder()
    transport = TimeoutTransport([])
    session, native, _journal = protocol_session(
        tmp_path,
        transport,
        failure_recorder=recorder,
    )

    outcome = session.handle_frame(request_frame("request-native-timeout-0001", 1))

    assert outcome[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
    assert native.failed
    assert native.last_failure_code == "python_wasi_service_timeout"
    assert transport.close_count == 1
    assert recorder.observations == 1


def test_closed_native_service_rejects_a_stale_request(
    tmp_path: Path,
) -> None:
    contract = abi()
    transport = FakeTransport(
        [
            native_call(contract, "request_read", {}),
            native_call(contract, "result_write", {"result": {"value": 1}}),
            native_call(contract, "shutdown_request", {}),
        ]
    )
    session, native, _journal = protocol_session(tmp_path, transport)
    assert session.handle_frame(request_frame("request-native-live-0001", 1))[
        -1
    ]["type"] == "result"
    native.close()

    stale = session.handle_frame(request_frame("request-native-stale-0001", 2))

    assert stale[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
    assert transport.close_count == 1


def test_repeated_same_service_failures_can_be_capped_by_shared_recorder(
    tmp_path: Path,
) -> None:
    recorder = FailureRecorder()
    decisions = []
    for index in range(3):
        transport = FakeTransport([PythonWasiNativeCall(12, b"{}", 65_536)])
        session, native, _journal = protocol_session(
            tmp_path / str(index),
            transport,
            failure_recorder=recorder,
        )
        outcome = session.handle_frame(
            request_frame(f"request-native-fail-000{index + 1}", index)
        )
        assert outcome[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
        decisions.append(native.last_restart_decision)

    assert decisions == [RestartDecision(True), RestartDecision(True), RestartDecision(False)]


def test_cancelled_direct_broker_does_not_require_a_result_before_shutdown(
    tmp_path: Path,
) -> None:
    init = initialization()
    contract = abi()
    cancellation = threading.Event()
    cancellation.set()
    request = PythonHandlerRequest(
        "request-native-direct-cancel",
        "echo.read",
        {},
        False,
    )
    journal = PythonHandlerRequestJournal(
        (tmp_path / "direct-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    context = PythonHandlerRequestContext(
        request,
        cancellation=cancellation,
        emit_progress=lambda _value: None,
    )
    broker = PythonWasiHostBroker(
        abi=contract,
        initialization=init,
        request=request,
        context=context,
        journal=journal,
        grants=CONTROL_GRANTS,
    )
    transport = FakeTransport(
        (
            native_call(contract, "cancellation_check", {}),
            native_call(contract, "shutdown_request", {}),
        )
    )
    native = PythonWasiNativeServiceSession(
        abi=contract,
        initialization=init,
        transport=transport,
    )

    native(broker)

    assert transport.results[0][1].status == WASI_STATUS_CANCELLED
    assert transport.results[1][1].ok
    assert broker.closed


REAL_SERVICE = os.environ.get("LOCALMAXXING_WASI_BROKER_SERVICE")
REAL_WASM = os.environ.get("LOCALMAXXING_WASI_PYTHON_WASM")


def real_launch_spec(
    tmp_path: Path,
    guest: str,
    *,
    instruction_limit: int = 1_000_000_000,
) -> PythonWasiServiceLaunchSpec:
    assert REAL_SERVICE is not None
    assert REAL_WASM is not None
    service_path = Path(REAL_SERVICE).resolve(strict=True)
    wasm_path = Path(REAL_WASM).resolve(strict=True)
    return PythonWasiServiceLaunchSpec(
        executable=service_path,
        python_wasm=wasm_path,
        executable_sha256=hashlib.sha256(service_path.read_bytes()).hexdigest(),
        python_wasm_sha256=hashlib.sha256(wasm_path.read_bytes()).hexdigest(),
        instruction_limit=instruction_limit,
        guest_arguments=("python.wasm", "-S", "-c", guest),
        cwd=tmp_path.resolve(),
        launch_policy=PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
    )


QUOTE_HANDLER_SOURCE = """
import decimal
import json

CENT = decimal.Decimal("0.01")

def money(value):
    return "$" + format(value.quantize(CENT, rounding=decimal.ROUND_HALF_UP), ",.2f")

def handle(request):
    params = request["params"]
    names = (
        "base_fee", "route_miles", "per_mile_charge", "stops",
        "per_stop_charge", "wait_minutes", "wait_minute_charge",
        "discount_percent",
    )
    values = {name: decimal.Decimal(str(params[name])) for name in names}
    errors = {
        "base_fee": "Base fee cannot be negative.",
        "route_miles": "Route miles cannot be negative.",
        "per_mile_charge": "Per-mile charge cannot be negative.",
        "stops": "Stops cannot be negative.",
        "per_stop_charge": "Per-stop charge cannot be negative.",
        "wait_minutes": "Wait minutes cannot be negative.",
        "wait_minute_charge": "Wait-minute charge cannot be negative.",
        "discount_percent": "Discount percent cannot be negative.",
    }
    for name in names:
        if values[name] < 0:
            return {"observations": {name.replace("_", "-") + "-error": errors[name]}}
    subtotal = (
        values["base_fee"]
        + values["route_miles"] * values["per_mile_charge"]
        + values["stops"] * values["per_stop_charge"]
        + values["wait_minutes"] * values["wait_minute_charge"]
    )
    discount = subtotal * values["discount_percent"] / decimal.Decimal("100")
    return {
        "observations": {
            "quote-subtotal": money(subtotal),
            "quote-discount": money(discount),
            "quote-total": money(subtotal - discount),
        }
    }
"""


TRACKER_HANDLER_SOURCE = """
import datetime
import json

def host_call(function, value):
    request = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return json.loads(function(request))

def handle(request):
    params = request["params"]
    action = params["action"]
    if action == "save":
        record = dict(params["record"])
        datetime.date.fromisoformat(record["service_date"])
        if record["meter_reading"] < 0 or record["cost"] < 0:
            raise ValueError("maintenance numeric value cannot be negative")
        host_call(host.migrations_apply, {"version": 1})
        mutation = host_call(
            host.records_mutate,
            {
                "operation": "put",
                "payload": {"collection": "maintenance_record", "record": record},
            },
        )
        record_id = record["id"]
    elif action == "read":
        mutation = None
        record_id = params["record_id"]
    else:
        raise ValueError("unknown maintenance action")
    stored = host_call(
        host.records_read,
        {
            "operation": "get",
            "payload": {"collection": "maintenance_record", "key": record_id},
        },
    )
    record = stored["record"]
    observations = {
        "record-count": "1 record",
        "maintenance-notes": record["notes"],
        "maintenance-table": "{} | {} | {} | {} | ${:.2f} | {}".format(
            record["asset"],
            record["service_type"],
            record["service_date"],
            record["meter_reading"],
            record["cost"],
            record["status"].title(),
        ),
    }
    return {"observations": observations, "mutation": mutation, "revision": stored["revision"]}
"""


CSV_HANDLER_SOURCE = """
import base64
import csv
import datetime
import decimal
import io
import json

CENT = decimal.Decimal("0.01")
REQUIRED = ("invoice_id", "supplier", "invoice_date", "due_date", "amount", "status")

def host_call(function, value):
    request = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return json.loads(function(request))

def selected_bytes(grant_id):
    offset = 0
    chunks = []
    while True:
        reply = host_call(
            host.selected_file_read,
            {"grant_id": grant_id, "offset": offset, "length": 32768},
        )
        chunk = base64.b64decode(reply["data_base64"])
        chunks.append(chunk)
        offset += len(chunk)
        if reply["eof"]:
            return b"".join(chunks)

def handle(request):
    params = request["params"]
    text = selected_bytes(params["grant_id"]).decode("utf-8")
    reader = csv.DictReader(io.StringIO(text))
    fields = tuple(reader.fieldnames or ())
    for required in REQUIRED:
        if required not in fields:
            return {"observations": {"csv-error": "Missing required column: " + required}}
    rows = list(reader)
    total = sum((decimal.Decimal(row["amount"]) for row in rows), decimal.Decimal("0"))
    as_of = datetime.date.fromisoformat(params["as_of"])
    overdue = [
        row for row in rows
        if row["status"].lower() == "unpaid"
        and datetime.date.fromisoformat(row["due_date"]) < as_of
    ]
    month = (
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December",
    )[as_of.month - 1]
    invoice_word = "invoice" if len(rows) == 1 else "invoices"
    return {
        "observations": {
            "invoice-count": "{} {}".format(len(rows), invoice_word),
            "total-spend": "$" + format(total.quantize(CENT, rounding=decimal.ROUND_HALF_UP), ",.2f"),
            "overdue-count": "{} overdue unpaid".format(len(overdue)),
            "risk-summary": "{} of {} invoices are overdue and unpaid as of {} {}, {}.".format(
                len(overdue), len(rows), month, as_of.day, as_of.year
            ),
        }
    }
"""


def generated_guest(handler_source: str, request_count: int) -> str:
    return (
        "import _localmaxxing_host as h,json\n"
        "scope={'__builtins__':h.generated_builtins(),'host':h}\n"
        f"exec({handler_source!r},scope)\n"
        f"for _request_index in range({request_count}):\n"
        " request=json.loads(h.request_read(b'{}'))\n"
        " result=scope['handle'](request)\n"
        " h.result_write(json.dumps({'result':result},sort_keys=True,"
        "separators=(',',':')).encode())\n"
        " h.shutdown_request(b'{}')"
    )


def frozen_case(family: str) -> dict[str, object]:
    cohort = json.loads(SOFTWARE_COHORT_PATH.read_text(encoding="utf-8"))
    matches = [item for item in cohort["cases"] if item["family"] == family]
    assert len(matches) == 1
    return matches[0]


def frozen_fixture(case: dict[str, object], fixture_id: str) -> dict[str, object]:
    fixtures = case["fixtures"]
    assert isinstance(fixtures, list)
    matches = [item for item in fixtures if item["fixture_id"] == fixture_id]
    assert len(matches) == 1
    return matches[0]


def assert_frozen_observations(
    case: dict[str, object],
    scenario_id: str,
    result: dict[str, object],
) -> None:
    scenarios = case["acceptance_scenario_observations"]
    assert isinstance(scenarios, list)
    matches = [item for item in scenarios if item["scenario_id"] == scenario_id]
    assert len(matches) == 1
    expected: dict[str, object] = {}
    for observation in matches[0]["observations"]:
        selector = observation["selector"]
        marker = 'data-omx="'
        assert marker in selector
        expected[selector.split(marker, 1)[1].split('"', 1)[0]] = observation[
            "expected"
        ]
    observed = result["observations"]
    assert isinstance(observed, dict)
    assert {key: observed[key] for key in expected} == expected


def real_family_session(
    tmp_path: Path,
    *,
    handler_source: str,
    request_count: int,
    init: PythonHandlerInitialization,
    grants: tuple[str, ...],
    managed_data: ManagedDataService | None = None,
    migration_applier=None,
    selected_file_reader=None,
) -> tuple[
    PythonHandlerProtocolSession,
    PythonWasiNativeServiceSession,
    PythonWasiProcessTransport,
]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    transport = PythonWasiProcessTransport(
        real_launch_spec(
            tmp_path,
            generated_guest(handler_source, request_count),
            instruction_limit=2_000_000_000,
        )
    )
    contract = abi()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "handler-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    native = PythonWasiNativeServiceSession(
        abi=contract,
        initialization=init,
        transport=transport,
    )
    adapter = PythonWasiHandlerAdapter(
        abi=contract,
        initialization=init,
        journal=journal,
        grants=grants,
        runner=native,
        managed_data=managed_data,
        migration_applier=migration_applier,
        selected_file_reader=selected_file_reader,
    )
    session = PythonHandlerProtocolSession(init, invoker=adapter, journal=journal)
    assert session.handle_frame(init.to_frame())[0]["type"] == "ready"
    return session, native, transport


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_callbacks_run_two_requests_in_one_native_process(
    tmp_path: Path,
) -> None:
    guest = (
        "import _localmaxxing_host as h,json\n"
        "for _ in range(2):\n"
        " r=json.loads(h.request_read(b'{}'))\n"
        " value={'method':r['method'],'params':r['params'],"
        "'request_id':r['request_id']}\n"
        " h.result_write(json.dumps({'result':value},sort_keys=True,"
        "separators=(',',':')).encode())\n"
        " h.shutdown_request(b'{}')"
    )
    transport = PythonWasiProcessTransport(real_launch_spec(tmp_path, guest))
    process_id = transport.process.pid
    session, native, _journal = protocol_session(
        tmp_path,
        transport,
        init=initialization(timeout_seconds=10),
    )

    first = session.handle_frame(request_frame("request-real-wasi-0001", 41))
    assert not native.failed, (native.last_failure_code, transport.stderr_tail)
    second = session.handle_frame(request_frame("request-real-wasi-0002", 42))
    native.close()

    assert first[-1].get("result") == {
        "method": "echo.read",
        "params": {"value": 41},
        "request_id": "request-real-wasi-0001",
    }, first
    assert second[-1].get("result") == {
        "method": "echo.read",
        "params": {"value": 42},
        "request_id": "request-real-wasi-0002",
    }, second
    assert native.request_count == 2
    assert transport.process.pid == process_id
    assert transport.exit_code == 0
    assert transport.stderr_tail == b""


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_three_frozen_families_use_generated_import_gate_and_independent_expectations(
    tmp_path: Path,
) -> None:
    started = time.monotonic()
    native_process_ids: list[int] = []

    quote_case = frozen_case("rule_heavy_form_calculator")
    quote_fixture = frozen_fixture(quote_case, "courier-standard-route")
    quote_params = json.loads(quote_fixture["content"])
    quote_init = initialization(
        timeout_seconds=10,
        declared_methods=("quote.calculate",),
        effective_app_identity="runtime-app-" + "1" * 64,
        session_id="session-wasi-family-quote-0001",
    )
    quote_session, quote_native, quote_transport = real_family_session(
        tmp_path / "quote",
        handler_source=QUOTE_HANDLER_SOURCE,
        request_count=2,
        init=quote_init,
        grants=CONTROL_GRANTS,
    )
    native_process_ids.append(quote_transport.process.pid)
    quote_result = quote_session.handle_frame(
        request_frame(
            "request-family-quote-standard-0001",
            0,
            method="quote.calculate",
            params=quote_params,
        )
    )[-1]["result"]
    negative_params = dict(quote_params)
    negative_params["route_miles"] = -1
    negative_result = quote_session.handle_frame(
        request_frame(
            "request-family-quote-negative-0001",
            0,
            method="quote.calculate",
            params=negative_params,
        )
    )[-1]["result"]
    quote_native.close()

    assert_frozen_observations(
        quote_case,
        "courier-standard-calculation",
        quote_result,
    )
    assert_frozen_observations(
        quote_case,
        "courier-negative-distance",
        negative_result,
    )
    assert quote_transport.exit_code == 0
    assert quote_transport.stderr_tail == b""

    tracker_case = frozen_case("persistent_record_tracker")
    tracker_fixture = frozen_fixture(tracker_case, "equipment-mower-service")
    tracker_record = json.loads(tracker_fixture["content"])
    tracker_record["id"] = "maintenance-record-0001"
    tracker_data_root = tmp_path / "tracker-data"
    tracker_data_root.mkdir()
    tracker_identity = "runtime-app-" + "2" * 64
    tracker_schema = ManagedDataSchema(
        1,
        (
            ManagedCollection(
                "maintenance_record",
                "id",
                (
                    ManagedField("id", "string", True),
                    ManagedField("asset", "string", True),
                    ManagedField("service_type", "string", True),
                    ManagedField("service_date", "string", True),
                    ManagedField("meter_reading", "number", True),
                    ManagedField("cost", "number", True),
                    ManagedField("status", "string", True),
                    ManagedField("notes", "string", True),
                ),
            ),
        ),
    )
    tracker_data = ManagedDataService(
        tracker_data_root.resolve(),
        effective_app_identity=tracker_identity,
        schema=tracker_schema,
    )
    applied_migrations: list[int] = []

    def apply_migration(version: int) -> dict[str, object]:
        applied_migrations.append(version)
        return {"applied": True, "version": version}

    tracker_grants = (
        *CONTROL_GRANTS,
        "migrations.apply.v1",
        "records.mutate.v1",
        "records.read.v1",
    )
    tracker_save_init = initialization(
        timeout_seconds=10,
        declared_methods=("maintenance.validate",),
        mutating_methods=("maintenance.validate",),
        effective_app_identity=tracker_identity,
        session_id="session-wasi-family-tracker-save-0001",
    )
    tracker_save_session, tracker_save_native, tracker_save_transport = (
        real_family_session(
            tmp_path / "tracker-save",
            handler_source=TRACKER_HANDLER_SOURCE,
            request_count=1,
            init=tracker_save_init,
            grants=tracker_grants,
            managed_data=tracker_data,
            migration_applier=apply_migration,
        )
    )
    native_process_ids.append(tracker_save_transport.process.pid)
    tracker_save_result = tracker_save_session.handle_frame(
        request_frame(
            "request-family-tracker-save-0001",
            0,
            method="maintenance.validate",
            mutation=True,
            params={"action": "save", "record": tracker_record},
        )
    )[-1]["result"]
    tracker_save_native.close()

    reopened_tracker_data = ManagedDataService(
        tracker_data_root.resolve(),
        effective_app_identity=tracker_identity,
        schema=tracker_schema,
    )
    tracker_read_init = initialization(
        timeout_seconds=10,
        declared_methods=("maintenance.validate",),
        mutating_methods=("maintenance.validate",),
        effective_app_identity=tracker_identity,
        session_id="session-wasi-family-tracker-reopen-0001",
    )
    tracker_read_session, tracker_read_native, tracker_read_transport = (
        real_family_session(
            tmp_path / "tracker-reopen",
            handler_source=TRACKER_HANDLER_SOURCE,
            request_count=1,
            init=tracker_read_init,
            grants=tracker_grants,
            managed_data=reopened_tracker_data,
            migration_applier=apply_migration,
        )
    )
    native_process_ids.append(tracker_read_transport.process.pid)
    tracker_read_result = tracker_read_session.handle_frame(
        request_frame(
            "request-family-tracker-reopen-0001",
            0,
            method="maintenance.validate",
            mutation=True,
            params={"action": "read", "record_id": tracker_record["id"]},
        )
    )[-1]["result"]
    tracker_read_native.close()

    assert_frozen_observations(
        tracker_case,
        "maintenance-create-and-filter",
        tracker_save_result,
    )
    assert_frozen_observations(
        tracker_case,
        "maintenance-reopen-and-edit",
        tracker_read_result,
    )
    assert applied_migrations == [1]
    assert tracker_save_result["mutation"] == {
        "key": tracker_record["id"],
        "revision": 1,
    }
    assert tracker_read_result["revision"] == 1
    assert tracker_save_transport.exit_code == 0
    assert tracker_read_transport.exit_code == 0
    assert tracker_save_transport.stderr_tail == b""
    assert tracker_read_transport.stderr_tail == b""
    assert tracker_save_transport.process.pid != tracker_read_transport.process.pid

    csv_case = frozen_case("csv_backed_dashboard")
    valid_csv = frozen_fixture(csv_case, "supplier-invoices-valid")["content"].encode()
    invalid_csv = frozen_fixture(
        csv_case,
        "supplier-invoices-missing-due-date",
    )["content"].encode()
    selected_files = {
        "grant-valid-0001": valid_csv,
        "grant-invalid-0001": invalid_csv,
    }

    def selected_file_reader(grant_id: str, offset: int, length: int) -> bytes:
        content = selected_files[grant_id]
        return content[offset : offset + length]

    csv_identity = "runtime-app-" + "3" * 64
    csv_grants = (*CONTROL_GRANTS, "selected-file-read.read.v1")
    csv_init = initialization(
        timeout_seconds=10,
        declared_methods=("supplier.parse-and-summarize",),
        effective_app_identity=csv_identity,
        session_id="session-wasi-family-csv-0001",
    )
    csv_session, csv_native, csv_transport = real_family_session(
        tmp_path / "csv",
        handler_source=CSV_HANDLER_SOURCE,
        request_count=2,
        init=csv_init,
        grants=csv_grants,
        selected_file_reader=selected_file_reader,
    )
    native_process_ids.append(csv_transport.process.pid)
    csv_result = csv_session.handle_frame(
        request_frame(
            "request-family-csv-valid-0001",
            0,
            method="supplier.parse-and-summarize",
            params={"grant_id": "grant-valid-0001", "as_of": "2026-07-10"},
        )
    )[-1]["result"]
    invalid_csv_result = csv_session.handle_frame(
        request_frame(
            "request-family-csv-invalid-0001",
            0,
            method="supplier.parse-and-summarize",
            params={"grant_id": "grant-invalid-0001", "as_of": "2026-07-10"},
        )
    )[-1]["result"]
    csv_native.close()

    csv_reopen_init = initialization(
        timeout_seconds=10,
        declared_methods=("supplier.parse-and-summarize",),
        effective_app_identity=csv_identity,
        session_id="session-wasi-family-csv-reopen-0001",
    )
    csv_reopen_session, csv_reopen_native, csv_reopen_transport = (
        real_family_session(
            tmp_path / "csv-reopen",
            handler_source=CSV_HANDLER_SOURCE,
            request_count=1,
            init=csv_reopen_init,
            grants=csv_grants,
            selected_file_reader=selected_file_reader,
        )
    )
    native_process_ids.append(csv_reopen_transport.process.pid)
    csv_reopen_result = csv_reopen_session.handle_frame(
        request_frame(
            "request-family-csv-reopen-0001",
            0,
            method="supplier.parse-and-summarize",
            params={"grant_id": "grant-valid-0001", "as_of": "2026-07-10"},
        )
    )[-1]["result"]
    csv_reopen_native.close()

    assert_frozen_observations(csv_case, "supplier-import-and-filter", csv_result)
    assert_frozen_observations(
        csv_case,
        "supplier-invalid-columns",
        invalid_csv_result,
    )
    assert_frozen_observations(
        csv_case,
        "supplier-reopen-and-reimport",
        csv_reopen_result,
    )
    assert csv_result == csv_reopen_result
    assert csv_transport.exit_code == 0
    assert csv_reopen_transport.exit_code == 0
    assert csv_transport.stderr_tail == b""
    assert csv_reopen_transport.stderr_tail == b""
    assert csv_transport.process.pid != csv_reopen_transport.process.pid

    assert len(native_process_ids) == len(set(native_process_ids)) == 5
    assert Path(REAL_SERVICE).stat().st_size < 1024 * 1024
    assert Path(REAL_WASM).stat().st_size < 16 * 1024 * 1024
    assert time.monotonic() - started < 60


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_persistent_burn_in_enforces_log_and_output_limits(
    tmp_path: Path,
) -> None:
    guest = (
        "import _localmaxxing_host as h,json\n"
        "for _ in range(102):\n"
        " r=json.loads(h.request_read(b'{}'))\n"
        " mode=r['params'].get('mode','normal')\n"
        " if mode=='log-quota':\n"
        "  accepted=0; denied=False\n"
        "  payload=json.dumps({'message':'x'*65500},"
        "separators=(',',':')).encode()\n"
        "  for _ in range(5):\n"
        "   try: h.log_emit(payload)\n"
        "   except BufferError: denied=True\n"
        "   else: accepted+=1\n"
        "  value={'accepted':accepted,'denied':denied}\n"
        " elif mode=='oversize-result':\n"
        "  try: h.result_write(json.dumps({'result':'x'*40000},"
        "separators=(',',':')).encode())\n"
        "  except BufferError: value={'oversize_denied':True}\n"
        "  else: raise RuntimeError('oversize result unexpectedly accepted')\n"
        " else:\n"
        "  h.log_emit(b'{\"message\":\"burn\"}')\n"
        "  value={'value':r['params']['value']}\n"
        " h.result_write(json.dumps({'result':value},sort_keys=True,"
        "separators=(',',':')).encode())\n"
        " h.shutdown_request(b'{}')"
    )
    init = initialization(
        timeout_seconds=10,
        declared_methods=("echo.write",),
        mutating_methods=("echo.write",),
    )
    contract = abi()
    journal = PythonHandlerRequestJournal(
        (tmp_path / "burn-journal.sqlite3").resolve(),
        effective_app_identity=init.effective_app_identity,
        session_id=init.session_id,
    )
    transport = PythonWasiProcessTransport(
        real_launch_spec(tmp_path, guest, instruction_limit=2_000_000_000)
    )
    process_id = transport.process.pid
    logs: list[str] = []
    native = PythonWasiNativeServiceSession(
        abi=contract,
        initialization=init,
        transport=transport,
    )
    adapter = PythonWasiHandlerAdapter(
        abi=contract,
        initialization=init,
        journal=journal,
        grants=(*CONTROL_GRANTS, "log.emit.v1"),
        runner=native,
        log_sink=logs.append,
    )
    session = PythonHandlerProtocolSession(init, invoker=adapter, journal=journal)
    assert session.handle_frame(init.to_frame())[0]["type"] == "ready"
    started = time.monotonic()

    for index in range(100):
        outcome = session.handle_frame(
            request_frame(
                f"request-real-burn-{index:04d}",
                index,
                method="echo.write",
                mutation=True,
            )
        )
        assert outcome[-1]["result"] == {"value": index}
    oversized = session.handle_frame(
        request_frame(
            "request-real-burn-output",
            100,
            method="echo.write",
            mutation=True,
            params={"mode": "oversize-result", "value": 100},
        )
    )
    log_quota = session.handle_frame(
        request_frame(
            "request-real-burn-logs",
            101,
            method="echo.write",
            mutation=True,
            params={"mode": "log-quota", "value": 101},
        )
    )
    elapsed = time.monotonic() - started
    native.close()

    assert oversized[-1]["result"] == {"oversize_denied": True}
    assert log_quota[-1]["result"] == {"accepted": 4, "denied": True}
    assert len(logs) == 104
    assert logs[:100] == ["burn"] * 100
    assert native.request_count == 102
    assert elapsed < 30
    assert transport.process.pid == process_id
    assert transport.exit_code == 0
    assert transport.stderr_tail == b""


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_cancellation_reaches_guest_and_shutdown_exits_cleanly(
    tmp_path: Path,
) -> None:
    guest = (
        "import _localmaxxing_host as h\n"
        "while True:\n"
        " try: h.cancellation_check(b'{}')\n"
        " except RuntimeError:\n"
        "  h.shutdown_request(b'{}')\n"
        "  break"
    )
    transport = PythonWasiProcessTransport(real_launch_spec(tmp_path, guest))
    session, native, _journal = protocol_session(
        tmp_path,
        transport,
        init=initialization(timeout_seconds=10),
    )
    outcome: list[tuple[dict[str, object], ...]] = []
    worker = threading.Thread(
        target=lambda: outcome.append(
            session.handle_frame(request_frame("request-real-cancel-0001", 1))
        )
    )
    worker.start()
    deadline = time.monotonic() + 5
    cancelled: tuple[dict[str, object], ...] | None = None
    while time.monotonic() < deadline:
        candidate = session.handle_frame(
            {
                "type": "cancel",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": "request-real-cancel-0001",
            }
        )
        if candidate[0]["type"] == "cancelled":
            cancelled = candidate
            break
        time.sleep(0.005)
    worker.join(timeout=10)
    native.close()

    assert cancelled is not None
    assert not worker.is_alive()
    assert outcome[0][0]["code"] == "LMXAPP-E-HANDLER-CANCELLED"
    assert native.request_count == 1
    assert transport.exit_code == 0
    assert transport.stderr_tail == b""


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_wall_timeout_terminates_without_an_orphan(
    tmp_path: Path,
) -> None:
    transport = PythonWasiProcessTransport(
        real_launch_spec(
            tmp_path,
            "while True: pass",
            instruction_limit=2_147_000_000,
        )
    )
    session, native, _journal = protocol_session(
        tmp_path,
        transport,
        init=initialization(timeout_seconds=1),
    )

    outcome = session.handle_frame(request_frame("request-real-timeout-0001", 1))

    assert outcome[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
    assert native.failed
    assert native.last_failure_code == "python_wasi_service_timeout"
    assert transport.process.poll() is not None


@pytest.mark.skipif(
    not REAL_SERVICE or not REAL_WASM,
    reason="real WAMR service artifacts were not selected",
)
def test_real_wamr_repeated_crashes_hit_the_durable_restart_cap(
    tmp_path: Path,
) -> None:
    init = initialization(timeout_seconds=10)
    limiter = PythonHandlerCrashLimiter(
        effective_app_identity=init.effective_app_identity,
        artifact_sha256=init.artifact_sha256,
        session_id=init.session_id,
        maximum_restarts=2,
        ledger_path=(tmp_path / "restart-ledger.json").resolve(),
    )
    decisions = []
    transports: list[PythonWasiProcessTransport] = []
    for index in range(3):
        run_root = tmp_path / str(index)
        run_root.mkdir()
        transport = PythonWasiProcessTransport(
            real_launch_spec(run_root, "raise RuntimeError('bounded crash')")
        )
        transports.append(transport)
        session, native, _journal = protocol_session(
            run_root,
            transport,
            failure_recorder=limiter,
            init=init,
        )
        outcome = session.handle_frame(
            request_frame(f"request-real-crash-000{index + 1}", index)
        )
        assert outcome[0]["code"] == "LMXAPP-E-HANDLER-APPLICATION"
        decisions.append(native.last_restart_decision)

    assert [decision.restart_allowed for decision in decisions] == [
        True,
        True,
        False,
    ]
    assert all(transport.process.poll() is not None for transport in transports)
