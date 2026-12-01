from __future__ import annotations

"""Closed Runtime-owned broker for the LocalMaxxing Python/WASI host ABI.

The broker is deliberately engine-independent. A WAMR embedding supplies only
the fixed imported function name, copied request bytes, and response capacity.
All identity, capability, request, cancellation, data, journal, and lifecycle
state remains in this host object.
"""

from dataclasses import dataclass
import base64
import json
import re
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
from uuid import uuid4

from .python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerProtocolError,
    PythonHandlerRequest,
    PythonHandlerRequestContext,
    PythonHandlerRequestJournal,
    python_handler_request_digest,
)
from .python_wasi_host_abi import PythonWasiHostAbi, PythonWasiHostOperation
from .runtime_managed_data import ManagedDataError


WASI_STATUS_INVALID_REQUEST = -1
WASI_STATUS_CAPABILITY_DENIED = -2
WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL = -3
WASI_STATUS_SESSION_CLOSED = -4
WASI_STATUS_CANCELLED = -5
WASI_STATUS_HOST_ERROR = -6
WASI_STATUS_QUOTA_EXCEEDED = -7
WASI_STATUS_IN_DOUBT = -8

DEFAULT_MAX_HOST_CALLS_PER_REQUEST = 256
DEFAULT_MAX_LOG_BYTES_PER_REQUEST = 256 * 1024
DEFAULT_MAX_REQUESTS_PER_SESSION = 1_000

_GRANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_REQUIRED_CONTROL_CAPABILITIES = frozenset(
    {
        "cancellation.check.v1",
        "request.read.v1",
        "result.write.v1",
        "shutdown.request.v1",
    }
)
_MUTATING_FUNCTIONS = frozenset(
    {
        "identifiers_new",
        "log_emit",
        "migrations_apply",
        "records_mutate",
        # Final result commit is a durable host mutation even though the ABI
        # classifies the guest-facing operation as control.
        "result_write",
    }
)
_EXPECTED_OPERATIONS = (
    ("cancellation.check.v1", "control", "cancellation_check"),
    ("clock.now.v1", "read", "clock_now"),
    ("identifiers.new.v1", "mutation", "identifiers_new"),
    ("log.emit.v1", "mutation", "log_emit"),
    ("migrations.apply.v1", "mutation", "migrations_apply"),
    ("records.mutate.v1", "mutation", "records_mutate"),
    ("records.read.v1", "read", "records_read"),
    ("request.read.v1", "control", "request_read"),
    ("result.write.v1", "control", "result_write"),
    ("selected-file-read.read.v1", "read", "selected_file_read"),
    ("serialization.json.v1", "read", "serialization_json"),
    ("shutdown.request.v1", "control", "shutdown_request"),
)
_EXPECTED_RETURN_CODES = (
    (-8, "in_doubt"),
    (-7, "quota_exceeded"),
    (-6, "host_error"),
    (-5, "cancelled"),
    (-4, "session_closed"),
    (-3, "response_buffer_too_small"),
    (-2, "capability_denied"),
    (-1, "invalid_request"),
)
_RESULT_UNSET = object()


class PythonWasiBrokerError(ValueError):
    """Stable host configuration or incomplete-session failure."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(":".join(part for part in (code, field) if part))


@dataclass(frozen=True)
class PythonWasiHostResult:
    status: int
    response: bytes = b""

    @property
    def ok(self) -> bool:
        return self.status >= 0


class PythonWasiGuestRunner(Protocol):
    def __call__(self, broker: "PythonWasiHostBroker") -> None: ...


LogSink = Callable[[str], None]
MigrationApplier = Callable[[int], Mapping[str, Any]]
SelectedFileReader = Callable[[str, int, int], bytes]
ClockProvider = Callable[[], int]
IdentifierProvider = Callable[[], str]


class ManagedRecordService(Protocol):
    """Narrow records port; implementations never expose SQL or host paths."""

    identity: str

    def execute(self, operation: str, payload: Mapping[str, Any]) -> Any: ...


class _StatusError(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class PythonWasiHostBroker:
    """One bounded guest request session over the frozen typed host ABI."""

    def __init__(
        self,
        *,
        abi: PythonWasiHostAbi,
        initialization: PythonHandlerInitialization,
        request: PythonHandlerRequest,
        context: PythonHandlerRequestContext,
        journal: PythonHandlerRequestJournal,
        grants: tuple[str, ...],
        managed_data: ManagedRecordService | None = None,
        log_sink: LogSink | None = None,
        migration_applier: MigrationApplier | None = None,
        selected_file_reader: SelectedFileReader | None = None,
        clock_provider: ClockProvider | None = None,
        identifier_provider: IdentifierProvider | None = None,
        maximum_calls: int = DEFAULT_MAX_HOST_CALLS_PER_REQUEST,
        maximum_log_bytes: int = DEFAULT_MAX_LOG_BYTES_PER_REQUEST,
    ) -> None:
        if not isinstance(abi, PythonWasiHostAbi):
            raise PythonWasiBrokerError("python_wasi_broker_abi_invalid")
        if (
            abi.schema_version != 1
            or abi.abi_id != "localmaxxing-python-wasi-host-abi-v1"
            or abi.module_name != "localmaxxing_v1"
            or abi.maximum_request_bytes != 65_536
            or abi.maximum_response_bytes != 65_536
            or abi.wamr_signature != "(*~*~)i"
            or tuple(
                (
                    item.capability_import,
                    item.effect_class,
                    item.function_name,
                )
                for item in abi.operations
            )
            != _EXPECTED_OPERATIONS
            or abi.return_codes != _EXPECTED_RETURN_CODES
        ):
            raise PythonWasiBrokerError("python_wasi_broker_abi_invalid")
        if not isinstance(initialization, PythonHandlerInitialization):
            raise PythonWasiBrokerError("python_wasi_broker_initialization_invalid")
        if not isinstance(request, PythonHandlerRequest):
            raise PythonWasiBrokerError("python_wasi_broker_request_invalid")
        if not isinstance(context, PythonHandlerRequestContext):
            raise PythonWasiBrokerError("python_wasi_broker_context_invalid")
        if not isinstance(journal, PythonHandlerRequestJournal):
            raise PythonWasiBrokerError("python_wasi_broker_journal_invalid")
        if (
            context.request_id != request.request_id
            or context.mutation is not request.mutation
            or request.method not in initialization.declared_methods
            or request.mutation
            is not (request.method in (initialization.mutating_methods or ()))
        ):
            raise PythonWasiBrokerError("python_wasi_broker_request_binding_invalid")
        if (
            journal.effective_app_identity
            != initialization.effective_app_identity
            or journal.session_id != initialization.session_id
        ):
            raise PythonWasiBrokerError("python_wasi_broker_identity_invalid")
        if managed_data is not None and (
            getattr(managed_data, "identity", None)
            != initialization.effective_app_identity
            or not callable(getattr(managed_data, "execute", None))
        ):
            raise PythonWasiBrokerError("python_wasi_broker_identity_invalid")
        if (
            not isinstance(grants, tuple)
            or len(grants) != len(set(grants))
            or any(not isinstance(item, str) for item in grants)
        ):
            raise PythonWasiBrokerError("python_wasi_broker_grants_invalid")
        operations = {item.function_name: item for item in abi.operations}
        known_grants = {item.capability_import for item in abi.operations}
        grant_set = frozenset(grants)
        if not _REQUIRED_CONTROL_CAPABILITIES.issubset(grant_set) or not grant_set.issubset(
            known_grants
        ):
            raise PythonWasiBrokerError("python_wasi_broker_grants_invalid")
        if (
            grant_set.intersection({"records.read.v1", "records.mutate.v1"})
            and managed_data is None
        ):
            raise PythonWasiBrokerError("python_wasi_broker_service_missing", field="records")
        if "log.emit.v1" in grant_set and log_sink is None:
            raise PythonWasiBrokerError("python_wasi_broker_service_missing", field="log")
        if "migrations.apply.v1" in grant_set and migration_applier is None:
            raise PythonWasiBrokerError(
                "python_wasi_broker_service_missing", field="migrations"
            )
        if "selected-file-read.read.v1" in grant_set and selected_file_reader is None:
            raise PythonWasiBrokerError(
                "python_wasi_broker_service_missing", field="selected_file"
            )
        for name, callback in (
            ("log_sink", log_sink),
            ("migration_applier", migration_applier),
            ("selected_file_reader", selected_file_reader),
            ("clock_provider", clock_provider),
            ("identifier_provider", identifier_provider),
        ):
            if callback is not None and not callable(callback):
                raise PythonWasiBrokerError(
                    "python_wasi_broker_service_invalid", field=name
                )
        if type(maximum_calls) is not int or not 1 <= maximum_calls <= 10_000:
            raise PythonWasiBrokerError(
                "python_wasi_broker_limit_invalid", field="maximum_calls"
            )
        if (
            type(maximum_log_bytes) is not int
            or not abi.maximum_request_bytes <= maximum_log_bytes <= 16 * 1024 * 1024
        ):
            raise PythonWasiBrokerError(
                "python_wasi_broker_limit_invalid", field="maximum_log_bytes"
            )

        self.abi = abi
        self.initialization = initialization
        self.request = request
        self.context = context
        self.journal = journal
        self.managed_data = managed_data
        self._operations = operations
        self._grants = grant_set
        self._log_sink = log_sink
        self._migration_applier = migration_applier
        self._selected_file_reader = selected_file_reader
        self._clock_provider = clock_provider or _clock_milliseconds
        self._identifier_provider = identifier_provider or _new_identifier
        self._maximum_calls = maximum_calls
        self._maximum_log_bytes = maximum_log_bytes
        self._request_sha256 = python_handler_request_digest(request)
        self._call_count = 0
        self._log_bytes = 0
        self._result: Any = _RESULT_UNSET
        self._result_written = False
        self._closed = False
        self._lock = threading.RLock()

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def call_count(self) -> int:
        with self._lock:
            return self._call_count

    def invoke(
        self,
        function_name: str,
        request_bytes: bytes,
        response_capacity: int,
    ) -> PythonWasiHostResult:
        """Invoke one exact ABI operation and return bytes safe to copy to Wasm."""

        if (
            not isinstance(function_name, str)
            or type(request_bytes) is not bytes
            or type(response_capacity) is not int
            or not 0 < response_capacity <= self.abi.maximum_response_bytes
        ):
            return PythonWasiHostResult(WASI_STATUS_INVALID_REQUEST)
        if not request_bytes or len(request_bytes) > self.abi.maximum_request_bytes:
            return PythonWasiHostResult(WASI_STATUS_INVALID_REQUEST)

        with self._lock:
            operation = self._operations.get(function_name)
            if operation is None:
                return PythonWasiHostResult(WASI_STATUS_CAPABILITY_DENIED)
            if self._closed:
                return PythonWasiHostResult(WASI_STATUS_SESSION_CLOSED)
            self._call_count += 1
            if self._call_count > self._maximum_calls and function_name != "shutdown_request":
                return PythonWasiHostResult(WASI_STATUS_QUOTA_EXCEEDED)
            if operation.capability_import not in self._grants:
                return PythonWasiHostResult(WASI_STATUS_CAPABILITY_DENIED)
            if self.context.cancelled and function_name != "shutdown_request":
                return PythonWasiHostResult(WASI_STATUS_CANCELLED)
            if self._result_written and function_name not in {
                "cancellation_check",
                "shutdown_request",
            }:
                return PythonWasiHostResult(WASI_STATUS_INVALID_REQUEST)
            if (
                function_name in _MUTATING_FUNCTIONS
                and response_capacity < self.abi.maximum_response_bytes
            ):
                # The built-in adapter always supplies the full response buffer.
                # Preflight it before any durable effect or result commit.
                return PythonWasiHostResult(WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL)
            if operation.effect_class == "mutation" and not self.request.mutation:
                return PythonWasiHostResult(WASI_STATUS_CAPABILITY_DENIED)

            try:
                request_value = _decode_object(
                    request_bytes,
                    maximum_bytes=self.abi.maximum_request_bytes,
                )
                response_value = self._dispatch(operation, request_value)
                response = _encode_json(response_value)
                if len(response) > self.abi.maximum_response_bytes:
                    raise _StatusError(WASI_STATUS_QUOTA_EXCEEDED)
                if len(response) > response_capacity:
                    raise _StatusError(WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL)
                return PythonWasiHostResult(len(response), response)
            except _StatusError as exc:
                return PythonWasiHostResult(exc.status)
            except ManagedDataError as exc:
                return PythonWasiHostResult(_managed_data_status(exc.code))
            except PythonHandlerProtocolError as exc:
                return PythonWasiHostResult(_handler_status(exc.code))
            except (
                json.JSONDecodeError,
                UnicodeDecodeError,
                UnicodeEncodeError,
                TypeError,
                ValueError,
                RecursionError,
            ):
                return PythonWasiHostResult(WASI_STATUS_INVALID_REQUEST)
            except Exception:
                return PythonWasiHostResult(WASI_STATUS_HOST_ERROR)

    def finish(self) -> Any:
        """Return the committed result only after an explicit guest shutdown."""

        with self._lock:
            if not self._closed:
                raise PythonWasiBrokerError("python_wasi_broker_shutdown_missing")
            if not self._result_written:
                raise PythonWasiBrokerError("python_wasi_broker_result_missing")
            return self._result

    def _dispatch(
        self,
        operation: PythonWasiHostOperation,
        value: dict[str, Any],
    ) -> Any:
        function_name = operation.function_name
        if function_name == "cancellation_check":
            _exact_fields(value, set())
            return {"cancelled": False}
        if function_name == "clock_now":
            _exact_fields(value, set())
            milliseconds = self._clock_provider()
            if type(milliseconds) is not int or not 0 <= milliseconds < 2**63:
                raise _StatusError(WASI_STATUS_HOST_ERROR)
            return {"unix_milliseconds": milliseconds}
        if function_name == "identifiers_new":
            _exact_fields(value, set())
            identifier = self._identifier_provider()
            if not isinstance(identifier, str) or not _IDENTIFIER.fullmatch(identifier):
                raise _StatusError(WASI_STATUS_HOST_ERROR)
            return {"identifier": identifier}
        if function_name == "log_emit":
            _exact_fields(value, {"message"})
            message = value["message"]
            if not isinstance(message, str):
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            encoded = message.encode("utf-8")
            if not encoded or self._log_bytes + len(encoded) > self._maximum_log_bytes:
                raise _StatusError(WASI_STATUS_QUOTA_EXCEEDED)
            assert self._log_sink is not None
            self._log_sink(message)
            self._log_bytes += len(encoded)
            return {"accepted": True}
        if function_name == "migrations_apply":
            _exact_fields(value, {"version"})
            version = value["version"]
            if type(version) is not int or version < 1:
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            assert self._migration_applier is not None
            result = self._migration_applier(version)
            if not isinstance(result, Mapping):
                raise _StatusError(WASI_STATUS_HOST_ERROR)
            return dict(result)
        if function_name == "records_read":
            _exact_fields(value, {"operation", "payload"})
            selected = value["operation"]
            payload = value["payload"]
            if selected not in {"get", "list", "query", "scan_page_v1"} or not isinstance(
                payload, dict
            ):
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            assert self.managed_data is not None
            return self.managed_data.execute(selected, payload)
        if function_name == "records_mutate":
            _exact_fields(value, {"operation", "payload"})
            selected = value["operation"]
            payload = value["payload"]
            if selected not in {"put", "delete", "transaction", "kernel_commit_v1"} or not isinstance(
                payload, dict
            ):
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            if "idempotency_key" in payload:
                # Guest content cannot select or replace Runtime request identity.
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            assert self.managed_data is not None
            if selected == "kernel_commit_v1":
                if not hasattr(self.managed_data, "commit_command"):
                    raise _StatusError(WASI_STATUS_CAPABILITY_DENIED)
                return self.managed_data.commit_command(self.request.request_id, payload)
            return self.managed_data.execute(
                selected,
                {**payload, "idempotency_key": self.request.request_id},
            )
        if function_name == "request_read":
            _exact_fields(value, set())
            return {
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": self.request.request_id,
                "method": self.request.method,
                "params": self.request.params,
                "mutation": self.request.mutation,
            }
        if function_name == "result_write":
            _exact_fields(value, {"result"})
            result = value["result"]
            # Validate the final value before turning a started mutation into a
            # durable committed result.
            if len(_encode_json(result)) > min(
                self.abi.maximum_response_bytes,
                self.initialization.limits.max_result_bytes,
            ):
                raise _StatusError(WASI_STATUS_QUOTA_EXCEEDED)
            if self.request.mutation:
                self.journal.commit(
                    self.request.request_id,
                    self._request_sha256,
                    result,
                )
            self._result = result
            self._result_written = True
            return {"accepted": True}
        if function_name == "selected_file_read":
            _exact_fields(value, {"grant_id", "offset", "length"})
            grant_id = value["grant_id"]
            offset = value["offset"]
            length = value["length"]
            if (
                not isinstance(grant_id, str)
                or not _GRANT_ID.fullmatch(grant_id)
                or type(offset) is not int
                or offset < 0
                or type(length) is not int
                or not 1 <= length <= self.abi.maximum_response_bytes // 2
            ):
                raise _StatusError(WASI_STATUS_INVALID_REQUEST)
            assert self._selected_file_reader is not None
            content = self._selected_file_reader(grant_id, offset, length)
            if type(content) is not bytes or len(content) > length:
                raise _StatusError(WASI_STATUS_HOST_ERROR)
            return {
                "data_base64": base64.b64encode(content).decode("ascii"),
                "eof": len(content) < length,
            }
        if function_name == "serialization_json":
            _exact_fields(value, {"value"})
            return {"value": value["value"]}
        if function_name == "shutdown_request":
            _exact_fields(value, set())
            self._closed = True
            return {"closed": True}
        raise _StatusError(WASI_STATUS_CAPABILITY_DENIED)


class PythonWasiHandlerAdapter:
    """Compose one WAMR guest runner with the existing handler protocol."""

    def __init__(
        self,
        *,
        abi: PythonWasiHostAbi,
        initialization: PythonHandlerInitialization,
        journal: PythonHandlerRequestJournal,
        grants: tuple[str, ...],
        runner: PythonWasiGuestRunner,
        managed_data: ManagedRecordService | None = None,
        log_sink: LogSink | None = None,
        migration_applier: MigrationApplier | None = None,
        selected_file_reader: SelectedFileReader | None = None,
        clock_provider: ClockProvider | None = None,
        identifier_provider: IdentifierProvider | None = None,
        maximum_calls_per_request: int = DEFAULT_MAX_HOST_CALLS_PER_REQUEST,
        maximum_log_bytes_per_request: int = DEFAULT_MAX_LOG_BYTES_PER_REQUEST,
        maximum_requests_per_session: int = DEFAULT_MAX_REQUESTS_PER_SESSION,
    ) -> None:
        if not callable(runner):
            raise PythonWasiBrokerError("python_wasi_broker_runner_invalid")
        if (
            type(maximum_requests_per_session) is not int
            or not 1 <= maximum_requests_per_session <= 100_000
        ):
            raise PythonWasiBrokerError(
                "python_wasi_broker_limit_invalid",
                field="maximum_requests_per_session",
            )
        # Validate all static bindings before a protocol session can invoke us.
        if (
            not isinstance(initialization, PythonHandlerInitialization)
            or not isinstance(journal, PythonHandlerRequestJournal)
            or journal.effective_app_identity
            != initialization.effective_app_identity
            or journal.session_id != initialization.session_id
        ):
            raise PythonWasiBrokerError("python_wasi_broker_identity_invalid")
        self.abi = abi
        self.initialization = initialization
        self.journal = journal
        self.grants = grants
        self.runner = runner
        self.managed_data = managed_data
        self.log_sink = log_sink
        self.migration_applier = migration_applier
        self.selected_file_reader = selected_file_reader
        self.clock_provider = clock_provider
        self.identifier_provider = identifier_provider
        self.maximum_calls_per_request = maximum_calls_per_request
        self.maximum_log_bytes_per_request = maximum_log_bytes_per_request
        self.maximum_requests_per_session = maximum_requests_per_session
        self._request_count = 0
        self._lock = threading.Lock()

    def __call__(
        self,
        method: str,
        params: Mapping[str, Any],
        context: PythonHandlerRequestContext,
    ) -> Any:
        with self._lock:
            if self._request_count >= self.maximum_requests_per_session:
                raise PythonHandlerProtocolError("LMXAPP-E-HANDLER-LIMITS")
            self._request_count += 1
        request = PythonHandlerRequest(
            request_id=context.request_id,
            method=method,
            params=params,
            mutation=context.mutation,
        )
        broker = PythonWasiHostBroker(
            abi=self.abi,
            initialization=self.initialization,
            request=request,
            context=context,
            journal=self.journal,
            grants=self.grants,
            managed_data=self.managed_data,
            log_sink=self.log_sink,
            migration_applier=self.migration_applier,
            selected_file_reader=self.selected_file_reader,
            clock_provider=self.clock_provider,
            identifier_provider=self.identifier_provider,
            maximum_calls=self.maximum_calls_per_request,
            maximum_log_bytes=self.maximum_log_bytes_per_request,
        )
        self.runner(broker)
        if context.cancelled:
            raise PythonHandlerProtocolError(
                "LMXAPP-E-HANDLER-CANCELLED",
                request_id=context.request_id,
            )
        return broker.finish()


def _decode_object(value: bytes, *, maximum_bytes: int) -> dict[str, Any]:
    if len(value) > maximum_bytes:
        raise _StatusError(WASI_STATUS_INVALID_REQUEST)
    decoded = json.loads(
        value,
        object_pairs_hook=_closed_json_object,
        parse_constant=_reject_constant,
    )
    if not isinstance(decoded, dict):
        raise _StatusError(WASI_STATUS_INVALID_REQUEST)
    _validate_depth(decoded)
    return decoded


def _encode_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise _StatusError(WASI_STATUS_INVALID_REQUEST) from exc


def _closed_json_object(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _StatusError(WASI_STATUS_INVALID_REQUEST)
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise _StatusError(WASI_STATUS_INVALID_REQUEST)


def _validate_depth(value: Any, *, depth: int = 0) -> None:
    if depth > 32:
        raise _StatusError(WASI_STATUS_INVALID_REQUEST)
    if isinstance(value, dict):
        for child in value.values():
            _validate_depth(child, depth=depth + 1)
    elif isinstance(value, list):
        for child in value:
            _validate_depth(child, depth=depth + 1)


def _exact_fields(value: Mapping[str, Any], expected: set[str]) -> None:
    if set(value) != expected:
        raise _StatusError(WASI_STATUS_INVALID_REQUEST)


def _managed_data_status(code: str) -> int:
    if code in {
        "LMXAPP-E-DATA-CAPABILITY",
        "LMXAPP-E-DATA-SESSION",
    }:
        return WASI_STATUS_CAPABILITY_DENIED
    if code in {"LMXAPP-E-DATA-QUOTA", "LMXAPP-E-DATA-BUSY"}:
        return WASI_STATUS_QUOTA_EXCEEDED
    if code == "LMXAPP-E-DATA-IDEMPOTENCY":
        return WASI_STATUS_IN_DOUBT
    if code in {
        "LMXAPP-E-DATA-SCHEMA",
        "LMXAPP-E-DATA-QUERY",
        "LMXAPP-E-DATA-REVISION-CONFLICT",
    }:
        return WASI_STATUS_INVALID_REQUEST
    return WASI_STATUS_HOST_ERROR


def _handler_status(code: str) -> int:
    if code in {"LMXAPP-E-HANDLER-IN-DOUBT", "LMXAPP-E-HANDLER-IDEMPOTENCY"}:
        return WASI_STATUS_IN_DOUBT
    if code == "LMXAPP-E-HANDLER-CANCELLED":
        return WASI_STATUS_CANCELLED
    if code == "LMXAPP-E-HANDLER-CLOSED":
        return WASI_STATUS_SESSION_CLOSED
    if code in {
        "LMXAPP-E-HANDLER-OVERSIZE",
        "LMXAPP-E-HANDLER-PROGRESS-LIMIT",
    }:
        return WASI_STATUS_QUOTA_EXCEEDED
    return WASI_STATUS_HOST_ERROR


def _clock_milliseconds() -> int:
    return time.time_ns() // 1_000_000


def _new_identifier() -> str:
    return str(uuid4())

__all__ = [
    "DEFAULT_MAX_HOST_CALLS_PER_REQUEST",
    "DEFAULT_MAX_LOG_BYTES_PER_REQUEST",
    "DEFAULT_MAX_REQUESTS_PER_SESSION",
    "PythonWasiBrokerError",
    "PythonWasiGuestRunner",
    "PythonWasiHandlerAdapter",
    "PythonWasiHostBroker",
    "PythonWasiHostResult",
    "ManagedRecordService",
    "WASI_STATUS_CANCELLED",
    "WASI_STATUS_CAPABILITY_DENIED",
    "WASI_STATUS_HOST_ERROR",
    "WASI_STATUS_IN_DOUBT",
    "WASI_STATUS_INVALID_REQUEST",
    "WASI_STATUS_QUOTA_EXCEEDED",
    "WASI_STATUS_RESPONSE_BUFFER_TOO_SMALL",
    "WASI_STATUS_SESSION_CLOSED",
]
