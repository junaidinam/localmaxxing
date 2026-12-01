from __future__ import annotations

"""Persistent native WAMR service transport for the closed Python/WASI ABI.

The native process owns only WebAssembly execution and checked guest-memory
copies. Runtime Core owns identity, capabilities, data effects, journaling,
cancellation, and request lifecycle through :class:`PythonWasiHostBroker`.
"""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import queue
import stat
import struct
import subprocess
import threading
import time
from typing import Any, Callable, Protocol, Sequence

from .python_handler_protocol import (
    PythonHandlerInitialization,
    PythonHandlerProtocolError,
)
from .python_wasi_broker import PythonWasiHostBroker, PythonWasiHostResult
from .python_wasi_host_abi import PythonWasiHostAbi


PYTHON_WASI_SERVICE_PROTOCOL_VERSION = 1
PYTHON_WASI_SERVICE_READY = 1
PYTHON_WASI_SERVICE_HOST_CALL = 2
PYTHON_WASI_SERVICE_HOST_RESPONSE = 3
PYTHON_WASI_SERVICE_HEADER_BYTES = 12
PYTHON_WASI_SERVICE_MAX_FRAME_BYTES = 12 + 65_536
PYTHON_WASI_SERVICE_MAX_STDERR_BYTES = 256 * 1024
PYTHON_WASI_RUNTIME_SANDBOX_POLICY = "inherit-runtime-sandbox-v1"
PYTHON_WASI_TEST_LAUNCH_POLICY = "unconfined-test-only"

_FRAME_HEADER = struct.Struct(">BBHII")
_RESPONSE_HEADER = struct.Struct(">BBHiI")
_LENGTH_HEADER = struct.Struct(">I")
_LEGAL_FAILURE_STATUSES = frozenset(range(-8, 0))


class PythonWasiServiceError(ValueError):
    """Stable native service transport or lifecycle failure."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(":".join(part for part in (code, field) if part))


@dataclass(frozen=True)
class PythonWasiNativeCall:
    operation_index: int
    request: bytes
    response_capacity: int


@dataclass(frozen=True)
class PythonWasiServiceLaunchSpec:
    executable: Path
    python_wasm: Path
    executable_sha256: str
    python_wasm_sha256: str
    instruction_limit: int
    guest_arguments: tuple[str, ...]
    cwd: Path
    launch_policy: str

    def __post_init__(self) -> None:
        executable = _closed_regular_file(
            self.executable,
            executable=True,
            field="executable",
        )
        python_wasm = _closed_regular_file(
            self.python_wasm,
            executable=False,
            field="python_wasm",
        )
        cwd = _closed_directory(self.cwd)
        if _sha256(executable) != self.executable_sha256:
            raise PythonWasiServiceError(
                "python_wasi_service_digest_mismatch", field="executable"
            )
        if _sha256(python_wasm) != self.python_wasm_sha256:
            raise PythonWasiServiceError(
                "python_wasi_service_digest_mismatch", field="python_wasm"
            )
        if (
            type(self.instruction_limit) is not int
            or not 1 <= self.instruction_limit <= 2_147_483_647
        ):
            raise PythonWasiServiceError(
                "python_wasi_service_limit_invalid", field="instruction_limit"
            )
        if (
            not isinstance(self.guest_arguments, tuple)
            or not self.guest_arguments
            or any(
                not isinstance(item, str)
                or not item
                or "\0" in item
                or len(item.encode("utf-8")) > 65_536
                for item in self.guest_arguments
            )
        ):
            raise PythonWasiServiceError(
                "python_wasi_service_arguments_invalid"
            )
        if self.launch_policy not in {
            PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
            PYTHON_WASI_TEST_LAUNCH_POLICY,
        }:
            raise PythonWasiServiceError("python_wasi_service_launch_policy_invalid")
        object.__setattr__(self, "executable", executable)
        object.__setattr__(self, "python_wasm", python_wasm)
        object.__setattr__(self, "cwd", cwd)

    @property
    def argv(self) -> tuple[str, ...]:
        return (
            str(self.executable),
            str(self.python_wasm),
            str(self.instruction_limit),
            *self.guest_arguments,
        )

    @property
    def launch_argv(self) -> tuple[str, ...]:
        # The production helper is a normal child of sandboxed Runtime Core.
        # macOS inherits the parent's active sandbox across process exec. The
        # trusted broker exposes only the closed WASI ABI, with no socket or
        # network import available to generated Python.
        return self.argv

    def popen_kwargs(self) -> dict[str, Any]:
        return {
            "args": list(self.launch_argv),
            "cwd": str(self.cwd),
            "env": {},
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
            "close_fds": True,
            "start_new_session": True,
            "bufsize": 0,
        }


class PythonWasiServiceTransport(Protocol):
    @property
    def stderr_tail(self) -> bytes: ...

    @property
    def exit_code(self) -> int | None: ...

    def confirm_ready(self, timeout_seconds: float) -> None: ...

    def receive_call(self, timeout_seconds: float) -> PythonWasiNativeCall: ...

    def send_result(
        self,
        operation_index: int,
        result: PythonWasiHostResult,
    ) -> None: ...

    def close(self, shutdown_grace_seconds: float, terminate_grace_seconds: float) -> None: ...


class PythonWasiFailureRecorder(Protocol):
    def record_crash(
        self,
        *,
        exit_code: int,
        stderr_tail: bytes = b"",
    ) -> Any: ...


class PythonWasiProcessTransport:
    """Own one no-shell native WAMR process and its binary callback pipes."""

    def __init__(
        self,
        spec: PythonWasiServiceLaunchSpec,
        *,
        popen_factory: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    ) -> None:
        if not isinstance(spec, PythonWasiServiceLaunchSpec):
            raise PythonWasiServiceError("python_wasi_service_launch_spec_required")
        try:
            process = popen_factory(**spec.popen_kwargs())
        except (OSError, ValueError) as exc:
            raise PythonWasiServiceError("python_wasi_service_launch_failed") from exc
        if process.stdin is None or process.stdout is None or process.stderr is None:
            process.kill()
            raise PythonWasiServiceError("python_wasi_service_pipe_unavailable")
        self.spec = spec
        self.process = process
        self._frames: queue.Queue[bytes | BaseException | None] = queue.Queue(
            maxsize=32
        )
        self._stderr = bytearray()
        self._write_lock = threading.Lock()
        self._closed = False
        self._close_outcome = "running"
        self._reader = threading.Thread(
            target=self._read_frames,
            name=f"python-wasi-service-frames-{process.pid}",
            daemon=True,
        )
        self._stderr_reader = threading.Thread(
            target=self._read_stderr,
            name=f"python-wasi-service-stderr-{process.pid}",
            daemon=True,
        )
        self._reader.start()
        self._stderr_reader.start()

    @property
    def stderr_tail(self) -> bytes:
        return bytes(self._stderr)

    @property
    def exit_code(self) -> int | None:
        return self.process.poll()

    @property
    def close_outcome(self) -> str:
        return self._close_outcome

    def confirm_ready(self, timeout_seconds: float) -> None:
        payload = self._next_frame(timeout_seconds)
        if payload != encode_python_wasi_service_ready():
            self.close(0, 0)
            raise PythonWasiServiceError("python_wasi_service_ready_invalid")

    def receive_call(self, timeout_seconds: float) -> PythonWasiNativeCall:
        return decode_python_wasi_service_call(self._next_frame(timeout_seconds))

    def send_result(
        self,
        operation_index: int,
        result: PythonWasiHostResult,
    ) -> None:
        payload = encode_python_wasi_service_result(operation_index, result)
        framed = _LENGTH_HEADER.pack(len(payload)) + payload
        with self._write_lock:
            if self._closed or self.process.poll() is not None:
                raise PythonWasiServiceError("python_wasi_service_closed")
            try:
                self.process.stdin.write(framed)
                self.process.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise PythonWasiServiceError(
                    "python_wasi_service_write_failed"
                ) from exc

    def close(
        self,
        shutdown_grace_seconds: float,
        terminate_grace_seconds: float,
    ) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.process.stdin.close()
        except (OSError, ValueError):
            pass
        if self.process.poll() is None:
            try:
                self.process.wait(timeout=max(0.0, shutdown_grace_seconds))
                self._close_outcome = "exited"
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=max(0.0, terminate_grace_seconds))
                    self._close_outcome = "terminated"
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    try:
                        self.process.wait(timeout=1)
                        self._close_outcome = "killed"
                    except subprocess.TimeoutExpired:
                        self._close_outcome = "stuck"
        else:
            self._close_outcome = "already-exited"
        self._reader.join(timeout=1)
        self._stderr_reader.join(timeout=1)

    def _next_frame(self, timeout_seconds: float) -> bytes:
        if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
            raise PythonWasiServiceError("python_wasi_service_timeout")
        try:
            value = self._frames.get(timeout=float(timeout_seconds))
        except queue.Empty as exc:
            raise PythonWasiServiceError("python_wasi_service_timeout") from exc
        if value is None:
            raise PythonWasiServiceError("python_wasi_service_eof")
        if isinstance(value, BaseException):
            raise PythonWasiServiceError(
                "python_wasi_service_frame_invalid"
            ) from value
        return value

    def _read_frames(self) -> None:
        try:
            while True:
                header = _read_exact(self.process.stdout, _LENGTH_HEADER.size)
                if header is None:
                    self._queue_frame(None)
                    return
                (length,) = _LENGTH_HEADER.unpack(header)
                if not PYTHON_WASI_SERVICE_HEADER_BYTES <= length <= (
                    PYTHON_WASI_SERVICE_MAX_FRAME_BYTES
                ):
                    raise PythonWasiServiceError(
                        "python_wasi_service_frame_length_invalid"
                    )
                payload = _read_exact(self.process.stdout, length)
                if payload is None:
                    raise PythonWasiServiceError(
                        "python_wasi_service_frame_truncated"
                    )
                self._queue_frame(payload)
        except BaseException as exc:
            self._queue_frame(exc)

    def _queue_frame(self, value: bytes | BaseException | None) -> None:
        try:
            self._frames.put_nowait(value)
        except queue.Full:
            try:
                self._frames.get_nowait()
            except queue.Empty:
                pass
            try:
                self._frames.put_nowait(
                    PythonWasiServiceError("python_wasi_service_frame_queue_full")
                )
            except queue.Full:
                pass

    def _read_stderr(self) -> None:
        while True:
            try:
                chunk = self.process.stderr.read(8_192)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            self._stderr.extend(chunk)
            if len(self._stderr) > PYTHON_WASI_SERVICE_MAX_STDERR_BYTES:
                del self._stderr[: -PYTHON_WASI_SERVICE_MAX_STDERR_BYTES]


class PythonWasiNativeServiceSession:
    """Serialize brokers through one persistent native WAMR service process."""

    def __init__(
        self,
        *,
        abi: PythonWasiHostAbi,
        initialization: PythonHandlerInitialization,
        transport: PythonWasiServiceTransport,
        failure_recorder: PythonWasiFailureRecorder | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(abi, PythonWasiHostAbi):
            raise PythonWasiServiceError("python_wasi_service_abi_invalid")
        if not isinstance(initialization, PythonHandlerInitialization):
            raise PythonWasiServiceError(
                "python_wasi_service_initialization_invalid"
            )
        for method in ("confirm_ready", "receive_call", "send_result", "close"):
            if not callable(getattr(transport, method, None)):
                raise PythonWasiServiceError(
                    "python_wasi_service_transport_invalid", field=method
                )
        if failure_recorder is not None and not callable(
            getattr(failure_recorder, "record_crash", None)
        ):
            raise PythonWasiServiceError(
                "python_wasi_service_failure_recorder_invalid"
            )
        if not callable(monotonic):
            raise PythonWasiServiceError("python_wasi_service_clock_invalid")
        self.abi = abi
        self.initialization = initialization
        self.transport = transport
        self.failure_recorder = failure_recorder
        self.monotonic = monotonic
        self.request_count = 0
        self.last_restart_decision: Any = None
        self.last_failure_code: str | None = None
        self._closed = False
        self._failed = False
        self._lock = threading.Lock()
        try:
            self.transport.confirm_ready(
                self.initialization.limits.ready_timeout_seconds
            )
        except Exception:
            self._record_failure()
            self.transport.close(0, 0)
            self._failed = True
            raise

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def failed(self) -> bool:
        return self._failed

    def __call__(self, broker: PythonWasiHostBroker) -> None:
        if not isinstance(broker, PythonWasiHostBroker):
            raise PythonWasiServiceError("python_wasi_service_broker_invalid")
        if (
            broker.abi != self.abi
            or broker.initialization != self.initialization
        ):
            raise PythonWasiServiceError("python_wasi_service_binding_mismatch")
        with self._lock:
            if self._closed or self._failed:
                raise PythonWasiServiceError("python_wasi_service_closed")
            deadline = (
                self.monotonic()
                + self.initialization.limits.request_timeout_seconds
            )
            saw_result = False
            try:
                while True:
                    remaining = deadline - self.monotonic()
                    if remaining <= 0:
                        raise PythonWasiServiceError(
                            "python_wasi_service_request_timeout"
                        )
                    call = self.transport.receive_call(remaining)
                    if not 0 <= call.operation_index < len(self.abi.operations):
                        raise PythonWasiServiceError(
                            "python_wasi_service_operation_invalid"
                        )
                    operation = self.abi.operations[call.operation_index]
                    result = broker.invoke(
                        operation.function_name,
                        call.request,
                        call.response_capacity,
                    )
                    self.transport.send_result(call.operation_index, result)
                    if operation.function_name == "result_write" and result.ok:
                        saw_result = True
                    if operation.function_name == "shutdown_request" and result.ok:
                        if not saw_result and not broker.context.cancelled:
                            raise PythonWasiServiceError(
                                "python_wasi_service_result_missing"
                            )
                        self.request_count += 1
                        return
            except Exception as exc:
                self._failed = True
                self.last_failure_code = (
                    exc.code
                    if isinstance(
                        exc,
                        (PythonWasiServiceError, PythonHandlerProtocolError),
                    )
                    else type(exc).__name__
                )
                self._record_failure()
                self.transport.close(
                    0,
                    self.initialization.limits.terminate_grace_seconds,
                )
                if isinstance(exc, PythonHandlerProtocolError):
                    raise
                raise PythonHandlerProtocolError(
                    "LMXAPP-E-HANDLER-APPLICATION",
                    request_id=broker.request.request_id,
                ) from exc

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.transport.close(
                self.initialization.limits.shutdown_grace_seconds,
                self.initialization.limits.terminate_grace_seconds,
            )

    def _record_failure(self) -> None:
        if self.failure_recorder is None:
            return
        exit_code = self.transport.exit_code
        self.last_restart_decision = self.failure_recorder.record_crash(
            exit_code=-1 if exit_code is None else exit_code,
            stderr_tail=self.transport.stderr_tail,
        )


def encode_python_wasi_service_ready() -> bytes:
    return _FRAME_HEADER.pack(
        PYTHON_WASI_SERVICE_PROTOCOL_VERSION,
        PYTHON_WASI_SERVICE_READY,
        0,
        0,
        0,
    )


def encode_python_wasi_service_call(call: PythonWasiNativeCall) -> bytes:
    if not isinstance(call, PythonWasiNativeCall) or not (
        0 <= call.operation_index < 12
        and type(call.request) is bytes
        and 0 < len(call.request) <= 65_536
        and 0 < call.response_capacity <= 65_536
    ):
        raise PythonWasiServiceError("python_wasi_service_call_invalid")
    return _FRAME_HEADER.pack(
        PYTHON_WASI_SERVICE_PROTOCOL_VERSION,
        PYTHON_WASI_SERVICE_HOST_CALL,
        call.operation_index,
        len(call.request),
        call.response_capacity,
    ) + call.request


def decode_python_wasi_service_call(payload: bytes) -> PythonWasiNativeCall:
    if type(payload) is not bytes or not (
        PYTHON_WASI_SERVICE_HEADER_BYTES
        <= len(payload)
        <= PYTHON_WASI_SERVICE_MAX_FRAME_BYTES
    ):
        raise PythonWasiServiceError("python_wasi_service_call_invalid")
    version, kind, operation_index, request_length, response_capacity = (
        _FRAME_HEADER.unpack_from(payload)
    )
    if (
        version != PYTHON_WASI_SERVICE_PROTOCOL_VERSION
        or kind != PYTHON_WASI_SERVICE_HOST_CALL
        or not 0 <= operation_index < 12
        or not 0 < request_length <= 65_536
        or len(payload) != PYTHON_WASI_SERVICE_HEADER_BYTES + request_length
        or not 0 < response_capacity <= 65_536
    ):
        raise PythonWasiServiceError("python_wasi_service_call_invalid")
    return PythonWasiNativeCall(
        operation_index=operation_index,
        request=payload[PYTHON_WASI_SERVICE_HEADER_BYTES:],
        response_capacity=response_capacity,
    )


def encode_python_wasi_service_result(
    operation_index: int,
    result: PythonWasiHostResult,
) -> bytes:
    if (
        type(operation_index) is not int
        or not 0 <= operation_index < 12
        or not isinstance(result, PythonWasiHostResult)
        or type(result.response) is not bytes
        or len(result.response) > 65_536
        or (
            result.status < 0
            and (result.status not in _LEGAL_FAILURE_STATUSES or result.response)
        )
        or (result.status >= 0 and result.status != len(result.response))
    ):
        raise PythonWasiServiceError("python_wasi_service_result_invalid")
    return _RESPONSE_HEADER.pack(
        PYTHON_WASI_SERVICE_PROTOCOL_VERSION,
        PYTHON_WASI_SERVICE_HOST_RESPONSE,
        operation_index,
        result.status,
        len(result.response),
    ) + result.response


def _read_exact(stream: Any, count: int) -> bytes | None:
    data = bytearray()
    while len(data) < count:
        chunk = stream.read(count - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def _closed_regular_file(path: Path, *, executable: bool, field: str) -> Path:
    selected = Path(path)
    if not selected.is_absolute():
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field=field
        )
    try:
        metadata = selected.lstat()
        resolved = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field=field
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or resolved != selected
        or (executable and not os.access(selected, os.X_OK))
    ):
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field=field
        )
    return resolved


def _closed_directory(path: Path) -> Path:
    selected = Path(path)
    if not selected.is_absolute():
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field="cwd"
        )
    try:
        metadata = selected.lstat()
        resolved = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field="cwd"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or resolved != selected
    ):
        raise PythonWasiServiceError(
            "python_wasi_service_path_invalid", field="cwd"
        )
    return resolved


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


__all__ = [
    "PYTHON_WASI_RUNTIME_SANDBOX_POLICY",
    "PYTHON_WASI_SERVICE_HOST_CALL",
    "PYTHON_WASI_SERVICE_HOST_RESPONSE",
    "PYTHON_WASI_SERVICE_PROTOCOL_VERSION",
    "PYTHON_WASI_SERVICE_READY",
    "PYTHON_WASI_TEST_LAUNCH_POLICY",
    "PythonWasiNativeCall",
    "PythonWasiNativeServiceSession",
    "PythonWasiProcessTransport",
    "PythonWasiFailureRecorder",
    "PythonWasiServiceError",
    "PythonWasiServiceLaunchSpec",
    "PythonWasiServiceTransport",
    "decode_python_wasi_service_call",
    "encode_python_wasi_service_call",
    "encode_python_wasi_service_ready",
    "encode_python_wasi_service_result",
]
