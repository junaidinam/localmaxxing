from __future__ import annotations

import os
import json
from pathlib import Path
import subprocess
import threading
import time

import pytest

from localmaxxing_runtime_core import generated_app_backend as backend_module
from localmaxxing_runtime_core.generated_app_backend import (
    GeneratedAppBackendError,
    PythonHandlerCrashLimiter,
    PythonHandlerSupervisor,
    build_python_handler_launch_spec,
)
from localmaxxing_runtime_core.python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerLimits,
)


IDENTITY = "runtime-app-" + "a" * 64


def initialization(
    *, limits: PythonHandlerLimits | None = None
) -> PythonHandlerInitialization:
    return PythonHandlerInitialization(
        artifact_sha256="b" * 64,
        effective_app_identity=IDENTITY,
        session_id="handler-session-0001",
        capability_manifest_sha256="c" * 64,
        declared_methods=("notes.get",),
        mutating_methods=(),
        limits=limits or PythonHandlerLimits(),
    )


def ready_frame(init: PythonHandlerInitialization) -> dict[str, object]:
    return {
        "type": "ready",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "session_id": init.session_id,
        "effective_app_identity": init.effective_app_identity,
        "artifact_sha256": init.artifact_sha256,
        "capability_manifest_sha256": init.capability_manifest_sha256,
        "declared_methods": list(init.declared_methods),
        "mutating_methods": list(init.mutating_methods or ()),
        "limits": init.limits.to_dict(),
    }


def helper_script(
    tmp_path: Path,
    *,
    emitted_ready: dict[str, object] | None = None,
    emitted_responses: tuple[dict[str, object], ...] = (),
    serve_request: bool = False,
    wait_for_cancel: bool = False,
    stall_after_ready: bool = False,
) -> Path:
    path = (tmp_path / "handler-helper").resolve()
    encoded_ready = json.dumps(
        emitted_ready or {}, sort_keys=True, separators=(",", ":")
    )
    encoded_responses = b"".join(
        (json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n").encode()
        for item in emitted_responses
    )
    request_behavior = ""
    if serve_request:
        request_behavior += "reader.readline()\n"
        if wait_for_cancel:
            request_behavior += "reader.readline()\n"
        if encoded_responses:
            request_behavior += f"writer.write({encoded_responses!r})\n"
    after_ready = "time.sleep(10)\n" if stall_after_ready else request_behavior + "reader.readline()\n"
    path.write_text(
        "#!/usr/bin/python3\n"
        "import os, sys, time\n"
        "read_fd = int(sys.argv[sys.argv.index('--protocol-read-fd') + 1])\n"
        "write_fd = int(sys.argv[sys.argv.index('--protocol-write-fd') + 1])\n"
        "reader = os.fdopen(read_fd, 'rb', buffering=0, closefd=False)\n"
        "writer = os.fdopen(write_fd, 'wb', buffering=0, closefd=False)\n"
        "sys.stderr.write('helper-log\\n'); sys.stderr.flush()\n"
        "sys.stdout.write('{\"type\":\"ready\",\"spoof\":true}\\n'); sys.stdout.flush()\n"
        "reader.readline()\n"
        f"writer.write({(encoded_ready + chr(10)).encode('utf-8')!r})\n"
        f"{after_ready}",
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def test_v2_launch_spec_has_closed_absolute_process_surface(tmp_path: Path) -> None:
    executable = helper_script(tmp_path)
    spec = build_python_handler_launch_spec(
        executable,
        arguments=("--bounded-ipc",),
        cwd=tmp_path.resolve(),
        environment={"TMPDIR": str(tmp_path.resolve())},
    )

    options = spec.popen_kwargs()
    assert spec.argv == (str(executable), "--bounded-ipc")
    assert options["cwd"] == str(tmp_path.resolve())
    assert options["env"] == {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONHASHSEED": "0",
        "PYTHONUTF8": "1",
        "TMPDIR": str(tmp_path.resolve()),
    }
    assert options["stdin"] == subprocess.PIPE
    assert options["stdout"] == subprocess.PIPE
    assert options["stderr"] == subprocess.PIPE
    assert options["shell"] is False
    assert options["close_fds"] is True
    assert options["start_new_session"] is True
    assert "PATH" not in options["env"]


def test_v2_launch_spec_rejects_relative_executable_and_inherited_secrets(
    tmp_path: Path,
) -> None:
    with pytest.raises(GeneratedAppBackendError, match="absolute_executable"):
        build_python_handler_launch_spec(
            Path("handler-helper"), arguments=(), cwd=tmp_path.resolve()
        )

    executable = helper_script(tmp_path)
    with pytest.raises(GeneratedAppBackendError, match="environment_forbidden"):
        build_python_handler_launch_spec(
            executable,
            arguments=(),
            cwd=tmp_path.resolve(),
            environment={"AWS_SECRET_ACCESS_KEY": "secret"},
        )


@pytest.mark.skipif(os.name != "posix", reason="process-group lifecycle is POSIX")
def test_v2_supervisor_drains_stderr_and_stops_the_owned_process_group(
    tmp_path: Path,
) -> None:
    init = initialization(
        limits=PythonHandlerLimits(
            shutdown_grace_seconds=1,
            terminate_grace_seconds=1,
        )
    )
    spec = build_python_handler_launch_spec(
        helper_script(tmp_path, emitted_ready=ready_frame(init)),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=1,
        terminate_grace_seconds=1,
    )
    supervisor = PythonHandlerSupervisor(spec, initialization=init)

    identity = supervisor.launch()
    supervisor.confirm_ready(identity)
    assert supervisor.stop() == 0
    deadline = time.monotonic() + 1
    while b"helper-log" not in supervisor.stderr_tail and time.monotonic() < deadline:
        time.sleep(0.01)
    assert b"helper-log" in supervisor.stderr_tail
    assert b'"spoof":true' in supervisor.stdout_log_tail


@pytest.mark.skipif(os.name != "posix", reason="process-group lifecycle is POSIX")
def test_v2_supervisor_rejects_unbound_ready_output(tmp_path: Path) -> None:
    init = initialization(
        limits=PythonHandlerLimits(
            shutdown_grace_seconds=0,
            terminate_grace_seconds=0,
        )
    )
    spec = build_python_handler_launch_spec(
        helper_script(tmp_path, emitted_ready={"type": "ready"}),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    limiter = PythonHandlerCrashLimiter(
        effective_app_identity=IDENTITY,
        artifact_sha256="b" * 64,
        session_id=init.session_id,
        maximum_restarts=0,
        ledger_path=(tmp_path / "crashes.json").resolve(),
    )
    supervisor = PythonHandlerSupervisor(
        spec, initialization=init, crash_limiter=limiter
    )

    identity = supervisor.launch()
    with pytest.raises(GeneratedAppBackendError, match="ready_binding_mismatch"):
        supervisor.confirm_ready(identity)
    assert supervisor.process is not None
    assert supervisor.process.poll() is not None
    assert supervisor.last_restart_decision is not None
    assert supervisor.last_restart_decision.restart_allowed is False
    assert json.loads((tmp_path / "crashes.json").read_text())["last_incident"][
        "route"
    ] == "atlas"


def test_v2_supervisor_rejects_lifecycle_limit_binding_mismatch(
    tmp_path: Path,
) -> None:
    init = initialization()
    spec = build_python_handler_launch_spec(
        helper_script(tmp_path, emitted_ready=ready_frame(init)),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=1,
    )

    with pytest.raises(GeneratedAppBackendError, match="limit_binding_mismatch"):
        PythonHandlerSupervisor(spec, initialization=init)


@pytest.mark.skipif(os.name != "posix", reason="dedicated descriptor IPC is POSIX")
def test_v2_supervisor_exchanges_only_closed_correlated_frames(tmp_path: Path) -> None:
    init = initialization()
    result = {
        "type": "result",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0001",
        "result": {"title": "First"},
        "recovered": False,
    }
    spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(init),
            emitted_responses=(result,),
            serve_request=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
    )
    supervisor = PythonHandlerSupervisor(spec, initialization=init)
    identity = supervisor.launch()
    supervisor.confirm_ready(identity)

    responses = supervisor.exchange_request(
        {
            "type": "request",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "request_id": "request-handler-0001",
            "method": "notes.get",
            # Larger than a normal pipe buffer: the nonblocking writer must
            # complete partial writes while the helper drains the descriptor.
            "params": {"blob": "x" * 200_000},
            "mutation": False,
        }
    )

    assert responses == (result,)
    assert supervisor.stop() == 0
    assert b'"spoof":true' in supervisor.stdout_log_tail


@pytest.mark.skipif(os.name != "posix", reason="dedicated descriptor IPC is POSIX")
def test_v2_supervisor_cancel_path_and_request_timeout_are_bounded(
    tmp_path: Path,
) -> None:
    init = initialization()
    cancelled = {
        "type": "cancelled",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0002",
    }
    error = {
        "type": "error",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0002",
        "code": "LMXAPP-E-HANDLER-CANCELLED",
    }
    cancel_spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(init),
            emitted_responses=(cancelled, error),
            serve_request=True,
            wait_for_cancel=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
    )
    supervisor = PythonHandlerSupervisor(cancel_spec, initialization=init)
    identity = supervisor.launch()
    supervisor.confirm_ready(identity)
    outcome: list[tuple[dict[str, object], ...]] = []
    exchange = threading.Thread(
        target=lambda: outcome.append(
            supervisor.exchange_request(
                {
                    "type": "request",
                    "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                    "request_id": "request-handler-0002",
                    "method": "notes.get",
                    "params": {},
                    "mutation": False,
                }
            )
        )
    )
    exchange.start()
    time.sleep(0.05)
    supervisor.send_cancel("request-handler-0002")
    exchange.join(timeout=2)
    assert outcome == [(cancelled, error)]
    assert supervisor.stop() == 0

    timeout_init = initialization(
        limits=PythonHandlerLimits(request_timeout_seconds=1)
    )
    timeout_spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(timeout_init),
            serve_request=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
    )
    timed = PythonHandlerSupervisor(timeout_spec, initialization=timeout_init)
    timed_identity = timed.launch()
    timed.confirm_ready(timed_identity)
    with pytest.raises(GeneratedAppBackendError, match="request_timeout"):
        timed.exchange_request(
            {
                "type": "request",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": "request-handler-0003",
                "method": "notes.get",
                "params": {},
                "mutation": False,
            }
        )
    assert timed.process is not None and timed.process.poll() is not None


@pytest.mark.skipif(os.name != "posix", reason="dedicated descriptor IPC is POSIX")
def test_v2_request_deadline_covers_a_partial_pipe_write_and_forces_stop(
    tmp_path: Path,
) -> None:
    limits = PythonHandlerLimits(
        request_timeout_seconds=1,
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    init = initialization(limits=limits)
    spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(init),
            stall_after_ready=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    supervisor = PythonHandlerSupervisor(spec, initialization=init)
    identity = supervisor.launch()
    supervisor.confirm_ready(identity)

    started = time.monotonic()
    with pytest.raises(GeneratedAppBackendError, match="request_timeout"):
        supervisor.exchange_request(
            {
                "type": "request",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": "request-handler-0007",
                "method": "notes.get",
                "params": {"blob": "x" * 200_000},
                "mutation": False,
            }
        )

    assert time.monotonic() - started < 3
    assert supervisor.process is not None and supervisor.process.poll() is not None


@pytest.mark.skipif(os.name != "posix", reason="dedicated descriptor IPC is POSIX")
def test_v2_stop_does_not_wait_for_a_blocked_protocol_writer(
    tmp_path: Path,
) -> None:
    limits = PythonHandlerLimits(
        request_timeout_seconds=30,
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    init = initialization(limits=limits)
    spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(init),
            stall_after_ready=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    supervisor = PythonHandlerSupervisor(spec, initialization=init)
    identity = supervisor.launch()
    supervisor.confirm_ready(identity)
    failures: list[GeneratedAppBackendError] = []

    def exchange_large_request() -> None:
        try:
            supervisor.exchange_request(
                {
                    "type": "request",
                    "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                    "request_id": "request-handler-0009",
                    "method": "notes.get",
                    "params": {"blob": "x" * 200_000},
                    "mutation": False,
                }
            )
        except GeneratedAppBackendError as exc:
            failures.append(exc)

    exchange = threading.Thread(target=exchange_large_request)
    exchange.start()
    deadline = time.monotonic() + 2
    while not supervisor._stdin_lock.locked() and time.monotonic() < deadline:
        time.sleep(0.005)
    assert supervisor._stdin_lock.locked()

    started = time.monotonic()
    supervisor.stop()
    exchange.join(timeout=2)

    assert time.monotonic() - started < 2
    assert not exchange.is_alive()
    assert failures
    assert supervisor.process is not None and supervisor.process.poll() is not None


@pytest.mark.skipif(os.name != "posix", reason="dedicated descriptor IPC is POSIX")
def test_v2_supervisor_rejects_an_unrequested_cancel_ack(
    tmp_path: Path,
) -> None:
    init = initialization(
        limits=PythonHandlerLimits(
            shutdown_grace_seconds=0,
            terminate_grace_seconds=0,
        )
    )
    cancelled = {
        "type": "cancelled",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0008",
    }
    result = {
        "type": "result",
        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
        "request_id": "request-handler-0008",
        "result": None,
        "recovered": False,
    }
    spec = build_python_handler_launch_spec(
        helper_script(
            tmp_path,
            emitted_ready=ready_frame(init),
            emitted_responses=(cancelled, result),
            serve_request=True,
        ),
        arguments=(),
        cwd=tmp_path.resolve(),
        shutdown_grace_seconds=0,
        terminate_grace_seconds=0,
    )
    supervisor = PythonHandlerSupervisor(spec, initialization=init)
    identity = supervisor.launch()
    supervisor.confirm_ready(identity)

    with pytest.raises(GeneratedAppBackendError, match="cancel_ack_invalid"):
        supervisor.exchange_request(
            {
                "type": "request",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": "request-handler-0008",
                "method": "notes.get",
                "params": {},
                "mutation": False,
            }
        )
    assert supervisor.process is not None and supervisor.process.poll() is not None


@pytest.mark.skipif(os.name != "posix", reason="process-group cleanup is POSIX")
def test_spawn_is_cleaned_up_when_process_identity_capture_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    init = initialization()
    spec = build_python_handler_launch_spec(
        helper_script(tmp_path, emitted_ready=ready_frame(init)),
        arguments=(),
        cwd=tmp_path.resolve(),
    )
    spawned: list[subprocess.Popen[bytes]] = []

    def launch_process(**kwargs):
        process = subprocess.Popen(**kwargs)
        spawned.append(process)
        return process

    def fail_identity(*_args, **_kwargs):
        raise GeneratedAppBackendError("identity_probe_failed")

    monkeypatch.setattr(backend_module, "_process_identity", fail_identity)
    supervisor = PythonHandlerSupervisor(
        spec,
        initialization=init,
        popen_factory=launch_process,
    )
    with pytest.raises(GeneratedAppBackendError, match="launch_failed"):
        supervisor.launch()
    assert spawned and spawned[0].poll() is not None


def test_repeated_crash_signature_emits_one_structured_atlas_incident(
    tmp_path: Path,
) -> None:
    ledger = (tmp_path / "crashes.json").resolve()
    limiter = PythonHandlerCrashLimiter(
        effective_app_identity=IDENTITY,
        artifact_sha256="b" * 64,
        session_id="handler-session-0001",
        maximum_restarts=2,
        window_seconds=60,
        ledger_path=ledger,
    )

    first = limiter.record_crash(exit_code=2, stderr_tail=b"same", observed_at=1)
    second = limiter.record_crash(exit_code=2, stderr_tail=b"same", observed_at=2)
    reopened = PythonHandlerCrashLimiter(
        effective_app_identity=IDENTITY,
        artifact_sha256="b" * 64,
        session_id="handler-session-0001",
        maximum_restarts=2,
        window_seconds=60,
        ledger_path=ledger,
    )
    capped = reopened.record_crash(
        exit_code=2, stderr_tail=b"same", observed_at=3
    )

    assert first.restart_allowed is True and first.incident is None
    assert second.restart_allowed is True and second.incident is None
    assert capped.restart_allowed is False
    assert capped.incident is not None
    assert capped.incident.to_dict() == {
        "schema_version": 1,
        "kind": "python_handler_restart_intensity",
        "route": "atlas",
        "code": "LMXAPP-E-HANDLER-RESTART-INTENSITY",
        "effective_app_identity": IDENTITY,
        "artifact_sha256": "b" * 64,
        "session_id": "handler-session-0001",
        "signature": capped.incident.signature,
        "observations": 3,
        "window_seconds": 60,
        "emitted_at": capped.incident.emitted_at,
    }


def test_different_crash_signatures_do_not_share_the_restart_cap() -> None:
    limiter = PythonHandlerCrashLimiter(
        effective_app_identity=IDENTITY,
        artifact_sha256="b" * 64,
        session_id="handler-session-0001",
        maximum_restarts=1,
    )
    assert limiter.record_crash(exit_code=1, stderr_tail=b"one").restart_allowed
    assert limiter.record_crash(exit_code=2, stderr_tail=b"two").restart_allowed
