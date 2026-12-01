"""Durable supervisor for the closed ``python-stdlib-web-v1`` runtime.

The package supplies data and Python source only.  This trusted controller
chooses every executable, argument shape, injected variable, port, token, and
shutdown action.  Session state intentionally stores a token digest, never the
bearer token itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import queue
import runpy
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener
import uuid

import psutil

from localmaxxing_lmxapp.generated_app_profiles import (
    LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
    PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
    PythonStdlibWebRuntimePlan,
)
from .generated_app_data import (
    GeneratedAppDataError,
    generated_app_data_directory,
    prepare_generated_app_data,
)
from .generated_app_gateway import (
    GeneratedAppGatewayError,
    GeneratedAppLoopbackGateway,
)
from .generated_app_runtime import (
    GeneratedAppRuntimeError,
    prepare_generated_app_runtime,
)
from .python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerProtocolError,
    decode_python_handler_frame,
    encode_python_handler_frame,
)
from localmaxxing_shared.paths import (
    generated_app_cache_root,
    generated_app_data_root,
    generated_app_runtime_root,
)
from localmaxxing_shared.project_layout import discover_project_root


GENERATED_BACKEND_STATE_SCHEMA_VERSION = 2
GENERATED_BACKEND_RUNTIME_LAYOUT_VERSION = "v1"
SUPERVISOR_TOKEN_VARIABLE = "LOCALMAXXING_GENERATED_BACKEND_TOKEN"
MAX_HEALTH_RESPONSE_BYTES = 64 * 1024
TERMINAL_STATUSES = frozenset(
    {"closed", "crashed", "failed", "parent_exited", "supervisor_lost"}
)
GATEWAY_LAUNCH_PLAN_SCHEMAS = frozenset(
    {
        LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
        PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
    }
)


class GeneratedAppBackendError(ValueError):
    """A typed generated-backend launch or reconciliation failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedBackendProcessIdentity:
    pid: int
    birth_time: float

    def __post_init__(self) -> None:
        if type(self.pid) is not int or self.pid < 1:
            raise GeneratedAppBackendError("invalid_process_pid", field="pid")
        if type(self.birth_time) not in (int, float) or self.birth_time <= 0:
            raise GeneratedAppBackendError(
                "invalid_process_birth_time", field="birth_time"
            )

    def to_dict(self) -> dict[str, object]:
        return {"pid": self.pid, "birth_time": self.birth_time}


@dataclass(frozen=True)
class GeneratedAppBackendSession:
    session_id: str
    app_id: str
    artifact_sha256: str
    cache_reused: bool
    origin: str
    bearer_token: str
    state_path: Path
    supervisor: GeneratedBackendProcessIdentity
    backend: GeneratedBackendProcessIdentity

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "session_id": self.session_id,
            "app_id": self.app_id,
            "artifact_sha256": self.artifact_sha256,
            "cache_reused": self.cache_reused,
            "origin": self.origin,
            "bearer_token": self.bearer_token,
            "state_path": str(self.state_path),
            "supervisor": self.supervisor.to_dict(),
            "backend": self.backend.to_dict(),
        }


def start_generated_app_backend(
    artifact_path: Path,
    *,
    parent_pid: int,
    project_root: Path | None = None,
    runtime_root: Path | None = None,
    cache_root: Path | None = None,
    data_root: Path | None = None,
    core_command: Sequence[str] | None = None,
) -> GeneratedAppBackendSession:
    """Launch a detached guardian and wait for authenticated readiness."""

    storage_project_root = _generated_app_storage_project_root(
        artifact_path=artifact_path,
        project_root=project_root,
        runtime_root=runtime_root,
    )
    selected_cache_root = (
        Path(cache_root)
        if cache_root is not None
        else generated_app_cache_root(storage_project_root)
    )
    selected_data_root = (
        Path(data_root)
        if data_root is not None
        else generated_app_data_root(storage_project_root)
    )
    runtime = prepare_generated_app_runtime(
        artifact_path,
        project_root=storage_project_root,
        cache_root=selected_cache_root,
    )
    plan = runtime.plan
    if not isinstance(plan.runtime, PythonStdlibWebRuntimePlan):
        raise GeneratedAppBackendError(
            "python_runtime_required", field="runtime_profile"
        )
    owner = _process_identity(parent_pid, field="parent_pid")
    launcher = _process_identity(os.getpid(), field="launcher_pid")
    root = _private_runtime_root(
        runtime_root
        if runtime_root is not None
        else generated_app_runtime_root(storage_project_root)
    )
    _reconcile_prior_sessions(root, plan.app_id)
    session_id = str(uuid.uuid4())
    session_dir = _private_descendant_directory(
        root,
        PurePosixPath(
            GENERATED_BACKEND_RUNTIME_LAYOUT_VERSION,
            plan.app_id,
            runtime.artifact_sha256,
            session_id,
        ),
    )
    data_dir = generated_app_data_directory(
        plan.app_id,
        project_root=storage_project_root,
        data_root=selected_data_root,
    )
    state_path = session_dir / "state.json"
    token = secrets.token_urlsafe(32)
    port = _ephemeral_port(plan.runtime.start.bind_host)
    backend_port = (
        _ephemeral_port(plan.runtime.start.bind_host)
        if plan.schema_version in GATEWAY_LAUNCH_PLAN_SCHEMAS
        else port
    )
    origin = f"http://{plan.runtime.start.bind_host}:{port}"
    initial = _base_state(
        session_id=session_id,
        app_id=plan.app_id,
        artifact_path=runtime.canonical_artifact_path,
        artifact_sha256=runtime.artifact_sha256,
        cache_path=runtime.cache_path,
        data_dir=data_dir,
        origin=origin,
        token=token,
        data_schema_version=plan.data_schema_version,
        migration_count=len(plan.data_migrations),
        owner=owner,
        launcher=launcher,
    )
    _write_state(state_path, initial)

    command = list(core_command or _trusted_core_command())
    command.extend(
        [
            "app-backend-supervise",
            str(runtime.canonical_artifact_path),
            "--expected-sha256",
            runtime.artifact_sha256,
            "--state-path",
            str(state_path),
            "--parent-pid",
            str(owner.pid),
            "--parent-birth-time",
            repr(owner.birth_time),
            "--port",
            str(port),
            "--backend-port",
            str(backend_port),
            "--runtime-root",
            str(root),
            "--cache-root",
            str(selected_cache_root),
            "--data-root",
            str(selected_data_root),
        ]
    )
    environment = _supervisor_environment(token, runtime_root=root)
    try:
        process = subprocess.Popen(
            command,
            cwd=str(runtime.content_root_path),
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except (OSError, ValueError) as exc:
        failed = _transition_state(initial, "failed", reason="supervisor_launch_failed")
        _write_state(state_path, failed)
        raise GeneratedAppBackendError("supervisor_launch_failed") from exc

    deadline = time.monotonic() + plan.runtime.health.timeout_seconds + 5
    while time.monotonic() < deadline:
        state = _read_state(state_path, root=root)
        status = state["status"]
        if status == "ready":
            supervisor = _identity_from_state(state, "supervisor")
            backend = _identity_from_state(state, "backend")
            if not _identity_alive(supervisor) or not _identity_alive(backend):
                break
            return GeneratedAppBackendSession(
                session_id=session_id,
                app_id=plan.app_id,
                artifact_sha256=runtime.artifact_sha256,
                cache_reused=runtime.cache_reused,
                origin=origin,
                bearer_token=token,
                state_path=state_path,
                supervisor=supervisor,
                backend=backend,
            )
        if status in TERMINAL_STATUSES:
            raise GeneratedAppBackendError(
                str(state.get("reason") or "backend_start_failed")
            )
        if process.poll() is not None:
            break
        time.sleep(0.05)
    stop_generated_app_backend(state_path, runtime_root=root, timeout_seconds=2)
    raise GeneratedAppBackendError("backend_readiness_timeout")


def supervise_generated_app_backend(
    artifact_path: Path,
    *,
    expected_sha256: str,
    state_path: Path,
    parent: GeneratedBackendProcessIdentity,
    port: int,
    backend_port: int,
    runtime_root: Path | None = None,
    cache_root: Path | None = None,
    data_root: Path | None = None,
    core_command: Sequence[str] | None = None,
) -> int:
    """Own one backend until close, owner loss, or backend crash."""

    root = _runtime_root_for_state_path(state_path, runtime_root)
    state = _read_state(state_path, root=root)
    if state["artifact_sha256"] != expected_sha256:
        raise GeneratedAppBackendError(
            "artifact_digest_mismatch", field="expected_sha256"
        )
    if _identity_from_state(state, "owner") != parent:
        raise GeneratedAppBackendError("parent_identity_mismatch", field="parent")
    token = os.environ.pop(SUPERVISOR_TOKEN_VARIABLE, "")
    if len(token) < 32 or hashlib.sha256(token.encode()).hexdigest() != state["token_sha256"]:
        raise GeneratedAppBackendError("supervisor_token_missing", field="environment")
    runtime = prepare_generated_app_runtime(
        artifact_path,
        cache_root=cache_root,
        expected_artifact_sha256=expected_sha256,
    )
    plan = runtime.plan
    if not isinstance(plan.runtime, PythonStdlibWebRuntimePlan):
        raise GeneratedAppBackendError(
            "python_runtime_required", field="runtime_profile"
        )
    if str(runtime.cache_path) != state["cache_path"]:
        raise GeneratedAppBackendError("cache_binding_mismatch", field="cache_path")
    uses_gateway = plan.schema_version in GATEWAY_LAUNCH_PLAN_SCHEMAS
    if uses_gateway and backend_port == port:
        raise GeneratedAppBackendError(
            "distinct_gateway_port_required", field="backend_port"
        )
    if not uses_gateway and backend_port != port:
        raise GeneratedAppBackendError(
            "legacy_backend_port_mismatch", field="backend_port"
        )
    supervisor = _process_identity(os.getpid(), field="supervisor_pid")
    state = _transition_state(
        state,
        "migrating",
        supervisor=supervisor.to_dict(),
        lineage=_lineage(state, supervisor=supervisor),
    )
    _write_state(state_path, state)
    try:
        prepared_data = prepare_generated_app_data(
            runtime,
            data_root=data_root,
            expected_data_dir=Path(state["data_dir"]),
        )
    except GeneratedAppDataError as exc:
        _write_state(
            state_path,
            _transition_state(state, "failed", reason=exc.reason),
        )
        return 1
    state = _transition_state(
        state,
        "starting",
        data_schema_version=prepared_data.schema_version,
        migration_count=len(prepared_data.applied_migrations),
        migration_state_sha256=prepared_data.metadata_sha256,
    )
    _write_state(state_path, state)
    child_command = list(core_command or _trusted_core_command())
    child_command.extend(
        [
            "app-backend-child",
            str(runtime.canonical_artifact_path),
            "--expected-sha256",
            expected_sha256,
            "--cache-root",
            str(cache_root or runtime.cache_path.parents[1]),
        ]
    )
    environment = _backend_environment(
        plan.runtime,
        port=backend_port,
        token=None if uses_gateway else token,
        data_dir=Path(state["data_dir"]),
        parent_pid=supervisor.pid,
        extra_python_path=_installed_app_python_path(runtime.cache_path, runtime.artifact_sha256),
    )
    try:
        backend_process = subprocess.Popen(
            child_command,
            cwd=str(runtime.content_root_path),
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
        backend = _process_identity(backend_process.pid, field="backend_pid")
    except (OSError, ValueError, GeneratedAppBackendError) as exc:
        _write_state(
            state_path,
            _transition_state(state, "failed", reason="backend_launch_failed"),
        )
        raise GeneratedAppBackendError("backend_launch_failed") from exc

    state = _transition_state(
        state,
        "health_check",
        backend=backend.to_dict(),
        lineage=_lineage(state, supervisor=supervisor, backend=backend),
    )
    _write_state(state_path, state)
    stop_requested = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop_requested.set()

    previous_term = signal.signal(signal.SIGTERM, request_stop)
    previous_int = signal.signal(signal.SIGINT, request_stop)
    gateway: GeneratedAppLoopbackGateway | None = None
    try:
        _wait_for_health(
            backend_process,
            plan.runtime,
            origin=f"http://{plan.runtime.start.bind_host}:{backend_port}",
            token=None if uses_gateway else token,
            stop_requested=stop_requested,
        )
        if uses_gateway:
            gateway = GeneratedAppLoopbackGateway(
                bind_host=plan.runtime.start.bind_host,
                public_port=port,
                backend_host=plan.runtime.start.bind_host,
                backend_port=backend_port,
                token=token,
                session_id=str(state["session_id"]),
            )
            gateway.start()
            _wait_for_health(
                backend_process,
                plan.runtime,
                origin=state["origin"],
                token=token,
                stop_requested=stop_requested,
            )
        state = _transition_state(state, "ready")
        _write_state(state_path, state)
        while True:
            returncode = backend_process.poll()
            if returncode is not None:
                _write_state(
                    state_path,
                    _transition_state(
                        state,
                        "crashed",
                        reason="backend_exited",
                        backend_exit_code=returncode,
                    ),
                )
                return 2
            if stop_requested.is_set():
                _stop_backend_process(
                    backend_process,
                    backend,
                    grace_seconds=plan.runtime.shutdown.grace_seconds,
                )
                _write_state(
                    state_path,
                    _transition_state(state, "closed", reason="host_closed"),
                )
                return 0
            if not _identity_alive(parent):
                _stop_backend_process(
                    backend_process,
                    backend,
                    grace_seconds=plan.runtime.shutdown.grace_seconds,
                )
                _write_state(
                    state_path,
                    _transition_state(
                        state, "parent_exited", reason="owner_process_exited"
                    ),
                )
                return 0
            time.sleep(0.1)
    except (GeneratedAppBackendError, GeneratedAppGatewayError) as exc:
        _stop_backend_process(
            backend_process,
            backend,
            grace_seconds=plan.runtime.shutdown.grace_seconds,
        )
        _write_state(
            state_path,
            _transition_state(state, "failed", reason=exc.reason),
        )
        return 1
    finally:
        if gateway is not None:
            gateway.close()
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGINT, previous_int)


def run_generated_app_backend_child(
    artifact_path: Path,
    *,
    expected_sha256: str,
    cache_root: Path | None = None,
) -> int:
    """Execute only the sealed backend entry selected by the compiled plan."""

    runtime = prepare_generated_app_runtime(
        artifact_path,
        cache_root=cache_root,
        expected_artifact_sha256=expected_sha256,
    )
    if not isinstance(runtime.plan.runtime, PythonStdlibWebRuntimePlan):
        raise GeneratedAppBackendError(
            "python_runtime_required", field="runtime_profile"
        )
    relative = PurePosixPath(runtime.plan.runtime.backend_entry_path)
    entry = runtime.content_root_path.joinpath(*relative.parts)
    try:
        resolved = entry.resolve(strict=True)
        resolved.relative_to(runtime.content_root_path)
    except (OSError, RuntimeError, ValueError) as exc:
        raise GeneratedAppBackendError(
            "backend_entry_cache_escape", field="backend_entry_path"
        ) from exc
    metadata = resolved.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppBackendError(
            "backend_entry_regular_file_required", field="backend_entry_path"
        )
    sys.argv = [str(resolved)]
    os.environ.pop("LOCALMAXXING_HOME", None)
    if runtime.plan.schema_version in GATEWAY_LAUNCH_PLAN_SCHEMAS:
        os.environ.pop(runtime.plan.runtime.start.token_variable, None)
    sys.path.insert(0, str(resolved.parent))
    try:
        runpy.run_path(str(resolved), run_name="__main__")
    finally:
        if sys.path and sys.path[0] == str(resolved.parent):
            sys.path.pop(0)
    return 0


def stop_generated_app_backend(
    state_path: Path,
    *,
    runtime_root: Path | None = None,
    timeout_seconds: float = 8.0,
) -> dict[str, Any]:
    """Stop a recorded supervisor without ever signaling a reused PID."""

    root = _runtime_root_for_state_path(state_path, runtime_root)
    state = _read_state(state_path, root=root)
    supervisor = _optional_identity_from_state(state, "supervisor")
    if supervisor is not None and _identity_alive(supervisor):
        _signal_identity(supervisor, signal.SIGTERM, process_group=True)
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    while time.monotonic() < deadline:
        time.sleep(0.05)
        state = _read_state(state_path, root=root)
        if state["status"] in TERMINAL_STATUSES:
            backend = _optional_identity_from_state(state, "backend")
            supervisor = _optional_identity_from_state(state, "supervisor")
            if (
                (backend is None or not _identity_alive(backend))
                and (supervisor is None or not _identity_alive(supervisor))
            ):
                return state
    state = reconcile_generated_app_backend(state_path, runtime_root=root)
    supervisor = _optional_identity_from_state(state, "supervisor")
    if supervisor is not None and _identity_alive(supervisor):
        _terminate_identity(supervisor, grace_seconds=1.0, process_group=True)
    backend = _optional_identity_from_state(state, "backend")
    if backend is not None and _identity_alive(backend):
        _terminate_identity(backend, grace_seconds=1.0, process_group=True)
    return _read_state(state_path, root=root)


def reconcile_generated_app_backend(
    state_path: Path, *, runtime_root: Path | None = None
) -> dict[str, Any]:
    """Repair stale lifecycle state and remove an identity-matched orphan."""

    root = _runtime_root_for_state_path(state_path, runtime_root)
    state = _read_state(state_path, root=root)
    supervisor = _optional_identity_from_state(state, "supervisor")
    backend = _optional_identity_from_state(state, "backend")
    supervisor_alive = supervisor is not None and _identity_alive(supervisor)
    backend_alive = backend is not None and _identity_alive(backend)
    if not supervisor_alive and backend_alive and backend is not None:
        _terminate_identity(backend, grace_seconds=1.0, process_group=True)
        state = _transition_state(
            state, "supervisor_lost", reason="orphan_backend_reconciled"
        )
        _write_state(Path(state_path), state)
    elif state["status"] not in TERMINAL_STATUSES and not backend_alive:
        state = _transition_state(
            state, "crashed", reason="backend_identity_not_live"
        )
        _write_state(Path(state_path), state)
    return state


def _wait_for_health(
    process: subprocess.Popen[bytes],
    runtime: PythonStdlibWebRuntimePlan,
    *,
    origin: str,
    token: str | None,
    stop_requested: threading.Event,
) -> None:
    deadline = time.monotonic() + runtime.health.timeout_seconds
    opener = build_opener(ProxyHandler({}))
    while time.monotonic() < deadline:
        if stop_requested.is_set():
            raise GeneratedAppBackendError("backend_start_cancelled")
        if process.poll() is not None:
            raise GeneratedAppBackendError("backend_exited_before_ready")
        headers = {
            "Accept": "application/json",
            "Origin": origin,
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            origin + runtime.health.path,
            method="GET",
            headers=headers,
        )
        try:
            with opener.open(request, timeout=0.5) as response:
                content_type = response.headers.get_content_type()
                data = response.read(MAX_HEALTH_RESPONSE_BYTES + 1)
                if len(data) > MAX_HEALTH_RESPONSE_BYTES:
                    raise GeneratedAppBackendError("health_response_too_large")
                payload = json.loads(data.decode("utf-8"))
                if (
                    response.status == runtime.health.expected_status
                    and content_type == runtime.health.expected_content_type
                    and isinstance(payload, dict)
                    and payload.get(runtime.health.ready_field)
                    == runtime.health.ready_value
                ):
                    return
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass
        time.sleep(0.05)
    raise GeneratedAppBackendError("backend_readiness_timeout")


def _installed_app_python_path(cache_path: Path, artifact_sha256: str) -> str:
    """Site packages for this artifact, beside the sealed cache rather than inside it."""
    if not artifact_sha256 or any(token in artifact_sha256 for token in ("/", "\\", "..")):
        return ""
    from .app_package_env import site_packages
    return site_packages(Path(cache_path).parent / "app-env" / artifact_sha256)


def _backend_environment(
    runtime: PythonStdlibWebRuntimePlan,
    *,
    port: int,
    token: str | None,
    data_dir: Path,
    parent_pid: int,
    extra_python_path: str = "",
) -> dict[str, str]:
    temp_directory = _private_directory(data_dir / "tmp")
    environment = {
        "HOME": str(data_dir),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PATH": os.defpath,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "TMPDIR": str(temp_directory),
        runtime.start.host_variable: runtime.start.bind_host,
        runtime.start.port_variable: str(port),
        runtime.start.data_directory_variable: str(data_dir),
        runtime.start.parent_pid_variable: str(parent_pid),
    }
    if extra_python_path:
        environment["PYTHONPATH"] = extra_python_path
    if token is not None:
        environment[runtime.start.token_variable] = token
    return environment


def _supervisor_environment(token: str, *, runtime_root: Path) -> dict[str, str]:
    sandbox = _private_directory(runtime_root / "sandbox")
    home = _private_directory(sandbox / "home")
    temp_directory = _private_directory(sandbox / "tmp")
    allowed = ("LANG", "LC_ALL")
    environment = {
        key: os.environ[key]
        for key in allowed
        if key in os.environ and os.environ[key]
    }
    environment["HOME"] = str(home)
    environment["PATH"] = os.defpath
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["TMPDIR"] = str(temp_directory)
    environment[SUPERVISOR_TOKEN_VARIABLE] = token
    return environment


def _trusted_core_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [
        sys.executable,
        "-c",
        (
            "from localmaxxing_runtime_core.runtime_cli import main; "
            "raise SystemExit(main())"
        ),
    ]


def _base_state(
    *,
    session_id: str,
    app_id: str,
    artifact_path: Path,
    artifact_sha256: str,
    cache_path: Path,
    data_dir: Path,
    origin: str,
    token: str,
    data_schema_version: int,
    migration_count: int,
    owner: GeneratedBackendProcessIdentity,
    launcher: GeneratedBackendProcessIdentity,
) -> dict[str, Any]:
    now = _utc_now()
    return {
        "schema_version": GENERATED_BACKEND_STATE_SCHEMA_VERSION,
        "revision": 1,
        "session_id": session_id,
        "app_id": app_id,
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "cache_path": str(cache_path),
        "data_dir": str(data_dir),
        "origin": origin,
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        "data_schema_version": data_schema_version,
        "migration_count": migration_count,
        "migration_state_sha256": None,
        "status": "launching",
        "reason": None,
        "backend_exit_code": None,
        "owner": owner.to_dict(),
        "launcher": launcher.to_dict(),
        "supervisor": None,
        "backend": None,
        "lineage": [{"role": "owner", **owner.to_dict()}, {"role": "launcher", **launcher.to_dict()}],
        "started_at": now,
        "updated_at": now,
    }


def _transition_state(
    state: Mapping[str, Any], status: str, **updates: object
) -> dict[str, Any]:
    selected = dict(state)
    selected.update(updates)
    selected["status"] = status
    selected["revision"] = int(state.get("revision", 0)) + 1
    selected["updated_at"] = _utc_now()
    return selected


def _lineage(
    state: Mapping[str, Any],
    *,
    supervisor: GeneratedBackendProcessIdentity,
    backend: GeneratedBackendProcessIdentity | None = None,
) -> list[dict[str, object]]:
    lineage = [dict(item) for item in state.get("lineage", []) if isinstance(item, dict)]
    lineage = [item for item in lineage if item.get("role") not in {"supervisor", "backend"}]
    lineage.append({"role": "supervisor", **supervisor.to_dict()})
    if backend is not None:
        lineage.append({"role": "backend", **backend.to_dict()})
    return lineage


def _write_state(path: Path, state: Mapping[str, Any]) -> None:
    parent = _private_directory(path.parent)
    encoded = (json.dumps(state, sort_keys=True, indent=2) + "\n").encode()
    descriptor, temporary = tempfile.mkstemp(prefix=".state-", dir=parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _read_state(path: Path, *, root: Path) -> dict[str, Any]:
    selected = Path(path).expanduser()
    if not selected.is_absolute():
        raise GeneratedAppBackendError("absolute_state_path_required", field="state_path")
    try:
        selected.relative_to(root)
        metadata = selected.lstat()
        resolved = selected.resolve(strict=True)
        resolved.relative_to(root)
    except (ValueError, OSError) as exc:
        raise GeneratedAppBackendError("state_path_outside_runtime_root", field="state_path") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppBackendError("regular_state_file_required", field="state_path")
    try:
        value = json.loads(selected.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GeneratedAppBackendError("invalid_backend_state", field="state_path") from exc
    legacy_required = {
        "schema_version", "revision", "session_id", "app_id", "artifact_path",
        "artifact_sha256", "cache_path", "data_dir", "origin", "token_sha256",
        "status", "reason", "backend_exit_code", "owner", "launcher",
        "supervisor", "backend", "lineage", "started_at", "updated_at",
    }
    required = legacy_required | {
        "data_schema_version", "migration_count", "migration_state_sha256"
    }
    if not isinstance(value, dict):
        raise GeneratedAppBackendError("invalid_backend_state", field="state_path")
    if value.get("schema_version") == 1 and set(value) == legacy_required:
        value["schema_version"] = GENERATED_BACKEND_STATE_SCHEMA_VERSION
        value["data_schema_version"] = 0
        value["migration_count"] = 0
        value["migration_state_sha256"] = None
    elif set(value) != required:
        raise GeneratedAppBackendError("invalid_backend_state", field="state_path")
    if value.get("schema_version") != GENERATED_BACKEND_STATE_SCHEMA_VERSION:
        raise GeneratedAppBackendError("unsupported_backend_state", field="schema_version")
    return value


def _private_runtime_root(value: Path | None) -> Path:
    return _private_directory(
        Path(value).expanduser() if value is not None else generated_app_runtime_root()
    )


def _runtime_root_for_state_path(
    state_path: Path,
    runtime_root: Path | None,
) -> Path:
    if runtime_root is not None:
        return _private_runtime_root(runtime_root)
    selected = Path(state_path).expanduser()
    if not selected.is_absolute() or selected.name != "state.json":
        raise GeneratedAppBackendError(
            "absolute_state_path_required", field="state_path"
        )
    try:
        layout_directory = selected.parents[3]
        if layout_directory.name != GENERATED_BACKEND_RUNTIME_LAYOUT_VERSION:
            raise IndexError
    except IndexError as exc:
        raise GeneratedAppBackendError(
            "state_path_outside_runtime_root", field="state_path"
        ) from exc
    return _private_runtime_root(layout_directory.parent)


def _generated_app_storage_project_root(
    *,
    artifact_path: Path,
    project_root: Path | None,
    runtime_root: Path | None,
) -> Path:
    if project_root is not None:
        return Path(project_root).expanduser().resolve()
    if runtime_root is not None:
        return Path(runtime_root).expanduser().resolve().parent
    return discover_project_root(artifact_path)


def _private_directory(path: Path) -> Path:
    selected = Path(path).expanduser()
    if not selected.is_absolute():
        selected = selected.resolve()
    selected.mkdir(parents=True, mode=0o700, exist_ok=True)
    metadata = selected.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise GeneratedAppBackendError("private_directory_required", field=str(selected))
    os.chmod(selected, 0o700)
    return selected.resolve(strict=True)


def _private_descendant_directory(root: Path, relative: PurePosixPath) -> Path:
    if relative.is_absolute() or not relative.parts or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise GeneratedAppBackendError(
            "unsafe_runtime_directory", field=relative.as_posix()
        )
    current = root
    for part in relative.parts:
        selected = current / part
        try:
            metadata = selected.lstat()
        except FileNotFoundError:
            try:
                selected.mkdir(mode=0o700)
                metadata = selected.lstat()
            except OSError as exc:
                raise GeneratedAppBackendError(
                    "runtime_directory_unavailable", field=relative.as_posix()
                ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise GeneratedAppBackendError(
                "private_directory_required", field=str(selected)
            )
        os.chmod(selected, 0o700)
        current = selected
    return current


def _process_identity(pid: int, *, field: str) -> GeneratedBackendProcessIdentity:
    try:
        return GeneratedBackendProcessIdentity(pid, float(psutil.Process(pid).create_time()))
    except (psutil.Error, OSError, TypeError, ValueError) as exc:
        raise GeneratedAppBackendError("process_identity_unavailable", field=field) from exc


def _identity_from_state(state: Mapping[str, Any], field: str) -> GeneratedBackendProcessIdentity:
    identity = _optional_identity_from_state(state, field)
    if identity is None:
        raise GeneratedAppBackendError("process_identity_missing", field=field)
    return identity


def _optional_identity_from_state(
    state: Mapping[str, Any], field: str
) -> GeneratedBackendProcessIdentity | None:
    value = state.get(field)
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"pid", "birth_time"}:
        raise GeneratedAppBackendError("invalid_process_identity", field=field)
    return GeneratedBackendProcessIdentity(value["pid"], value["birth_time"])


def _identity_alive(identity: GeneratedBackendProcessIdentity) -> bool:
    try:
        process = psutil.Process(identity.pid)
        return (
            abs(float(process.create_time()) - identity.birth_time) <= 0.01
            and process.is_running()
            and process.status() != psutil.STATUS_ZOMBIE
        )
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except (psutil.AccessDenied, psutil.Error, OSError):
        return True


def _signal_identity(
    identity: GeneratedBackendProcessIdentity, sig: int, *, process_group: bool
) -> bool:
    if not _identity_alive(identity):
        return False
    try:
        if process_group and os.name == "posix" and os.getpgid(identity.pid) == identity.pid:
            os.killpg(identity.pid, sig)
        else:
            os.kill(identity.pid, sig)
        return True
    except (OSError, ProcessLookupError):
        return False


def _terminate_identity(
    identity: GeneratedBackendProcessIdentity, *, grace_seconds: float, process_group: bool
) -> None:
    _signal_identity(identity, signal.SIGTERM, process_group=process_group)
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline and _identity_alive(identity):
        time.sleep(0.05)
    if _identity_alive(identity):
        _signal_identity(identity, signal.SIGKILL, process_group=process_group)


def _stop_backend_process(
    process: subprocess.Popen[bytes],
    identity: GeneratedBackendProcessIdentity,
    *,
    grace_seconds: float,
) -> None:
    _terminate_identity(identity, grace_seconds=grace_seconds, process_group=True)
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        _signal_identity(identity, signal.SIGKILL, process_group=True)


def _reconcile_prior_sessions(root: Path, app_id: str) -> None:
    app_root = root / GENERATED_BACKEND_RUNTIME_LAYOUT_VERSION / app_id
    if not app_root.exists():
        return
    for state_path in sorted(app_root.glob("*/*/state.json")):
        try:
            state = _read_state(state_path, root=root)
            if state["status"] not in TERMINAL_STATUSES:
                stop_generated_app_backend(state_path, runtime_root=root, timeout_seconds=2)
            else:
                reconcile_generated_app_backend(state_path, runtime_root=root)
        except GeneratedAppBackendError:
            continue


def _ephemeral_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((host, 0))
        return int(listener.getsockname()[1])


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# V2 is intentionally additive.  It never calls the V1 loopback gateway above.
PYTHON_HANDLER_ENVIRONMENT_KEYS = frozenset(
    {"LANG", "LC_ALL", "PYTHONHASHSEED", "PYTHONUTF8", "TMPDIR"}
)
PYTHON_HANDLER_MAX_STDERR_BYTES = 256 * 1024
PYTHON_HANDLER_STOP_WRITE_GRACE_SECONDS = 0.05


@dataclass(frozen=True)
class PythonHandlerLaunchSpec:
    executable: Path
    arguments: tuple[str, ...]
    cwd: Path
    environment: tuple[tuple[str, str], ...]
    ready_timeout_seconds: int
    shutdown_grace_seconds: int
    terminate_grace_seconds: int

    @property
    def argv(self) -> tuple[str, ...]:
        return (str(self.executable), *self.arguments)

    @property
    def env(self) -> dict[str, str]:
        return dict(self.environment)

    def popen_kwargs(self) -> dict[str, object]:
        """Return the entire closed process launch surface."""

        return {
            "args": list(self.argv),
            "cwd": str(self.cwd),
            "env": self.env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
            "close_fds": True,
            "start_new_session": True,
            "bufsize": 0,
        }


def build_python_handler_launch_spec(
    executable: Path,
    *,
    arguments: Sequence[str],
    cwd: Path,
    environment: Mapping[str, str] | None = None,
    ready_timeout_seconds: int = 20,
    shutdown_grace_seconds: int = 3,
    terminate_grace_seconds: int = 2,
) -> PythonHandlerLaunchSpec:
    """Build a no-shell, no-network-transport V2 helper launch contract."""

    selected_executable = Path(executable)
    if not selected_executable.is_absolute():
        raise GeneratedAppBackendError(
            "python_handler_absolute_executable_required", field="executable"
        )
    try:
        executable_metadata = selected_executable.lstat()
        resolved_executable = selected_executable.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppBackendError(
            "python_handler_executable_unavailable", field="executable"
        ) from exc
    if (
        stat.S_ISLNK(executable_metadata.st_mode)
        or not stat.S_ISREG(executable_metadata.st_mode)
        or resolved_executable != selected_executable
        or not os.access(resolved_executable, os.X_OK)
    ):
        raise GeneratedAppBackendError(
            "python_handler_trusted_executable_required", field="executable"
        )

    selected_cwd = Path(cwd)
    if not selected_cwd.is_absolute():
        raise GeneratedAppBackendError(
            "python_handler_absolute_cwd_required", field="cwd"
        )
    try:
        cwd_metadata = selected_cwd.lstat()
        resolved_cwd = selected_cwd.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppBackendError(
            "python_handler_cwd_unavailable", field="cwd"
        ) from exc
    if (
        stat.S_ISLNK(cwd_metadata.st_mode)
        or not stat.S_ISDIR(cwd_metadata.st_mode)
        or resolved_cwd != selected_cwd
    ):
        raise GeneratedAppBackendError(
            "python_handler_fixed_cwd_required", field="cwd"
        )
    normalized_arguments = tuple(arguments)
    if any(not isinstance(item, str) or "\0" in item for item in normalized_arguments):
        raise GeneratedAppBackendError(
            "python_handler_argument_invalid", field="arguments"
        )

    selected_environment = {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONHASHSEED": "0",
        "PYTHONUTF8": "1",
    }
    for key, value in (environment or {}).items():
        if (
            key not in PYTHON_HANDLER_ENVIRONMENT_KEYS
            or not isinstance(value, str)
            or "\0" in value
        ):
            raise GeneratedAppBackendError(
                "python_handler_environment_forbidden", field=str(key)
            )
        selected_environment[key] = value
    for name, value, maximum in (
        ("ready_timeout_seconds", ready_timeout_seconds, 300),
        ("shutdown_grace_seconds", shutdown_grace_seconds, 60),
        ("terminate_grace_seconds", terminate_grace_seconds, 60),
    ):
        minimum = 1 if name == "ready_timeout_seconds" else 0
        if type(value) is not int or not minimum <= value <= maximum:
            raise GeneratedAppBackendError(
                "python_handler_lifecycle_limit_invalid", field=name
            )
    return PythonHandlerLaunchSpec(
        executable=resolved_executable,
        arguments=normalized_arguments,
        cwd=resolved_cwd,
        environment=tuple(sorted(selected_environment.items())),
        ready_timeout_seconds=ready_timeout_seconds,
        shutdown_grace_seconds=shutdown_grace_seconds,
        terminate_grace_seconds=terminate_grace_seconds,
    )


class PythonHandlerSupervisor:
    """Bound one V2 helper process to identity, deadlines, and one process group."""

    def __init__(
        self,
        spec: PythonHandlerLaunchSpec,
        *,
        initialization: PythonHandlerInitialization,
        popen_factory: Any = subprocess.Popen,
        crash_limiter: "PythonHandlerCrashLimiter | None" = None,
    ) -> None:
        if not isinstance(spec, PythonHandlerLaunchSpec):
            raise GeneratedAppBackendError("python_handler_launch_spec_required")
        if not isinstance(initialization, PythonHandlerInitialization):
            raise GeneratedAppBackendError(
                "python_handler_initialization_required", field="initialization"
            )
        if crash_limiter is not None and not isinstance(
            crash_limiter, PythonHandlerCrashLimiter
        ):
            raise GeneratedAppBackendError(
                "python_handler_crash_limiter_invalid"
            )
        lifecycle_limits = (
            initialization.limits.ready_timeout_seconds,
            initialization.limits.shutdown_grace_seconds,
            initialization.limits.terminate_grace_seconds,
        )
        if lifecycle_limits != (
            spec.ready_timeout_seconds,
            spec.shutdown_grace_seconds,
            spec.terminate_grace_seconds,
        ):
            raise GeneratedAppBackendError(
                "python_handler_lifecycle_limit_binding_mismatch"
            )
        self.spec = spec
        self.initialization = initialization
        self.session_id = initialization.session_id
        self._popen_factory = popen_factory
        self.crash_limiter = crash_limiter
        self.last_restart_decision: PythonHandlerRestartDecision | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.identity: GeneratedBackendProcessIdentity | None = None
        self._launched_at = 0.0
        self._stderr = bytearray()
        self._stdout_log = bytearray()
        self._stderr_thread: threading.Thread | None = None
        self._stdout_log_thread: threading.Thread | None = None
        self._protocol_thread: threading.Thread | None = None
        self._protocol_reader: Any = None
        self._protocol_writer: Any = None
        self._stdout_frames: queue.Queue[bytes] = queue.Queue(maxsize=256)
        self._stdout_failed = threading.Event()
        self._stdin_lock = threading.Lock()
        self._exchange_lock = threading.Lock()
        self._request_state_lock = threading.Lock()
        self._active_request_id: str | None = None
        self._active_request_deadline = 0.0
        self._cancel_requested = False
        self._ready = False

    @property
    def stderr_tail(self) -> bytes:
        return bytes(self._stderr)

    @property
    def stdout_log_tail(self) -> bytes:
        return bytes(self._stdout_log)

    def launch(self) -> GeneratedBackendProcessIdentity:
        if self.process is not None:
            raise GeneratedAppBackendError("python_handler_already_launched")
        if os.name != "posix":
            raise GeneratedAppBackendError(
                "python_handler_dedicated_ipc_unavailable"
            )
        process: subprocess.Popen[bytes] | None = None
        helper_read_fd, runtime_write_fd = os.pipe()
        runtime_read_fd, helper_write_fd = os.pipe()
        try:
            options = self.spec.popen_kwargs()
            options["args"] = [
                *self.spec.argv,
                "--protocol-read-fd",
                str(helper_read_fd),
                "--protocol-write-fd",
                str(helper_write_fd),
            ]
            # stdout/stderr are bounded logs.  The authenticated protocol owns
            # only the two explicitly inherited pipe descriptors.
            options["stdin"] = subprocess.DEVNULL
            options["pass_fds"] = (helper_read_fd, helper_write_fd)
            process = self._popen_factory(**options)
            os.close(helper_read_fd)
            helper_read_fd = -1
            os.close(helper_write_fd)
            helper_write_fd = -1
            self._protocol_writer = os.fdopen(
                runtime_write_fd, "wb", buffering=0
            )
            os.set_blocking(self._protocol_writer.fileno(), False)
            runtime_write_fd = -1
            self._protocol_reader = os.fdopen(
                runtime_read_fd, "rb", buffering=0
            )
            runtime_read_fd = -1
            identity = _process_identity(process.pid, field="python_handler_pid")
        except (OSError, ValueError, GeneratedAppBackendError) as exc:
            for descriptor in (
                helper_read_fd,
                runtime_write_fd,
                runtime_read_fd,
                helper_write_fd,
            ):
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            for stream in (self._protocol_writer, self._protocol_reader):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            if process is not None:
                _terminate_unidentified_python_handler(process)
            raise GeneratedAppBackendError("python_handler_launch_failed") from exc
        self.process = process
        self.identity = identity
        self._launched_at = time.monotonic()
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name=f"python-handler-stderr-{identity.pid}",
            daemon=True,
        )
        self._stdout_log_thread = threading.Thread(
            target=self._drain_stdout_log,
            name=f"python-handler-stdout-log-{identity.pid}",
            daemon=True,
        )
        self._protocol_thread = threading.Thread(
            target=self._drain_protocol,
            name=f"python-handler-protocol-{identity.pid}",
            daemon=True,
        )
        self._stderr_thread.start()
        self._stdout_log_thread.start()
        self._protocol_thread.start()
        try:
            self._write_protocol_frame(
                self.initialization.to_frame(),
                deadline=self._launched_at + self.spec.ready_timeout_seconds,
                timeout_reason="python_handler_readiness_timeout",
            )
        except GeneratedAppBackendError:
            self.stop()
            raise
        return identity

    def confirm_ready(self, identity: GeneratedBackendProcessIdentity) -> None:
        if self.process is None or self.identity is None or identity != self.identity:
            raise GeneratedAppBackendError("python_handler_identity_mismatch")
        if time.monotonic() - self._launched_at > self.spec.ready_timeout_seconds:
            self.stop()
            raise GeneratedAppBackendError("python_handler_readiness_timeout")
        observed = _process_identity(identity.pid, field="python_handler_pid")
        if observed != identity or self.process.poll() is not None:
            raise GeneratedAppBackendError("python_handler_identity_mismatch")
        frame = self._next_protocol_frame(
            timeout_seconds=max(
                0.0,
                self.spec.ready_timeout_seconds
                - (time.monotonic() - self._launched_at),
            ),
            timeout_reason="python_handler_readiness_timeout",
        )
        expected = {
            "type": "ready",
            "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
            "session_id": self.initialization.session_id,
            "effective_app_identity": self.initialization.effective_app_identity,
            "artifact_sha256": self.initialization.artifact_sha256,
            "capability_manifest_sha256": (
                self.initialization.capability_manifest_sha256
            ),
            "declared_methods": list(self.initialization.declared_methods),
            "mutating_methods": list(
                self.initialization.mutating_methods or ()
            ),
            "limits": self.initialization.limits.to_dict(),
        }
        if (
            type(frame.get("protocol_version")) is not int
            or frame != expected
        ):
            self.stop()
            self._record_unexpected_exit()
            raise GeneratedAppBackendError("python_handler_ready_binding_mismatch")
        observed = _process_identity(identity.pid, field="python_handler_pid")
        if observed != identity or self.process.poll() is not None:
            raise GeneratedAppBackendError("python_handler_identity_mismatch")
        self._ready = True

    def exchange_request(
        self, frame: Mapping[str, Any]
    ) -> tuple[dict[str, Any], ...]:
        """Send one request and enforce its correlated response deadline."""

        if not self._ready:
            raise GeneratedAppBackendError("python_handler_not_ready")
        if not isinstance(frame, dict) or frame.get("type") != "request":
            raise GeneratedAppBackendError("python_handler_request_frame_invalid")
        request_id = frame.get("request_id")
        if not isinstance(request_id, str):
            raise GeneratedAppBackendError("python_handler_request_frame_invalid")
        with self._exchange_lock:
            deadline = (
                time.monotonic()
                + self.initialization.limits.request_timeout_seconds
            )
            with self._request_state_lock:
                self._active_request_id = request_id
                self._active_request_deadline = deadline
                self._cancel_requested = False
            try:
                try:
                    self._write_protocol_frame(
                        frame,
                        deadline=deadline,
                        timeout_reason="python_handler_request_timeout",
                    )
                except GeneratedAppBackendError:
                    self.stop()
                    self._record_unexpected_exit()
                    raise
                responses: list[dict[str, Any]] = []
                progress_count = 0
                aggregate_value_bytes = 0
                cancel_acknowledged = False
                maximum_response_frames = (
                    self.initialization.limits.max_progress_frames + 2
                )
                while True:
                    response = self._next_protocol_frame(
                        timeout_seconds=max(0.0, deadline - time.monotonic()),
                        timeout_reason="python_handler_request_timeout",
                    )
                    if response.get("request_id") != request_id:
                        self.stop()
                        self._record_unexpected_exit()
                        raise GeneratedAppBackendError(
                            "python_handler_response_correlation_mismatch"
                        )
                    kind = response.get("type")
                    if not _valid_python_handler_response_frame(response, kind=kind):
                        self.stop()
                        self._record_unexpected_exit()
                        raise GeneratedAppBackendError(
                            "python_handler_response_frame_invalid"
                        )
                    if len(responses) >= maximum_response_frames:
                        self.stop()
                        self._record_unexpected_exit()
                        raise GeneratedAppBackendError(
                            "python_handler_response_frame_limit_exceeded"
                        )
                    if kind == "cancelled":
                        with self._request_state_lock:
                            cancel_expected = self._cancel_requested
                        if not cancel_expected or cancel_acknowledged:
                            self.stop()
                            self._record_unexpected_exit()
                            raise GeneratedAppBackendError(
                                "python_handler_cancel_ack_invalid"
                            )
                        cancel_acknowledged = True
                    if kind in {"progress", "result"}:
                        value_key = "value" if kind == "progress" else "result"
                        try:
                            value_size = len(
                                json.dumps(
                                    response[value_key],
                                    sort_keys=True,
                                    separators=(",", ":"),
                                    ensure_ascii=True,
                                    allow_nan=False,
                                ).encode("utf-8")
                            )
                        except (TypeError, ValueError) as exc:
                            self.stop()
                            self._record_unexpected_exit()
                            raise GeneratedAppBackendError(
                                "python_handler_response_frame_invalid"
                            ) from exc
                        if value_size > self.initialization.limits.max_result_bytes:
                            self.stop()
                            self._record_unexpected_exit()
                            raise GeneratedAppBackendError(
                                "python_handler_output_limit_exceeded"
                            )
                        aggregate_value_bytes += value_size
                        if (
                            aggregate_value_bytes
                            > self.initialization.limits.max_result_bytes * 4
                        ):
                            self.stop()
                            self._record_unexpected_exit()
                            raise GeneratedAppBackendError(
                                "python_handler_aggregate_output_limit_exceeded"
                            )
                    if kind == "progress":
                        progress_count += 1
                        if (
                            progress_count
                            > self.initialization.limits.max_progress_frames
                        ):
                            self.stop()
                            self._record_unexpected_exit()
                            raise GeneratedAppBackendError(
                                "python_handler_progress_limit_exceeded"
                            )
                    responses.append(response)
                    if kind in {"result", "error"}:
                        return tuple(responses)
            finally:
                with self._request_state_lock:
                    if self._active_request_id == request_id:
                        self._active_request_id = None
                        self._active_request_deadline = 0.0
                        self._cancel_requested = False

    def send_cancel(self, request_id: str) -> None:
        """Send a correlated cancellation while an exchange is awaiting output."""

        if not self._ready or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._:-]{7,127}", request_id
        ):
            raise GeneratedAppBackendError("python_handler_cancel_invalid")
        with self._request_state_lock:
            if (
                self._active_request_id != request_id
                or self._cancel_requested
            ):
                raise GeneratedAppBackendError("python_handler_cancel_invalid")
            deadline = self._active_request_deadline
            self._cancel_requested = True
        try:
            self._write_protocol_frame(
                {
                    "type": "cancel",
                    "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                    "request_id": request_id,
                },
                deadline=deadline,
                timeout_reason="python_handler_request_timeout",
            )
        except GeneratedAppBackendError:
            self.stop()
            self._record_unexpected_exit()
            raise

    def stop(self) -> int | None:
        process = self.process
        identity = self.identity
        if process is None or identity is None:
            return None
        stop_started = time.monotonic()
        if process.poll() is None and self._protocol_writer is not None:
            try:
                self._write_protocol_frame(
                    {
                        "type": "shutdown",
                        "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                        "session_id": self.session_id,
                    },
                    deadline=time.monotonic()
                    + PYTHON_HANDLER_STOP_WRITE_GRACE_SECONDS,
                    timeout_reason="python_handler_shutdown_write_timeout",
                )
            except GeneratedAppBackendError:
                pass
        shutdown_remaining = max(
            0.0,
            self.spec.shutdown_grace_seconds - (time.monotonic() - stop_started),
        )
        if not _wait_for_process_exit(process, shutdown_remaining):
            _signal_identity(identity, signal.SIGTERM, process_group=True)
            if not _wait_for_process_exit(process, self.spec.terminate_grace_seconds):
                _signal_identity(identity, signal.SIGKILL, process_group=True)
                _wait_for_process_exit(process, 1)
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=1)
        for stream in (self._protocol_writer, self._protocol_reader):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if self._stdout_log_thread is not None:
            self._stdout_log_thread.join(timeout=1)
        if self._protocol_thread is not None:
            self._protocol_thread.join(timeout=1)
        self._ready = False
        return process.poll()

    def _write_protocol_frame(
        self,
        frame: Mapping[str, Any],
        *,
        deadline: float,
        timeout_reason: str,
    ) -> None:
        process = self.process
        if (
            process is None
            or self._protocol_writer is None
            or process.poll() is not None
        ):
            raise GeneratedAppBackendError("python_handler_protocol_unavailable")
        try:
            encoded = encode_python_handler_frame(
                frame,
                maximum_bytes=self.initialization.limits.max_frame_bytes,
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._stdin_lock.acquire(timeout=remaining):
                raise GeneratedAppBackendError(timeout_reason)
            try:
                descriptor = self._protocol_writer.fileno()
                offset = 0
                while offset < len(encoded):
                    if self.process is None or self.process.poll() is not None:
                        raise GeneratedAppBackendError(
                            "python_handler_protocol_unavailable"
                        )
                    try:
                        written = os.write(descriptor, encoded[offset:])
                    except BlockingIOError:
                        written = 0
                    if written:
                        offset += written
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise GeneratedAppBackendError(timeout_reason)
                    _, writable, _ = select.select(
                        (), (descriptor,), (), remaining
                    )
                    if not writable:
                        raise GeneratedAppBackendError(timeout_reason)
            finally:
                self._stdin_lock.release()
        except GeneratedAppBackendError:
            raise
        except (BrokenPipeError, OSError, ValueError, PythonHandlerProtocolError) as exc:
            raise GeneratedAppBackendError(
                "python_handler_protocol_write_failed"
            ) from exc

    def _next_protocol_frame(
        self,
        *,
        timeout_seconds: float,
        timeout_reason: str,
    ) -> dict[str, Any]:
        try:
            encoded = self._stdout_frames.get(timeout=max(0.0, timeout_seconds))
        except queue.Empty as exc:
            self.stop()
            self._record_unexpected_exit()
            raise GeneratedAppBackendError(timeout_reason) from exc
        if not encoded and self._stdout_failed.is_set():
            self.stop()
            self._record_unexpected_exit()
            raise GeneratedAppBackendError("python_handler_protocol_read_failed")
        try:
            return decode_python_handler_frame(
                encoded,
                maximum_bytes=self.initialization.limits.max_frame_bytes,
            )
        except PythonHandlerProtocolError as exc:
            self.stop()
            self._record_unexpected_exit()
            raise GeneratedAppBackendError(
                "python_handler_protocol_frame_invalid"
            ) from exc

    def _record_unexpected_exit(self) -> None:
        if self.crash_limiter is None or self.process is None:
            return
        returncode = self.process.poll()
        if returncode is None:
            return
        self.last_restart_decision = self.crash_limiter.record_crash(
            exit_code=returncode,
            stderr_tail=self.stderr_tail,
        )

    def _drain_stderr(self) -> None:
        assert self.process is not None
        stream = self.process.stderr
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    return
                self._stderr.extend(chunk)
                if len(self._stderr) > PYTHON_HANDLER_MAX_STDERR_BYTES:
                    del self._stderr[:-PYTHON_HANDLER_MAX_STDERR_BYTES]
        except (OSError, ValueError):
            return

    def _drain_stdout_log(self) -> None:
        assert self.process is not None
        stream = self.process.stdout
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    return
                self._stdout_log.extend(chunk)
                if len(self._stdout_log) > PYTHON_HANDLER_MAX_STDERR_BYTES:
                    del self._stdout_log[:-PYTHON_HANDLER_MAX_STDERR_BYTES]
        except (OSError, ValueError):
            return

    def _drain_protocol(self) -> None:
        stream = self._protocol_reader
        if stream is None:
            self._stdout_failed.set()
            return
        maximum = self.initialization.limits.max_frame_bytes
        try:
            while True:
                frame = stream.readline(maximum + 2)
                if not frame:
                    self._stdout_failed.set()
                    try:
                        self._stdout_frames.put_nowait(b"")
                    except queue.Full:
                        pass
                    return
                if len(frame) > maximum + 1 or not frame.endswith(b"\n"):
                    self._stdout_failed.set()
                    try:
                        self._stdout_frames.put_nowait(b"")
                    except queue.Full:
                        pass
                    return
                try:
                    self._stdout_frames.put_nowait(frame)
                except queue.Full:
                    self._stdout_failed.set()
                    return
        except (OSError, ValueError):
            self._stdout_failed.set()
            try:
                self._stdout_frames.put_nowait(b"")
            except queue.Full:
                pass


def _valid_python_handler_response_frame(
    frame: Mapping[str, Any], *, kind: object
) -> bool:
    if (
        type(frame.get("protocol_version")) is not int
        or frame.get("protocol_version") != PYTHON_HANDLER_PROTOCOL_VERSION
    ):
        return False
    if kind == "progress":
        return set(frame) == {
            "type",
            "protocol_version",
            "request_id",
            "value",
        }
    if kind == "cancelled":
        return set(frame) == {"type", "protocol_version", "request_id"}
    if kind == "result":
        return (
            set(frame)
            == {
                "type",
                "protocol_version",
                "request_id",
                "result",
                "recovered",
            }
            and type(frame.get("recovered")) is bool
        )
    if kind == "error":
        required = {"type", "protocol_version", "request_id", "code"}
        return (
            required.issubset(frame)
            and set(frame).issubset(required | {"field"})
            and isinstance(frame.get("code"), str)
            and ("field" not in frame or isinstance(frame.get("field"), str))
        )
    return False


def _terminate_unidentified_python_handler(
    process: subprocess.Popen[bytes],
) -> None:
    """Clean up a just-spawned process if birth-time capture itself fails."""

    if process.poll() is not None:
        return
    try:
        if os.name == "posix" and os.getpgid(process.pid) == process.pid:
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    except (OSError, ProcessLookupError):
        pass
    if _wait_for_process_exit(process, 1):
        return
    try:
        if os.name == "posix" and os.getpgid(process.pid) == process.pid:
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (OSError, ProcessLookupError):
        pass
    _wait_for_process_exit(process, 1)


def _wait_for_process_exit(
    process: subprocess.Popen[bytes], timeout_seconds: float
) -> bool:
    try:
        process.wait(timeout=max(0, timeout_seconds))
        return True
    except subprocess.TimeoutExpired:
        return False


@dataclass(frozen=True)
class PythonHandlerAtlasIncident:
    code: str
    effective_app_identity: str
    artifact_sha256: str
    session_id: str
    signature: str
    observations: int
    window_seconds: int
    emitted_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "python_handler_restart_intensity",
            "route": "atlas",
            **self.__dict__,
        }


@dataclass(frozen=True)
class PythonHandlerRestartDecision:
    restart_allowed: bool
    incident: PythonHandlerAtlasIncident | None


class PythonHandlerCrashLimiter:
    """Cap repeated same-signature restarts; counters do not silently reset."""

    def __init__(
        self,
        *,
        effective_app_identity: str,
        artifact_sha256: str,
        session_id: str,
        maximum_restarts: int = 2,
        window_seconds: int = 60,
        ledger_path: Path | None = None,
    ) -> None:
        if not re.fullmatch(r"runtime-app-[0-9a-f]{64}", effective_app_identity):
            raise GeneratedAppBackendError("python_handler_identity_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
            raise GeneratedAppBackendError("python_handler_artifact_invalid")
        if not isinstance(session_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._:-]{7,127}", session_id
        ):
            raise GeneratedAppBackendError("python_handler_session_invalid")
        if (
            type(maximum_restarts) is not int
            or not 0 <= maximum_restarts <= 100
            or type(window_seconds) is not int
            or not 1 <= window_seconds <= 86_400
        ):
            raise GeneratedAppBackendError("python_handler_restart_policy_invalid")
        self.effective_app_identity = effective_app_identity
        self.artifact_sha256 = artifact_sha256
        self.session_id = session_id
        self.maximum_restarts = maximum_restarts
        self.window_seconds = window_seconds
        self._observations: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self.ledger_path = None if ledger_path is None else Path(ledger_path)
        if self.ledger_path is not None:
            if not self.ledger_path.is_absolute():
                raise GeneratedAppBackendError(
                    "python_handler_crash_ledger_invalid"
                )
            parent = self.ledger_path.parent
            try:
                if parent.resolve(strict=True) != parent or parent.is_symlink():
                    raise GeneratedAppBackendError(
                        "python_handler_crash_ledger_invalid"
                    )
            except (OSError, RuntimeError) as exc:
                raise GeneratedAppBackendError(
                    "python_handler_crash_ledger_invalid"
                ) from exc
            self._load_ledger()

    def record_crash(
        self,
        *,
        exit_code: int,
        stderr_tail: bytes = b"",
        observed_at: float | None = None,
    ) -> PythonHandlerRestartDecision:
        if type(exit_code) is not int or not isinstance(stderr_tail, bytes):
            raise GeneratedAppBackendError("python_handler_crash_observation_invalid")
        signature = hashlib.sha256(
            str(exit_code).encode("ascii")
            + b"\0"
            + hashlib.sha256(stderr_tail).digest()
        ).hexdigest()
        now = time.time() if observed_at is None else observed_at
        if type(now) not in (int, float) or now < 0:
            raise GeneratedAppBackendError("python_handler_crash_observation_invalid")
        with self._lock:
            observations = self._observations.setdefault(signature, [])
            observations[:] = [
                item for item in observations if now - item <= self.window_seconds
            ]
            observations.append(float(now))
            count = len(observations)
            incident = None
            if count > self.maximum_restarts:
                incident = PythonHandlerAtlasIncident(
                    code="LMXAPP-E-HANDLER-RESTART-INTENSITY",
                    effective_app_identity=self.effective_app_identity,
                    artifact_sha256=self.artifact_sha256,
                    session_id=self.session_id,
                    signature=signature,
                    observations=count,
                    window_seconds=self.window_seconds,
                    emitted_at=_utc_now(),
                )
            self._persist_ledger(incident)
        return PythonHandlerRestartDecision(incident is None, incident)

    def _load_ledger(self) -> None:
        assert self.ledger_path is not None
        try:
            metadata = self.ledger_path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise GeneratedAppBackendError("python_handler_crash_ledger_invalid")
        try:
            value = json.loads(self.ledger_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GeneratedAppBackendError(
                "python_handler_crash_ledger_invalid"
            ) from exc
        expected_binding = {
            "schema_version": 1,
            "effective_app_identity": self.effective_app_identity,
            "artifact_sha256": self.artifact_sha256,
            "session_id": self.session_id,
            "maximum_restarts": self.maximum_restarts,
            "window_seconds": self.window_seconds,
        }
        if (
            not isinstance(value, dict)
            or set(value) != set(expected_binding) | {"observations", "last_incident"}
            or any(value.get(key) != selected for key, selected in expected_binding.items())
            or not isinstance(value.get("observations"), dict)
        ):
            raise GeneratedAppBackendError("python_handler_crash_ledger_invalid")
        observations: dict[str, list[float]] = {}
        for signature, items in value["observations"].items():
            if (
                not isinstance(signature, str)
                or not re.fullmatch(r"[0-9a-f]{64}", signature)
                or not isinstance(items, list)
                or any(type(item) not in (int, float) or item < 0 for item in items)
            ):
                raise GeneratedAppBackendError(
                    "python_handler_crash_ledger_invalid"
                )
            observations[signature] = [float(item) for item in items]
        self._observations = observations

    def _persist_ledger(
        self, incident: PythonHandlerAtlasIncident | None
    ) -> None:
        if self.ledger_path is None:
            return
        _write_state(
            self.ledger_path,
            {
                "schema_version": 1,
                "effective_app_identity": self.effective_app_identity,
                "artifact_sha256": self.artifact_sha256,
                "session_id": self.session_id,
                "maximum_restarts": self.maximum_restarts,
                "window_seconds": self.window_seconds,
                "observations": self._observations,
                "last_incident": None if incident is None else incident.to_dict(),
            },
        )


__all__ = [
    "GENERATED_BACKEND_STATE_SCHEMA_VERSION",
    "GeneratedAppBackendError",
    "GeneratedAppBackendSession",
    "GeneratedBackendProcessIdentity",
    "PYTHON_HANDLER_ENVIRONMENT_KEYS",
    "PythonHandlerAtlasIncident",
    "PythonHandlerCrashLimiter",
    "PythonHandlerLaunchSpec",
    "PythonHandlerRestartDecision",
    "PythonHandlerSupervisor",
    "build_python_handler_launch_spec",
    "reconcile_generated_app_backend",
    "run_generated_app_backend_child",
    "start_generated_app_backend",
    "stop_generated_app_backend",
    "supervise_generated_app_backend",
]
