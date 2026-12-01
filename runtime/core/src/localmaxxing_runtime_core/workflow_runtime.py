"""Durable exact-run controls for the external LMXFlow execution service."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
from uuid import uuid4

import psutil

from .workflow_activation import (
    MAX_STATE_BYTES,
    _atomic_write_mapping,
    _load_optional_mapping,
    bind_workflow_grant,
    load_active_workflow_grant,
    prepare_workflow_activation,
    revoke_workflow_grant,
    validate_workflow_inputs,
)


WORKFLOW_RUNTIME_SCHEMA_VERSION = 1
WORKFLOW_ENGINE_RESPONSE_BYTES = 4 * 1024 * 1024
WORKFLOW_CONTROL_TIMEOUT_SECONDS = 30
TERMINAL_WORKFLOW_STATES = frozenset({"completed", "stopped", "platform_corrupt"})


class WorkflowRuntimeError(RuntimeError):
    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


class WorkflowRuntimeService:
    """Supervise one engine process while durable files retain all run truth."""

    def __init__(
        self,
        state_root: str | Path,
        *,
        engine_executable: str | Path | None = None,
    ) -> None:
        self.state_root = Path(state_root)
        self.engine_executable = _resolve_engine_executable(engine_executable)

    def prepare(self, document_path: str | Path) -> dict[str, object]:
        return prepare_workflow_activation(
            document_path, state_root=self.state_root
        ).to_dict()

    def grant(
        self,
        document_path: str | Path,
        workspace_root: str | Path,
    ) -> dict[str, object]:
        return bind_workflow_grant(
            document_path,
            state_root=self.state_root,
            workspace_root=workspace_root,
        ).to_dict()

    def run(
        self,
        document_path: str | Path,
        *,
        inputs: object,
        request_id: str,
    ) -> dict[str, object]:
        document, state_directory, grant = load_active_workflow_grant(
            document_path, state_root=self.state_root
        )
        values = validate_workflow_inputs(document, inputs)
        _request_id(request_id)
        engine = self._require_engine()
        current = _load_optional_mapping(state_directory / "runtime-state.json")
        current_snapshot = _load_optional_mapping(state_directory / "engine-snapshot.json")
        if current is not None and _process_active(current.get("process")):
            return self.snapshot(document_path)

        inputs_sha256 = _mapping_sha256(values)
        resumable = (
            current is not None
            and current.get("workflow_sha256") == document.sha256
            and current.get("inputs_sha256") == inputs_sha256
            and isinstance(current.get("run_id"), str)
            and (current_snapshot or {}).get("workflow_state") not in TERMINAL_WORKFLOW_STATES
        )
        run_id = str(current["run_id"]) if resumable else f"run-{uuid4().hex}"
        inputs_path = state_directory / f"inputs-{run_id}.json"
        state_directory.mkdir(parents=True, exist_ok=True)
        if resumable:
            existing = _load_optional_mapping(inputs_path)
            if existing != values:
                raise WorkflowRuntimeError("workflow_resume_inputs_mismatch")
        else:
            _atomic_write_mapping(inputs_path, values)

        state = {
            "schema_version": WORKFLOW_RUNTIME_SCHEMA_VERSION,
            "kind": "workflow_runtime_state_v1",
            "workflow_sha256": document.sha256,
            "document_path": str(Path(document_path).resolve(strict=True)),
            "run_id": run_id,
            "inputs_sha256": inputs_sha256,
            "grant_id": grant.grant_id,
            "grant_digest": grant.digest,
            "status": "launching",
            "last_request_id": request_id,
            "process": None,
            "updated_at_ms": _now_ms(),
        }
        _atomic_write_mapping(state_directory / "runtime-state.json", state)
        process = self._spawn(
            engine,
            document_path=Path(document_path),
            state_directory=state_directory,
            run_id=run_id,
            inputs_path=inputs_path,
        )
        state["status"] = "running"
        state["process"] = process
        state["updated_at_ms"] = _now_ms()
        _atomic_write_mapping(state_directory / "runtime-state.json", state)
        return self.snapshot(document_path)

    def pause(self, document_path: str | Path, *, request_id: str) -> dict[str, object]:
        return self._control(document_path, action="pause", request_id=request_id)

    def resume(self, document_path: str | Path, *, request_id: str) -> dict[str, object]:
        _request_id(request_id)
        document, state_directory, _ = load_active_workflow_grant(
            document_path, state_root=self.state_root
        )
        state = self._require_runtime_state(state_directory, document.sha256)
        self._terminate_recorded_process(state)
        self._invoke_control(
            self._require_engine(),
            action="resume",
            document_path=Path(document_path),
            state_directory=state_directory,
            run_id=str(state["run_id"]),
            request_id=request_id,
        )
        inputs_path = state_directory / f"inputs-{state['run_id']}.json"
        if _load_optional_mapping(inputs_path) is None:
            raise WorkflowRuntimeError("workflow_runtime_inputs_missing")
        process = self._spawn(
            self._require_engine(),
            document_path=Path(document_path),
            state_directory=state_directory,
            run_id=str(state["run_id"]),
            inputs_path=inputs_path,
        )
        state.update(
            status="running",
            process=process,
            last_request_id=request_id,
            updated_at_ms=_now_ms(),
        )
        _atomic_write_mapping(state_directory / "runtime-state.json", state)
        return self.snapshot(document_path)

    def stop(self, document_path: str | Path, *, request_id: str) -> dict[str, object]:
        return self._control(document_path, action="stop", request_id=request_id)

    def revoke(self, document_path: str | Path, *, request_id: str) -> dict[str, object]:
        _request_id(request_id)
        activation = prepare_workflow_activation(document_path, state_root=self.state_root)
        if activation.run is not None:
            state_directory = Path(activation.state_directory)
            engine = _load_optional_mapping(state_directory / "engine-snapshot.json")
            if (engine or {}).get("workflow_state") not in TERMINAL_WORKFLOW_STATES:
                try:
                    self.stop(document_path, request_id=f"{request_id}:stop")
                except WorkflowRuntimeError as exc:
                    if exc.reason != "workflow_runtime_state_missing":
                        raise
        revoked = revoke_workflow_grant(document_path, state_root=self.state_root)
        return revoked.to_dict()

    def snapshot(self, document_path: str | Path) -> dict[str, object]:
        activation = prepare_workflow_activation(document_path, state_root=self.state_root)
        state_directory = Path(activation.state_directory)
        runtime = _load_optional_mapping(state_directory / "runtime-state.json")
        engine = _load_optional_mapping(state_directory / "engine-snapshot.json")
        if runtime is not None:
            active = _process_active(runtime.get("process"))
            runtime = dict(runtime)
            runtime["process_active"] = active
            if runtime.get("status") in {"launching", "running"} and not active:
                workflow_state = (engine or {}).get("workflow_state")
                runtime["status"] = (
                    str(workflow_state)
                    if workflow_state in TERMINAL_WORKFLOW_STATES
                    else "interrupted"
                )
            runtime["process"] = _public_process(runtime.get("process"))
        outputs = self._resolved_outputs(activation.grant, engine)
        return {
            "schema_version": WORKFLOW_RUNTIME_SCHEMA_VERSION,
            "runtime": "LocalMaxxing Runtime",
            "ok": True,
            "activation": activation.to_dict(),
            "runtime_state": runtime,
            "engine_state": engine,
            "outputs": outputs,
        }

    def _control(
        self,
        document_path: str | Path,
        *,
        action: str,
        request_id: str,
    ) -> dict[str, object]:
        _request_id(request_id)
        document, state_directory, _ = load_active_workflow_grant(
            document_path, state_root=self.state_root
        )
        state = self._require_runtime_state(state_directory, document.sha256)
        self._terminate_recorded_process(state)
        self._invoke_control(
            self._require_engine(),
            action=action,
            document_path=Path(document_path),
            state_directory=state_directory,
            run_id=str(state["run_id"]),
            request_id=request_id,
        )
        state.update(
            status="paused" if action == "pause" else "stopped",
            process=None,
            last_request_id=request_id,
            updated_at_ms=_now_ms(),
        )
        _atomic_write_mapping(state_directory / "runtime-state.json", state)
        return self.snapshot(document_path)

    @staticmethod
    def _require_runtime_state(
        state_directory: Path,
        workflow_sha256: str,
    ) -> dict[str, object]:
        state = _load_optional_mapping(state_directory / "runtime-state.json")
        if state is None:
            raise WorkflowRuntimeError("workflow_runtime_state_missing")
        if (
            state.get("schema_version") != WORKFLOW_RUNTIME_SCHEMA_VERSION
            or state.get("kind") != "workflow_runtime_state_v1"
            or state.get("workflow_sha256") != workflow_sha256
            or not isinstance(state.get("run_id"), str)
        ):
            raise WorkflowRuntimeError("workflow_runtime_state_invalid")
        return state

    def _require_engine(self) -> Path:
        if self.engine_executable is None:
            raise WorkflowRuntimeError("workflow_engine_unavailable")
        return self.engine_executable

    @staticmethod
    def _spawn(
        engine: Path,
        *,
        document_path: Path,
        state_directory: Path,
        run_id: str,
        inputs_path: Path,
    ) -> dict[str, object]:
        log_path = state_directory / "engine.log"
        command = [
            str(engine),
            "run-loop",
            str(document_path.resolve(strict=True)),
            "--state-directory",
            str(state_directory),
            "--run-id",
            run_id,
            "--inputs-path",
            str(inputs_path),
        ]
        try:
            with log_path.open("ab", buffering=0) as log:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    close_fds=True,
                    start_new_session=True,
                )
            identity = psutil.Process(process.pid)
            return {
                "pid": process.pid,
                "create_time": identity.create_time(),
                "executable_sha256": _file_sha256(engine),
            }
        except (OSError, psutil.Error) as exc:
            raise WorkflowRuntimeError("workflow_engine_launch_failed") from exc

    @staticmethod
    def _invoke_control(
        engine: Path,
        *,
        action: str,
        document_path: Path,
        state_directory: Path,
        run_id: str,
        request_id: str,
    ) -> None:
        command = [
            str(engine),
            "control",
            action,
            str(document_path.resolve(strict=True)),
            "--state-directory",
            str(state_directory),
            "--run-id",
            run_id,
            "--request-id",
            request_id,
        ]
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=WORKFLOW_CONTROL_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise WorkflowRuntimeError("workflow_engine_control_timeout") from exc
        except OSError as exc:
            raise WorkflowRuntimeError("workflow_engine_control_failed") from exc
        if len(completed.stdout) > WORKFLOW_ENGINE_RESPONSE_BYTES:
            raise WorkflowRuntimeError("workflow_engine_response_too_large")
        if completed.returncode != 0:
            raise WorkflowRuntimeError("workflow_engine_control_failed")

    @staticmethod
    def _terminate_recorded_process(state: Mapping[str, object]) -> None:
        process_value = state.get("process")
        process = _identity_process(process_value)
        if process is None:
            return
        try:
            children = process.children(recursive=True)
            for child in reversed(children):
                child.terminate()
            process.terminate()
            _, alive = psutil.wait_procs(children + [process], timeout=3)
            for item in alive:
                item.kill()
            psutil.wait_procs(alive, timeout=3)
        except psutil.NoSuchProcess:
            return
        except psutil.Error as exc:
            raise WorkflowRuntimeError("workflow_engine_stop_failed") from exc

    @staticmethod
    def _resolved_outputs(
        grant: Mapping[str, object] | None,
        engine: Mapping[str, object] | None,
    ) -> list[dict[str, object]]:
        if grant is None or engine is None:
            return []
        root_value = grant.get("root_path")
        raw = engine.get("outputs")
        if not isinstance(root_value, str) or not isinstance(raw, list):
            return []
        root = Path(root_value)
        try:
            canonical_root = root.resolve(strict=True)
        except OSError:
            return []
        result: list[dict[str, object]] = []
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            output = dict(item)
            relative = output.get("path")
            if isinstance(relative, str) and relative:
                candidate = (canonical_root / relative).absolute()
                try:
                    candidate.relative_to(canonical_root)
                except ValueError:
                    continue
                available = False
                try:
                    resolved = candidate.resolve(strict=True)
                    resolved.relative_to(canonical_root)
                    available = (
                        resolved == candidate
                        and candidate.is_file()
                        and not candidate.is_symlink()
                    )
                except (OSError, ValueError):
                    pass
                output["reveal_path"] = str(candidate)
                output["available"] = available
            result.append(output)
        return result


def _resolve_engine_executable(value: str | Path | None) -> Path | None:
    candidates: list[Path] = []
    if value is not None:
        candidates.append(Path(value))
    configured = os.environ.get("LOCALMAXXING_WORKFLOW_ENGINE", "")
    if configured:
        candidates.append(Path(configured))
    executable = Path(sys.executable).resolve()
    candidates.append(
        executable.parent.parent / "localmaxxing-workflow-engine" / "localmaxxing-workflow-engine"
    )
    found = shutil.which("localmaxxing-workflow-engine")
    if found:
        candidates.append(Path(found))
    for candidate in candidates:
        try:
            details = candidate.lstat()
            resolved = candidate.resolve(strict=True)
            resolved_details = resolved.stat()
        except OSError:
            continue
        if (
            stat.S_ISREG(details.st_mode)
            and not stat.S_ISLNK(details.st_mode)
            and stat.S_ISREG(resolved_details.st_mode)
            and os.access(resolved, os.X_OK)
        ):
            return resolved
    if value is not None:
        raise WorkflowRuntimeError("workflow_engine_unavailable", field="engine_executable")
    return None


def _identity_process(value: object) -> psutil.Process | None:
    if not isinstance(value, Mapping):
        return None
    pid = value.get("pid")
    create_time = value.get("create_time")
    if type(pid) is not int or not isinstance(create_time, (int, float)):
        return None
    try:
        process = psutil.Process(pid)
        if abs(process.create_time() - float(create_time)) > 0.001:
            return None
        if not process.is_running() or process.status() == psutil.STATUS_ZOMBIE:
            return None
        return process
    except psutil.Error:
        return None


def _process_active(value: object) -> bool:
    return _identity_process(value) is not None


def _public_process(value: object) -> dict[str, object] | None:
    if not isinstance(value, Mapping):
        return None
    pid = value.get("pid")
    create_time = value.get("create_time")
    digest = value.get("executable_sha256")
    if type(pid) is not int or not isinstance(create_time, (int, float)):
        return None
    return {"pid": pid, "create_time": create_time, "executable_sha256": digest}


def _request_id(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 160:
        raise WorkflowRuntimeError("workflow_request_id_invalid", field="request_id")
    if any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for character in value):
        raise WorkflowRuntimeError("workflow_request_id_invalid", field="request_id")
    return value


def _mapping_sha256(value: Mapping[str, object]) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    if len(encoded) > MAX_STATE_BYTES:
        raise WorkflowRuntimeError("workflow_inputs_too_large")
    return hashlib.sha256(encoded).hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise WorkflowRuntimeError("workflow_engine_identity_failed") from exc
    return digest.hexdigest()


def _now_ms() -> int:
    return int(time.time() * 1_000)


__all__ = [
    "TERMINAL_WORKFLOW_STATES",
    "WORKFLOW_RUNTIME_SCHEMA_VERSION",
    "WorkflowRuntimeError",
    "WorkflowRuntimeService",
]
