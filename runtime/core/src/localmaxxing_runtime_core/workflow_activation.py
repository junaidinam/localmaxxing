"""Fail-closed activation and folder grants for sealed LMXFlow documents."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import tempfile

from localmaxxing_lmxflow.document import LMXFlowDocument, read_lmxflow
from localmaxxing_lmxflow.schema import LMXFlowValidationError, WorkflowInput

from .workflow_grants import (
    WorkspaceFileLimits,
    WorkspaceGrantError,
    WorkspaceGrantV1,
    WorkspaceModelBudget,
)


WORKFLOW_ACTIVATION_SCHEMA_VERSION = 1
MAX_STATE_BYTES = 4 * 1024 * 1024
_RESTORABLE_WORKFLOW_STATES = frozenset(
    {"completed", "stopped", "platform_corrupt", "paused", "waiting_user", "waiting_budget"}
)


class WorkflowActivationError(ValueError):
    """Stable activation failure safe to surface without document contents."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class WorkflowGrantRequest:
    read_patterns: tuple[str, ...]
    write_patterns: tuple[str, ...]
    model_routes: tuple[str, ...]
    content_sharing: str
    file_limits: WorkspaceFileLimits
    model_budget: WorkspaceModelBudget
    lifetime_ms: int = 24 * 60 * 60 * 1_000

    def to_dict(self) -> dict[str, object]:
        return {
            "read_patterns": list(self.read_patterns),
            "write_patterns": list(self.write_patterns),
            "model_routes": list(self.model_routes),
            "content_sharing": self.content_sharing,
            "file_limits": self.file_limits.to_dict(),
            "model_budget": self.model_budget.to_dict(),
            "lifetime_ms": self.lifetime_ms,
        }


@dataclass(frozen=True)
class WorkflowActivation:
    canonical_document_path: str
    workflow_sha256: str
    workflow_id: str
    version: str
    name: str
    description: str
    outcome: str
    inputs: tuple[dict[str, object], ...]
    outputs: tuple[dict[str, object], ...]
    grant_request: WorkflowGrantRequest
    state_directory: str
    grant_status: str
    grant: dict[str, object] | None
    run: dict[str, object] | None
    document_size_bytes: int
    schema_version: int = WORKFLOW_ACTIVATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "document_kind": "workflow",
            "canonical_document_path": self.canonical_document_path,
            "workflow_sha256": self.workflow_sha256,
            "workflow_id": self.workflow_id,
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "outcome": self.outcome,
            "inputs": list(self.inputs),
            "outputs": list(self.outputs),
            "grant_request": self.grant_request.to_dict(),
            "state_directory": self.state_directory,
            "grant_status": self.grant_status,
            "grant": self.grant,
            "run": self.run,
            "document_size_bytes": self.document_size_bytes,
            "sealed_document_immutable": True,
        }


def prepare_workflow_activation(
    document_path: str | Path,
    *,
    state_root: str | Path,
) -> WorkflowActivation:
    """Validate exact document bytes before reading any durable run authority."""

    document, canonical = _document(document_path)
    state_directory = _workflow_state_directory(state_root, document.sha256)
    grant, grant_status = _load_grant(state_directory, document)
    run = _load_optional_mapping(state_directory / "runtime-state.json")
    if run is not None and run.get("workflow_sha256") != document.sha256:
        raise WorkflowActivationError("workflow_runtime_identity_mismatch")
    run = _project_restored_run(state_directory, run)
    spec = document.spec
    outcomes = [item.description.strip() or item.id for item in spec.outputs]
    outcome = "; ".join(outcomes)
    return WorkflowActivation(
        canonical_document_path=str(canonical),
        workflow_sha256=document.sha256,
        workflow_id=spec.workflow_id,
        version=spec.version,
        name=spec.name,
        description=spec.description,
        outcome=outcome,
        inputs=tuple(item.to_dict() for item in spec.inputs),
        outputs=tuple(item.to_dict() for item in spec.outputs),
        grant_request=_grant_request(document),
        state_directory=str(state_directory),
        grant_status=grant_status,
        grant=_grant_summary(grant),
        run=run,
        document_size_bytes=document.size_bytes,
    )


def bind_workflow_grant(
    document_path: str | Path,
    *,
    state_root: str | Path,
    workspace_root: str | Path,
    lifetime_ms: int | None = None,
    now_ms: int | None = None,
) -> WorkflowActivation:
    document, _ = _document(document_path)
    state_directory = _workflow_state_directory(state_root, document.sha256)
    request = _grant_request(document)
    try:
        grant = WorkspaceGrantV1.create(
            workspace_root,
            workflow_sha256=document.sha256,
            read_patterns=request.read_patterns,
            write_patterns=request.write_patterns,
            providers=request.model_routes,
            content_sharing=request.content_sharing,
            file_limits=request.file_limits,
            model_budget=request.model_budget,
            lifetime_ms=lifetime_ms or request.lifetime_ms,
            now_ms=now_ms,
        )
    except WorkspaceGrantError as exc:
        raise WorkflowActivationError(exc.code, field=exc.field) from exc
    state_directory.mkdir(parents=True, exist_ok=True)
    _atomic_write_mapping(state_directory / "workspace-grant.json", grant.to_dict())
    return prepare_workflow_activation(document_path, state_root=state_root)


def revoke_workflow_grant(
    document_path: str | Path,
    *,
    state_root: str | Path,
    now_ms: int | None = None,
) -> WorkflowActivation:
    document, _ = _document(document_path)
    state_directory = _workflow_state_directory(state_root, document.sha256)
    grant = _require_active_grant(state_directory, document)
    _atomic_write_mapping(
        state_directory / "workspace-grant.json",
        grant.revoke(now_ms=now_ms).to_dict(),
    )
    return prepare_workflow_activation(document_path, state_root=state_root)


def load_active_workflow_grant(
    document_path: str | Path,
    *,
    state_root: str | Path,
) -> tuple[LMXFlowDocument, Path, WorkspaceGrantV1]:
    document, _ = _document(document_path)
    state_directory = _workflow_state_directory(state_root, document.sha256)
    return document, state_directory, _require_active_grant(state_directory, document)


def validate_workflow_inputs(
    document: LMXFlowDocument,
    values: object,
) -> dict[str, object]:
    if not isinstance(values, Mapping):
        raise WorkflowActivationError("workflow_inputs_mapping_required", field="inputs")
    definitions = {item.id: item for item in document.spec.inputs}
    unknown = set(values) - set(definitions)
    if unknown:
        raise WorkflowActivationError(
            "workflow_input_unknown", field=f"inputs.{sorted(map(str, unknown))[0]}"
        )
    result: dict[str, object] = {}
    for input_id, definition in definitions.items():
        if input_id not in values:
            if definition.required:
                raise WorkflowActivationError(
                    "workflow_input_required", field=f"inputs.{input_id}"
                )
            continue
        result[input_id] = _input_value(definition, values[input_id])
    return result


def _input_value(definition: WorkflowInput, value: object) -> object:
    field = f"inputs.{definition.id}"
    if definition.type in {"text", "enum"}:
        if not isinstance(value, str) or len(value) > 65_536:
            raise WorkflowActivationError("workflow_input_type_invalid", field=field)
        if definition.type == "enum" and value not in definition.options:
            raise WorkflowActivationError("workflow_input_option_invalid", field=field)
        return value
    if definition.type == "boolean":
        if type(value) is not bool:
            raise WorkflowActivationError("workflow_input_type_invalid", field=field)
        return value
    if definition.type == "integer":
        if type(value) is not int:
            raise WorkflowActivationError("workflow_input_type_invalid", field=field)
        return value
    if definition.type in {"file", "directory"}:
        if not isinstance(value, str) or not value or len(value) > 1_024:
            raise WorkflowActivationError("workflow_input_path_invalid", field=field)
        if "\\" in value or "\x00" in value or value.startswith(("/", "~/", "//")):
            raise WorkflowActivationError("workflow_input_path_invalid", field=field)
        path = PurePosixPath(value)
        if path.is_absolute() or any(part in {"", ".", ".."} or ":" in part for part in path.parts):
            raise WorkflowActivationError("workflow_input_path_invalid", field=field)
        return path.as_posix()
    raise WorkflowActivationError("workflow_input_type_unsupported", field=field)


def _grant_request(document: LMXFlowDocument) -> WorkflowGrantRequest:
    spec = document.spec
    attempts = sum(node.max_attempts for node in spec.nodes)
    operations = min(100_000, max(64, attempts * 8))
    input_bytes = min(1_073_741_824, spec.budget.max_input_bytes)
    output_bytes = min(1_073_741_824, spec.budget.max_output_bytes)
    frontier_tokens = min(
        100_000_000,
        spec.budget.max_frontier_calls * max(1, spec.budget.max_output_bytes // 4),
    )
    sharing = "declared_inputs_and_outputs" if "frontier" in spec.capabilities.models else "none"
    return WorkflowGrantRequest(
        read_patterns=spec.capabilities.read_patterns,
        write_patterns=spec.capabilities.write_patterns,
        model_routes=spec.capabilities.models,
        content_sharing=sharing,
        file_limits=WorkspaceFileLimits(
            max_operations=operations,
            max_files_per_list=spec.budget.max_collection_items,
            max_file_read_bytes=input_bytes,
            max_total_read_bytes=input_bytes,
            max_file_write_bytes=output_bytes,
            max_total_write_bytes=output_bytes,
        ),
        model_budget=WorkspaceModelBudget(
            max_model_calls=spec.budget.max_model_calls,
            max_frontier_calls=spec.budget.max_frontier_calls,
            max_frontier_tokens=frontier_tokens,
        ),
    )


def _document(path: str | Path) -> tuple[LMXFlowDocument, Path]:
    candidate = Path(path)
    if candidate.suffix.lower() != ".lmxflow":
        raise WorkflowActivationError("workflow_document_extension_invalid", field="document")
    try:
        document = read_lmxflow(candidate)
        canonical = candidate.resolve(strict=True)
    except LMXFlowValidationError as exc:
        raise WorkflowActivationError(exc.code, field=exc.field) from exc
    except (FileNotFoundError, OSError) as exc:
        raise WorkflowActivationError("workflow_document_unavailable", field="document") from exc
    return document, canonical


def _workflow_state_directory(state_root: str | Path, workflow_sha256: str) -> Path:
    raw = Path(state_root)
    if raw.is_symlink():
        raise WorkflowActivationError("workflow_state_root_symlink", field="state_root")
    try:
        raw.mkdir(parents=True, exist_ok=True)
        root = raw.resolve(strict=True)
    except OSError as exc:
        raise WorkflowActivationError("workflow_state_root_unavailable", field="state_root") from exc
    if not root.is_dir():
        raise WorkflowActivationError("workflow_state_root_not_directory", field="state_root")
    candidate = root / workflow_sha256
    if candidate.is_symlink():
        raise WorkflowActivationError("workflow_state_directory_symlink", field="state_root")
    if candidate.exists():
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise WorkflowActivationError(
                "workflow_state_directory_unavailable", field="state_root"
            ) from exc
        if not resolved.is_dir() or resolved.parent != root or resolved != candidate.absolute():
            raise WorkflowActivationError(
                "workflow_state_directory_invalid", field="state_root"
            )
    return candidate


def _load_grant(
    state_directory: Path,
    document: LMXFlowDocument,
) -> tuple[WorkspaceGrantV1 | None, str]:
    value = _load_optional_mapping(state_directory / "workspace-grant.json")
    if value is None:
        return None, "required"
    try:
        grant = WorkspaceGrantV1.from_mapping(value)
        grant.assert_active(document.sha256)
    except WorkspaceGrantError as exc:
        if exc.code == "grant_revoked":
            return WorkspaceGrantV1.from_mapping(value), "revoked"
        if exc.code == "grant_expired":
            return WorkspaceGrantV1.from_mapping(value), "expired"
        raise WorkflowActivationError(exc.code, field=exc.field) from exc
    return grant, "active"


def _require_active_grant(state_directory: Path, document: LMXFlowDocument) -> WorkspaceGrantV1:
    grant, status = _load_grant(state_directory, document)
    if grant is None or status != "active":
        raise WorkflowActivationError(f"workflow_grant_{status}", field="grant")
    return grant


def _grant_summary(grant: WorkspaceGrantV1 | None) -> dict[str, object] | None:
    if grant is None:
        return None
    return {**grant.public_summary(), "root_path": grant.root_path}


def _load_optional_mapping(path: Path) -> dict[str, object] | None:
    if not path.exists():
        return None
    if path.is_symlink():
        raise WorkflowActivationError("workflow_state_symlink", field=path.name)
    try:
        details = path.stat()
        if not path.is_file() or details.st_size > MAX_STATE_BYTES:
            raise WorkflowActivationError("workflow_state_invalid", field=path.name)
        value = json.loads(path.read_text(encoding="utf-8"))
    except WorkflowActivationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WorkflowActivationError("workflow_state_invalid", field=path.name) from exc
    if not isinstance(value, dict):
        raise WorkflowActivationError("workflow_state_invalid", field=path.name)
    return value


def _project_restored_run(
    state_directory: Path,
    run: dict[str, object] | None,
) -> dict[str, object] | None:
    """Prefer a matching controller snapshot over stale launch-state text."""

    if run is None:
        return None
    engine = _load_optional_mapping(state_directory / "engine-snapshot.json")
    if engine is None or engine.get("run_id") != run.get("run_id"):
        return run
    workflow_state = engine.get("workflow_state")
    if workflow_state not in _RESTORABLE_WORKFLOW_STATES:
        return run
    return {**run, "status": workflow_state, "process": None}


def _atomic_write_mapping(path: Path, value: Mapping[str, object]) -> None:
    encoded = (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_STATE_BYTES:
        raise WorkflowActivationError("workflow_state_too_large", field=path.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise WorkflowActivationError("workflow_state_symlink", field=path.name)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600)
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        os.chmod(path, 0o600)
    except OSError as exc:
        raise WorkflowActivationError("workflow_state_write_failed", field=path.name) from exc
    finally:
        if temporary:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                pass


__all__ = [
    "WORKFLOW_ACTIVATION_SCHEMA_VERSION",
    "WorkflowActivation",
    "WorkflowActivationError",
    "WorkflowGrantRequest",
    "bind_workflow_grant",
    "load_active_workflow_grant",
    "prepare_workflow_activation",
    "revoke_workflow_grant",
    "validate_workflow_inputs",
]
