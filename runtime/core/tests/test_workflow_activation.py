from __future__ import annotations

import json
from pathlib import Path

import pytest

from localmaxxing_runtime_core.workflow_activation import (
    WorkflowActivationError,
    bind_workflow_grant,
    prepare_workflow_activation,
    revoke_workflow_grant,
    validate_workflow_inputs,
)
from localmaxxing_lmxflow.document import read_lmxflow


ROOT = Path(__file__).resolve().parents[4]
VALID = ROOT / "protocols/lmxflow/conformance/v1/valid/basic-folder-flow.lmxflow"


def flow_copy(tmp_path: Path) -> Path:
    target = tmp_path / "Basic Folder Flow.lmxflow"
    target.write_bytes(VALID.read_bytes())
    return target


def test_prepare_validates_sealed_bytes_and_describes_exact_grant(tmp_path: Path) -> None:
    flow = flow_copy(tmp_path)
    activation = prepare_workflow_activation(flow, state_root=tmp_path / "state")

    assert activation.workflow_sha256 == read_lmxflow(flow).sha256
    assert activation.canonical_document_path == str(flow.resolve())
    assert activation.outcome == "Digest-bound run receipt."
    assert activation.grant_status == "required"
    assert activation.grant is None
    assert activation.grant_request.read_patterns == ("inputs/**",)
    assert activation.grant_request.write_patterns == ()
    assert activation.grant_request.model_routes == ("local",)
    assert activation.to_dict()["sealed_document_immutable"] is True


def test_first_folder_grant_is_digest_bound_visible_and_revocable(tmp_path: Path) -> None:
    flow = flow_copy(tmp_path)
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    active = bind_workflow_grant(
        flow,
        state_root=tmp_path / "state",
        workspace_root=workspace,
    )

    assert active.grant_status == "active"
    assert active.grant is not None
    assert active.grant["root_path"] == str(workspace.resolve())
    assert active.grant["workflow_sha256"] == active.workflow_sha256
    assert active.grant["providers"] == ["local"]
    assert active.grant["model_budget"]["max_model_calls"] == 0

    revoked = revoke_workflow_grant(flow, state_root=tmp_path / "state")
    assert revoked.grant_status == "revoked"
    assert revoked.grant is not None and revoked.grant["revoked"] is True


def test_invalid_document_fails_before_state_or_grant_creation(tmp_path: Path) -> None:
    value = json.loads(VALID.read_text(encoding="utf-8"))
    flow = tmp_path / "tampered.lmxflow"
    flow.write_text(json.dumps(value), encoding="utf-8")
    state = tmp_path / "state"

    with pytest.raises(WorkflowActivationError) as captured:
        prepare_workflow_activation(flow, state_root=state)

    assert captured.value.reason == "non_canonical_document"
    assert not state.exists()


def test_input_validation_is_exact_typed_and_root_relative(tmp_path: Path) -> None:
    document = read_lmxflow(flow_copy(tmp_path))
    assert validate_workflow_inputs(document, {"source": "inputs/a.txt"}) == {
        "source": "inputs/a.txt"
    }
    with pytest.raises(WorkflowActivationError, match="workflow_input_required"):
        validate_workflow_inputs(document, {})
    with pytest.raises(WorkflowActivationError, match="workflow_input_path_invalid"):
        validate_workflow_inputs(document, {"source": "../secret.txt"})
    with pytest.raises(WorkflowActivationError, match="workflow_input_unknown"):
        validate_workflow_inputs(
            document, {"source": "inputs/a.txt", "extra": "not admitted"}
        )


def test_changed_document_cannot_reuse_existing_grant(tmp_path: Path) -> None:
    flow = flow_copy(tmp_path)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    activation = bind_workflow_grant(
        flow, state_root=tmp_path / "state", workspace_root=workspace
    )
    grant_path = Path(activation.state_directory) / "workspace-grant.json"
    value = json.loads(grant_path.read_text(encoding="utf-8"))
    value["workflow_sha256"] = "0" * 64
    grant_path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(WorkflowActivationError) as captured:
        prepare_workflow_activation(flow, state_root=tmp_path / "state")
    assert captured.value.reason == "grant_workflow_mismatch"


def test_prepare_restores_matching_terminal_engine_state_over_stale_launch_status(
    tmp_path: Path,
) -> None:
    flow = flow_copy(tmp_path)
    digest = read_lmxflow(flow).sha256
    state_directory = tmp_path / "state" / digest
    state_directory.mkdir(parents=True)
    (state_directory / "runtime-state.json").write_text(
        json.dumps(
            {
                "workflow_sha256": digest,
                "run_id": "run-terminal",
                "status": "running",
                "process": {"pid": 999_999},
            }
        ),
        encoding="utf-8",
    )
    (state_directory / "engine-snapshot.json").write_text(
        json.dumps(
            {
                "run_id": "run-terminal",
                "workflow_state": "completed",
            }
        ),
        encoding="utf-8",
    )

    activation = prepare_workflow_activation(flow, state_root=tmp_path / "state")

    assert activation.run is not None
    assert activation.run["status"] == "completed"
    assert activation.run["process"] is None


def test_digest_state_directory_cannot_be_redirected_by_symlink(tmp_path: Path) -> None:
    flow = flow_copy(tmp_path)
    state = tmp_path / "state"
    state.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    digest = read_lmxflow(flow).sha256
    (state / digest).symlink_to(outside, target_is_directory=True)

    with pytest.raises(WorkflowActivationError) as captured:
        prepare_workflow_activation(flow, state_root=state)

    assert captured.value.reason == "workflow_state_directory_symlink"
