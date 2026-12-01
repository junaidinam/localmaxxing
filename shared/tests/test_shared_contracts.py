from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
from pathlib import Path

import pytest

from localmaxxing_shared import (
    ProjectLayout,
    ProjectLayoutError,
    atomic_write_json_state,
    generated_app_cache_root,
    read_json_state,
)
from localmaxxing_shared.project_layout import (
    PROJECT_PRODUCT_KIND_GENERATED_APP,
    PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW,
    ProjectProductKind,
    read_project_product_kind,
)


def test_shared_atomic_state_and_layout_smoke(tmp_path: Path) -> None:
    layout = ProjectLayout.from_root(tmp_path)
    layout.ensure_runtime_layout()
    state = layout.runtime / "state.json"

    atomic_write_json_state(state, {"value": 1}, allowed_root=layout.runtime)

    assert read_json_state(state, allowed_root=layout.runtime) == {"value": 1}
    assert state.read_text(encoding="utf-8") == json.dumps(
        {"value": 1}, sort_keys=True, indent=2
    ) + "\n"
    assert generated_app_cache_root(tmp_path) == layout.generated_app_cache


def test_shared_layout_rejects_parent_traversal(tmp_path: Path) -> None:
    layout = ProjectLayout.from_root(tmp_path)

    with pytest.raises(ProjectLayoutError, match="project_parent_traversal"):
        layout.resolve("../outside")


def _write_project_record(root: Path, value: object) -> Path:
    path = root / "project-inputs/project.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "product_kind",
    (
        PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW,
        PROJECT_PRODUCT_KIND_GENERATED_APP,
    ),
)
def test_product_kind_reader_returns_one_explicit_immutable_family(
    tmp_path: Path,
    product_kind: str,
) -> None:
    _write_project_record(
        tmp_path,
        {
            "schema_version": 1,
            "product_kind": product_kind,
            "idea": "Untrusted text cannot change the family.",
        },
    )

    result = read_project_product_kind(tmp_path)

    assert result == ProjectProductKind(
        product_kind=product_kind,
        schema_version=1,
        explicit=True,
        source="project_record",
    )
    assert result.is_local_workflow is (
        product_kind == PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW
    )
    assert result.is_generated_app is (
        product_kind == PROJECT_PRODUCT_KIND_GENERATED_APP
    )
    with pytest.raises(FrozenInstanceError):
        result.product_kind = "other"  # type: ignore[misc]


def test_product_kind_reader_requires_explicit_opt_in_for_legacy_missing_kind(
    tmp_path: Path,
) -> None:
    original = {
        "project_name": "Legacy Project",
        "idea": "Create a local workflow and an HTML application.",
    }
    path = _write_project_record(tmp_path, original)
    (tmp_path / "work").mkdir()
    (tmp_path / "work/index.html").write_text("<html></html>", encoding="utf-8")

    with pytest.raises(ProjectLayoutError) as caught:
        read_project_product_kind(tmp_path)
    assert caught.value.reason == "project_product_kind_missing"

    result = read_project_product_kind(tmp_path, allow_legacy_missing=True)

    assert result == ProjectProductKind(
        product_kind=PROJECT_PRODUCT_KIND_GENERATED_APP,
        schema_version=None,
        explicit=False,
        source="legacy_missing",
    )
    assert json.loads(path.read_text(encoding="utf-8")) == original


def test_product_kind_value_object_rejects_noncanonical_runtime_types() -> None:
    with pytest.raises(ProjectLayoutError) as schema:
        ProjectProductKind(
            product_kind=PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW,
            schema_version=True,
            explicit=True,
            source="project_record",
        )
    assert schema.value.reason == "project_product_schema_version_unsupported"

    with pytest.raises(ProjectLayoutError) as explicit:
        ProjectProductKind(
            product_kind=PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW,
            schema_version=1,
            explicit=1,  # type: ignore[arg-type]
            source="project_record",
        )
    assert explicit.value.reason == "project_product_kind_explicit_invalid"


@pytest.mark.parametrize(
    ("record", "reason"),
    (
        (
            {"schema_version": 1, "product_kind": None},
            "project_product_kind_invalid",
        ),
        (
            {"schema_version": 1, "product_kind": "local_workflow "},
            "project_product_kind_unsupported",
        ),
        (
            {"schema_version": 1, "product_kind": "unknown"},
            "project_product_kind_unsupported",
        ),
        (
            {"product_kind": "local_workflow"},
            "project_product_schema_version_missing",
        ),
        (
            {"schema_version": True, "product_kind": "local_workflow"},
            "project_product_schema_version_invalid",
        ),
        (
            {"schema_version": 2, "product_kind": "local_workflow"},
            "project_product_schema_version_unsupported",
        ),
    ),
)
def test_product_kind_reader_fails_closed_on_invalid_or_unknown_records(
    tmp_path: Path,
    record: object,
    reason: str,
) -> None:
    _write_project_record(tmp_path, record)

    with pytest.raises(ProjectLayoutError) as caught:
        read_project_product_kind(tmp_path, allow_legacy_missing=True)

    assert caught.value.reason == reason


@pytest.mark.parametrize(
    "encoded",
    (
        b"not json",
        b"[]",
        b'{"schema_version":1,"schema_version":1,"product_kind":"local_workflow"}',
        b'{"schema_version":1,"product_kind":"local_workflow","value":NaN}',
        b"\xff",
    ),
)
def test_product_kind_reader_rejects_malformed_json(
    tmp_path: Path,
    encoded: bytes,
) -> None:
    path = tmp_path / "project-inputs/project.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(encoded)

    with pytest.raises(ProjectLayoutError) as caught:
        read_project_product_kind(tmp_path, allow_legacy_missing=True)

    assert caught.value.reason == "project_product_record_invalid"


def test_product_kind_reader_rejects_missing_and_symlinked_records(
    tmp_path: Path,
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    with pytest.raises(ProjectLayoutError) as missing:
        read_project_product_kind(root, allow_legacy_missing=True)
    assert missing.value.reason == "project_product_record_missing"

    outside = tmp_path / "outside.json"
    outside.write_text(
        '{"schema_version":1,"product_kind":"local_workflow"}',
        encoding="utf-8",
    )
    inputs = root / "project-inputs"
    inputs.mkdir()
    (inputs / "project.json").symlink_to(outside)

    with pytest.raises(ProjectLayoutError) as unsafe:
        read_project_product_kind(root, allow_legacy_missing=True)
    assert unsafe.value.reason == "project_path_symlink"


@pytest.mark.parametrize(
    "identity_path",
    (
        "workflow/authoring-request.json",
        "runs/localmaxxing/workflow-authoring/parent.json",
    ),
)
def test_deleted_product_record_cannot_reclassify_workflow_as_uninitialized(
    tmp_path: Path,
    identity_path: str,
) -> None:
    marker = tmp_path / identity_path
    marker.parent.mkdir(parents=True)
    marker.write_text("{}", encoding="utf-8")

    with pytest.raises(ProjectLayoutError) as caught:
        read_project_product_kind(tmp_path, allow_legacy_missing=True)

    assert caught.value.reason == (
        "project_product_record_missing_with_workflow_identity"
    )
