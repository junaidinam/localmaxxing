from __future__ import annotations

from pathlib import Path

import pytest

from localmaxxing_runtime_core.workflow_grants import (
    WorkspaceFileLimits,
    WorkspaceGrantError,
    WorkspaceGrantV1,
    WorkspaceModelBudget,
)


WORKFLOW_SHA = "a" * 64


def limits(**overrides: int) -> WorkspaceFileLimits:
    values = {
        "max_operations": 100,
        "max_files_per_list": 20,
        "max_file_read_bytes": 1024,
        "max_total_read_bytes": 4096,
        "max_file_write_bytes": 1024,
        "max_total_write_bytes": 4096,
    }
    values.update(overrides)
    return WorkspaceFileLimits(**values)


def model_budget(**overrides: int) -> WorkspaceModelBudget:
    values = {
        "max_model_calls": 10,
        "max_frontier_calls": 2,
        "max_frontier_tokens": 20_000,
    }
    values.update(overrides)
    return WorkspaceModelBudget(**values)


def grant(root: Path, **overrides: object) -> WorkspaceGrantV1:
    values = {
        "workflow_sha256": WORKFLOW_SHA,
        "read_patterns": ("inputs/**",),
        "write_patterns": ("outputs/**",),
        "providers": ("local", "frontier"),
        "content_sharing": "declared_inputs",
        "file_limits": limits(),
        "model_budget": model_budget(),
        "lifetime_ms": 10_000,
        "now_ms": 1_000,
        "grant_id": "grant-" + "b" * 32,
    }
    values.update(overrides)
    return WorkspaceGrantV1.create(root, **values)  # type: ignore[arg-type]


def assert_code(code: str, operation) -> None:
    with pytest.raises(WorkspaceGrantError) as captured:
        operation()
    assert captured.value.code == code


def test_grant_round_trip_digest_and_public_summary_hide_host_path(tmp_path: Path) -> None:
    value = grant(tmp_path)
    restored = WorkspaceGrantV1.from_mapping(value.to_dict())
    assert restored == value
    assert restored.digest == value.digest
    assert restored.root_token == value.root_token
    summary = restored.public_summary()
    assert "root_path" not in summary
    assert str(tmp_path) not in str(summary)
    restored.assert_active(WORKFLOW_SHA, now_ms=2_000)


def test_grant_rejects_workflow_mismatch_expiry_and_revocation(tmp_path: Path) -> None:
    value = grant(tmp_path)
    assert_code("grant_workflow_mismatch", lambda: value.assert_active("c" * 64, now_ms=2_000))
    assert_code("grant_expired", lambda: value.assert_active(WORKFLOW_SHA, now_ms=11_000))

    revoked = value.revoke(now_ms=2_000)
    assert revoked.revoked_at_ms == 2_000
    assert_code("grant_revoked", lambda: revoked.assert_active(WORKFLOW_SHA, now_ms=2_001))
    assert revoked.revoke(now_ms=3_000) is revoked


def test_grant_is_invalid_after_root_replacement(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    value = grant(root)
    moved = tmp_path / "old-root"
    root.rename(moved)
    root.mkdir()
    assert_code("grant_root_replaced", lambda: value.assert_active(WORKFLOW_SHA, now_ms=2_000))


def test_grant_rejects_symlink_root(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    assert_code("grant_root_symlink_rejected", lambda: grant(link))


@pytest.mark.parametrize(
    "pattern",
    ["../secret", "/tmp/secret", "C:/secret", "inputs/.ssh/*", "inputs/[ab]"],
)
def test_grant_rejects_unsafe_or_sensitive_patterns(tmp_path: Path, pattern: str) -> None:
    expected = "grant_sensitive_pattern" if ".ssh" in pattern else "grant_pattern_unsafe"
    assert_code(expected, lambda: grant(tmp_path, read_patterns=(pattern,)))


def test_grant_is_offline_and_provider_budgets_are_consistent(tmp_path: Path) -> None:
    value = grant(tmp_path)
    mapping = value.to_dict()
    mapping["network"] = "internet"
    assert_code("grant_network_forbidden", lambda: WorkspaceGrantV1.from_mapping(mapping))

    assert_code(
        "grant_frontier_budget_without_provider",
        lambda: grant(tmp_path, providers=("local",)),
    )
    assert_code(
        "grant_model_limit_inconsistent",
        lambda: model_budget(max_model_calls=1, max_frontier_calls=2),
    )


def test_file_limits_require_finite_consistent_ceilings() -> None:
    assert_code("grant_integer_required", lambda: limits(max_operations=True))
    assert_code(
        "grant_read_limit_inconsistent",
        lambda: limits(max_file_read_bytes=1024, max_total_read_bytes=512),
    )
    assert_code(
        "grant_write_limit_inconsistent",
        lambda: limits(max_file_write_bytes=1024, max_total_write_bytes=512),
    )


def test_unknown_durable_grant_fields_fail_closed(tmp_path: Path) -> None:
    mapping = grant(tmp_path).to_dict()
    mapping["shell"] = True
    assert_code("grant_unknown_field", lambda: WorkspaceGrantV1.from_mapping(mapping))


def test_malformed_durable_grant_collections_fail_with_stable_errors(tmp_path: Path) -> None:
    mapping = grant(tmp_path).to_dict()
    mapping["read_patterns"] = 42
    assert_code("grant_pattern_list_invalid", lambda: WorkspaceGrantV1.from_mapping(mapping))

    mapping = grant(tmp_path).to_dict()
    mapping["providers"] = 42
    assert_code("grant_provider_list_invalid", lambda: WorkspaceGrantV1.from_mapping(mapping))

    mapping = grant(tmp_path).to_dict()
    mapping["root_path"] = None
    assert_code("grant_root_not_canonical", lambda: WorkspaceGrantV1.from_mapping(mapping))
