from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from localmaxxing_runtime_core.workflow_files import WorkflowFileBroker, WorkflowFileError
from localmaxxing_runtime_core.workflow_grants import (
    WorkspaceFileLimits,
    WorkspaceGrantV1,
    WorkspaceModelBudget,
)


WORKFLOW_SHA = "d" * 64


def broker(root: Path, **limit_overrides: int) -> WorkflowFileBroker:
    limit_values = {
        "max_operations": 100,
        "max_files_per_list": 20,
        "max_file_read_bytes": 1024,
        "max_total_read_bytes": 4096,
        "max_file_write_bytes": 1024,
        "max_total_write_bytes": 4096,
    }
    limit_values.update(limit_overrides)
    grant = WorkspaceGrantV1.create(
        root,
        workflow_sha256=WORKFLOW_SHA,
        read_patterns=("inputs/**",),
        write_patterns=("outputs/**",),
        providers=("local", "frontier"),
        content_sharing="declared_inputs",
        file_limits=WorkspaceFileLimits(**limit_values),
        model_budget=WorkspaceModelBudget(
            max_model_calls=10,
            max_frontier_calls=2,
            max_frontier_tokens=20_000,
        ),
        lifetime_ms=60_000,
    )
    return WorkflowFileBroker(grant, workflow_sha256=WORKFLOW_SHA)


def layout(tmp_path: Path) -> tuple[Path, WorkflowFileBroker]:
    (tmp_path / "inputs" / "nested").mkdir(parents=True)
    (tmp_path / "outputs").mkdir()
    (tmp_path / "inputs" / "a.txt").write_text("alpha", encoding="utf-8")
    (tmp_path / "inputs" / "nested" / "b.txt").write_text("beta", encoding="utf-8")
    return tmp_path, broker(tmp_path)


def assert_code(code: str, operation) -> None:
    with pytest.raises(WorkflowFileError) as captured:
        operation()
    assert captured.value.code == code


def test_list_and_read_are_bounded_and_use_only_logical_paths(tmp_path: Path) -> None:
    root, files = layout(tmp_path)
    listed = files.list_files("inputs/**")
    assert [item.logical_path for item in listed.files] == [
        "inputs/a.txt",
        "inputs/nested/b.txt",
    ]
    assert all(str(root) not in item.logical_path for item in listed.files)
    assert all(len(item.path_token) == 64 for item in listed.files)

    read = files.read_text("inputs/a.txt")
    assert read.content == "alpha"
    assert read.sha256 == hashlib.sha256(b"alpha").hexdigest()
    assert files.total_read_bytes == 5
    assert [receipt.operation for receipt in files.receipts()] == ["list", "read"]


def test_receipts_are_redacted_and_bind_preimage_and_result(tmp_path: Path) -> None:
    _, files = layout(tmp_path)
    created = files.create_text("outputs/result.txt", "first")
    replaced = files.replace_text(
        "outputs/result.txt",
        "second",
        expected_preimage_sha256=created.sha256,
    )
    assert created.receipt.preimage_sha256 is None
    assert created.receipt.result_sha256 == hashlib.sha256(b"first").hexdigest()
    assert replaced.receipt.preimage_sha256 == created.sha256
    assert replaced.receipt.result_sha256 == hashlib.sha256(b"second").hexdigest()
    assert (tmp_path / "outputs/result.txt").read_text(encoding="utf-8") == "second"

    encoded = json.dumps([item.to_dict() for item in files.receipts()])
    assert str(tmp_path) not in encoded
    assert "outputs/result.txt" not in encoded
    assert "first" not in encoded
    assert "second" not in encoded


def test_write_authorized_create_or_replace_does_not_require_read_grant(
    tmp_path: Path,
) -> None:
    _, files = layout(tmp_path)

    created = files.create_or_replace_text("outputs/result.txt", "first")
    replaced = files.create_or_replace_text("outputs/result.txt", "second")

    assert created.receipt.operation == "create"
    assert created.receipt.preimage_sha256 is None
    assert replaced.receipt.operation == "replace"
    assert replaced.receipt.preimage_sha256 == created.sha256
    assert replaced.receipt.result_sha256 == hashlib.sha256(b"second").hexdigest()
    assert files.total_read_bytes == 0
    assert (tmp_path / "outputs/result.txt").read_text(encoding="utf-8") == "second"


def test_preimage_mismatch_preserves_existing_file(tmp_path: Path) -> None:
    _, files = layout(tmp_path)
    target = tmp_path / "outputs/result.txt"
    target.write_text("original", encoding="utf-8")
    assert_code(
        "file_preimage_mismatch",
        lambda: files.replace_text(
            "outputs/result.txt",
            "replacement",
            expected_preimage_sha256="0" * 64,
        ),
    )
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(target.parent.glob(".lmxflow-*.tmp"))


def test_failed_atomic_replace_preserves_existing_and_removes_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, files = layout(tmp_path)
    target = tmp_path / "outputs/result.txt"
    target.write_text("original", encoding="utf-8")
    preimage = hashlib.sha256(b"original").hexdigest()

    def fail_replace(*args, **kwargs):
        raise OSError("injected replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    assert_code(
        "file_write_failed",
        lambda: files.replace_text(
            "outputs/result.txt", "replacement", expected_preimage_sha256=preimage
        ),
    )
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(target.parent.glob(".lmxflow-*.tmp"))


@pytest.mark.parametrize(
    "path",
    ["../secret", "/tmp/secret", "inputs/../../secret", "C:/secret", "~/secret"],
)
def test_traversal_and_absolute_paths_fail_closed(tmp_path: Path, path: str) -> None:
    _, files = layout(tmp_path)
    assert_code("file_path_unsafe", lambda: files.read_bytes(path))


def test_ungranted_read_write_and_list_patterns_fail_closed(tmp_path: Path) -> None:
    _, files = layout(tmp_path)
    (tmp_path / "other.txt").write_text("other", encoding="utf-8")
    assert_code("file_read_not_granted", lambda: files.read_bytes("other.txt"))
    assert_code("file_write_not_granted", lambda: files.create_text("other.txt", "x"))
    assert_code("file_pattern_not_granted", lambda: files.list_files("inputs/*.txt"))


def test_single_segment_wildcard_does_not_authorize_nested_write(tmp_path: Path) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "outputs" / "nested").mkdir(parents=True)
    grant = WorkspaceGrantV1.create(
        tmp_path,
        workflow_sha256=WORKFLOW_SHA,
        read_patterns=(),
        write_patterns=("outputs/*",),
        providers=("local",),
        content_sharing="none",
        file_limits=WorkspaceFileLimits(
            max_operations=10,
            max_files_per_list=10,
            max_file_read_bytes=1024,
            max_total_read_bytes=1024,
            max_file_write_bytes=1024,
            max_total_write_bytes=1024,
        ),
        model_budget=WorkspaceModelBudget(
            max_model_calls=1, max_frontier_calls=0, max_frontier_tokens=0
        ),
    )
    files = WorkflowFileBroker(grant, workflow_sha256=WORKFLOW_SHA)
    files.create_text("outputs/top.txt", "ok")
    assert_code(
        "file_write_not_granted",
        lambda: files.create_text("outputs/nested/result.txt", "blocked"),
    )


def test_parent_and_leaf_symlinks_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "outputs").mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    (tmp_path / "inputs" / "leaf.txt").symlink_to(outside / "secret.txt")
    (tmp_path / "inputs" / "parent").symlink_to(outside, target_is_directory=True)
    files = broker(tmp_path)

    assert_code("file_symlink_rejected", lambda: files.read_bytes("inputs/leaf.txt"))
    assert_code("file_parent_unsafe", lambda: files.read_bytes("inputs/parent/secret.txt"))
    assert_code("file_symlink_rejected", lambda: files.list_files("inputs/**"))


def test_write_leaf_symlink_fails_without_touching_target(tmp_path: Path) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "outputs").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("safe", encoding="utf-8")
    (tmp_path / "outputs" / "result.txt").symlink_to(outside)
    files = broker(tmp_path)
    assert_code(
        "file_symlink_rejected",
        lambda: files.create_text("outputs/result.txt", "changed"),
    )
    assert outside.read_text(encoding="utf-8") == "safe"


def test_hard_links_and_special_files_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "outputs").mkdir()
    original = tmp_path / "inputs/original.txt"
    original.write_text("value", encoding="utf-8")
    os.link(original, tmp_path / "inputs/linked.txt")
    fifo = tmp_path / "inputs/pipe"
    os.mkfifo(fifo)
    files = broker(tmp_path)
    assert_code("file_hardlink_rejected", lambda: files.read_bytes("inputs/linked.txt"))
    assert_code("file_special_rejected", lambda: files.read_bytes("inputs/pipe"))


def test_per_file_total_count_and_operation_limits_are_enforced(tmp_path: Path) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "outputs").mkdir()
    (tmp_path / "inputs/a.txt").write_bytes(b"abc")
    (tmp_path / "inputs/b.txt").write_bytes(b"def")

    reads = broker(
        tmp_path,
        max_file_read_bytes=4,
        max_total_read_bytes=5,
        max_file_write_bytes=4,
        max_total_write_bytes=5,
    )
    reads.read_bytes("inputs/a.txt")
    assert_code("file_total_read_limit_exceeded", lambda: reads.read_bytes("inputs/b.txt"))
    reads.create_bytes("outputs/a.txt", b"abc")
    assert_code("file_total_write_limit_exceeded", lambda: reads.create_bytes("outputs/b.txt", b"def"))

    listing = broker(tmp_path, max_files_per_list=1)
    assert_code("file_list_limit_exceeded", lambda: listing.list_files("inputs/**"))

    one = broker(tmp_path, max_operations=1)
    one.read_bytes("inputs/a.txt")
    assert_code("file_operation_limit_exceeded", lambda: one.read_bytes("inputs/a.txt"))


def test_root_replacement_invalidates_existing_broker(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "inputs").mkdir(parents=True)
    (root / "outputs").mkdir()
    (root / "inputs/a.txt").write_text("old", encoding="utf-8")
    files = broker(root)
    moved = tmp_path / "moved"
    root.rename(moved)
    (root / "inputs").mkdir(parents=True)
    (root / "outputs").mkdir()
    (root / "inputs/a.txt").write_text("new", encoding="utf-8")
    assert_code("grant_root_replaced", lambda: files.read_bytes("inputs/a.txt"))


def test_broker_exposes_no_delete_shell_code_or_network_effect(tmp_path: Path) -> None:
    _, files = layout(tmp_path)
    for name in ("delete", "shell", "execute", "network", "fetch"):
        assert not hasattr(files, name)
