from __future__ import annotations

import json
from pathlib import Path

from localmaxxing_lmxapp_builder import OutcomeBuildSource, build_outcome_archive
from localmaxxing_runtime_core.outcome_activation import prepare_outcome_activation
from localmaxxing_runtime_core.runtime_cli import main


def package(root: Path) -> Path:
    (root / "work").mkdir()
    (root / "work/book.md").write_text("# Northern Signal\n\nChapter one.\n", encoding="utf-8")
    build = build_outcome_archive(
        root,
        package_id="ai.localmaxxing.northern-signal",
        name="Northern Signal",
        version="1.0.0",
        atlas_profile="novel-v1",
        presentation_profile="reader-v1",
        primary_artifact_id="manuscript",
        artifacts=(OutcomeBuildSource("manuscript", "primary_manuscript", "primary", "work/book.md", "text/markdown"),),
        role="published_outcome",
    )
    path = root / "Northern Signal.lmxapp"
    path.write_bytes(build.archive_bytes)
    return path


def test_prepare_outcome_seals_payload_and_reuses_only_current_cache(tmp_path: Path) -> None:
    artifact = package(tmp_path)
    first = prepare_outcome_activation(artifact, cache_root=tmp_path / "cache")
    assert first.presentation_profile == "reader-v1"
    assert first.product_ready is True
    assert first.cache_reused is False
    primary = first.content_root_path / first.entry_resource_path
    assert primary.read_text(encoding="utf-8").startswith("# Northern")

    second = prepare_outcome_activation(artifact, cache_root=tmp_path / "cache")
    assert second.cache_reused is True
    primary.write_text("tampered", encoding="utf-8")
    repaired = prepare_outcome_activation(artifact, cache_root=tmp_path / "cache")
    assert repaired.cache_reused is False
    assert primary.read_text(encoding="utf-8").startswith("# Northern")


def test_prepare_open_cli_returns_portable_outcome_activation(tmp_path: Path, capsys) -> None:
    artifact = package(tmp_path)
    status = main([
        "prepare-open", str(artifact), "--cache-root", str(tmp_path / "cache"), "--json"
    ])
    payload = json.loads(capsys.readouterr().out)
    assert status == 0
    assert payload["activation"]["document_kind"] == "portable_outcome"
    assert payload["activation"]["runtime_kind"] == "portable_outcome"
    assert payload["activation"]["presentation_profile"] == "reader-v1"
