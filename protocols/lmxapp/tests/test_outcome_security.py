from __future__ import annotations

import hashlib

import pytest

from localmaxxing_lmxapp.outcome_schema import OutcomeArtifact, OutcomeManifest


def test_artifact_path_is_scoped_to_its_id() -> None:
    with pytest.raises(ValueError, match="artifact_path_scope_mismatch"):
        OutcomeArtifact(
            artifact_id="preview",
            role="preview",
            presentation_role="primary",
            path="payload/other/readme.md",
            media_type="text/markdown",
            size_bytes=1,
            sha256=hashlib.sha256(b"x").hexdigest(),
        )


def test_related_artifact_must_exist() -> None:
    primary = OutcomeArtifact(
        artifact_id="report",
        role="research_report",
        presentation_role="primary",
        path="payload/report/report.md",
        media_type="text/markdown",
        size_bytes=1,
        sha256=hashlib.sha256(b"x").hexdigest(),
        related_artifact_ids=("sources",),
    )
    with pytest.raises(ValueError, match="artifact_relationship_invalid"):
        OutcomeManifest(
            package_id="ai.localmaxxing.report",
            name="Report",
            version="1.0.0",
            atlas_profile="research-v1",
            presentation_profile="research-report-v1",
            primary_artifact_id="report",
            artifacts=(primary,),
        )
