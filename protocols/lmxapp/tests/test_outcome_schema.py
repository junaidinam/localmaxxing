from __future__ import annotations

import hashlib

import pytest

from localmaxxing_lmxapp.outcome_schema import (
    OutcomeArtifact,
    OutcomeManifest,
    OutcomeManifestError,
)


def artifact(*, media_type: str = "text/markdown", role: str = "primary_manuscript") -> OutcomeArtifact:
    data = b"# A Book\n"
    return OutcomeArtifact(
        artifact_id="manuscript",
        role=role,
        presentation_role="primary",
        path="payload/manuscript/book.md",
        media_type=media_type,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def test_reader_manifest_is_canonical_and_round_trips() -> None:
    manifest = OutcomeManifest(
        package_id="ai.localmaxxing.example-book",
        name="Example Book",
        version="1.0.0",
        atlas_profile="novel-v1",
        presentation_profile="reader-v1",
        primary_artifact_id="manuscript",
        artifacts=(artifact(),),
        language="en-US",
    )
    assert OutcomeManifest.from_mapping(manifest.to_dict()) == manifest
    assert manifest.render().endswith(b"\n")
    assert manifest.digest() == hashlib.sha256(manifest.render()).hexdigest()


def test_passive_profile_rejects_capabilities() -> None:
    with pytest.raises(OutcomeManifestError, match="passive_capability_rejected"):
        OutcomeManifest(
            package_id="ai.localmaxxing.example-book",
            name="Example Book",
            version="1.0.0",
            atlas_profile="novel-v1",
            presentation_profile="reader-v1",
            primary_artifact_id="manuscript",
            artifacts=(artifact(),),
            capabilities=("managed-data-v1",),
        )


def test_reader_rejects_non_text_primary() -> None:
    with pytest.raises(OutcomeManifestError, match="reader_media_type_required"):
        OutcomeManifest(
            package_id="ai.localmaxxing.example-book",
            name="Example Book",
            version="1.0.0",
            atlas_profile="novel-v1",
            presentation_profile="reader-v1",
            primary_artifact_id="manuscript",
            artifacts=(artifact(media_type="application/pdf"),),
        )


def test_opaque_artifact_browser_requires_renderable_preview() -> None:
    with pytest.raises(OutcomeManifestError, match="artifact_preview_required"):
        OutcomeManifest(
            package_id="ai.localmaxxing.future-output",
            name="Future Output",
            version="1.0.0",
            atlas_profile="custom.future-v1",
            presentation_profile="artifact-browser-v1",
            primary_artifact_id="manuscript",
            artifacts=(artifact(media_type="application/octet-stream"),),
        )
