"""Sealed Runtime activation for passive LMXApp v2 outcomes."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from typing import Any

from localmaxxing_lmxapp.outcome_schema import canonical_json_bytes
from localmaxxing_lmxapp.outcome_security import (
    OutcomeSecurityError,
    load_outcome_archive,
)


OUTCOME_ACTIVATION_SCHEMA_VERSION = 2
OUTCOME_CACHE_MARKER = "outcome-cache.json"


class OutcomeActivationError(ValueError):
    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class OutcomeActivationArtifact:
    artifact_id: str
    role: str
    presentation_role: str
    path: str
    media_type: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "artifact_id": self.artifact_id,
            "role": self.role,
            "presentation_role": self.presentation_role,
            "path": self.path,
            "media_type": self.media_type,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class OutcomeActivation:
    canonical_artifact_path: Path
    artifact_sha256: str
    cache_path: Path
    cache_manifest_sha256: str
    package_id: str
    name: str
    version: str
    presentation_profile: str
    primary_artifact_id: str
    entry_resource_path: str
    artifact_role: str
    readiness: str
    product_ready: bool
    window: dict[str, int]
    artifacts: tuple[OutcomeActivationArtifact, ...]
    cache_reused: bool
    schema_version: int = OUTCOME_ACTIVATION_SCHEMA_VERSION

    @property
    def content_root_path(self) -> Path:
        return self.cache_path / "content"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "canonical_artifact_path": str(self.canonical_artifact_path),
            "artifact_sha256": self.artifact_sha256,
            "cache_path": str(self.cache_path),
            "cache_manifest_sha256": self.cache_manifest_sha256,
            "resource_namespace": self.artifact_sha256,
            "content_root_path": str(self.content_root_path),
            "entry_resource_path": self.entry_resource_path,
            "app_id": self.package_id,
            "name": self.name,
            "version": self.version,
            "artifact_role": self.artifact_role,
            "readiness": self.readiness,
            "product_ready": self.product_ready,
            "legacy_role": False,
            "runtime_kind": "portable_outcome",
            "launch_mode": "native_renderer",
            "resource_transport": "sealed-cache",
            "navigation_policy": "passive-content-only",
            "network_policy": "none",
            "filesystem_policy": "read-only-payload",
            "window": dict(self.window),
            "acceptance_workflows": [],
            "cache_reused": self.cache_reused,
            "document_kind": "portable_outcome",
            "presentation_profile": self.presentation_profile,
            "primary_artifact_id": self.primary_artifact_id,
            "artifacts": [item.to_dict() for item in self.artifacts],
        }


def prepare_outcome_activation(
    artifact_path: Path,
    *,
    cache_root: Path,
    expected_artifact_sha256: str | None = None,
) -> OutcomeActivation:
    try:
        source = Path(artifact_path).resolve(strict=True)
        scanned = load_outcome_archive(source)
    except (OSError, RuntimeError, OutcomeSecurityError) as exc:
        if isinstance(exc, OutcomeSecurityError):
            raise OutcomeActivationError(exc.reason, field=exc.field) from None
        raise OutcomeActivationError("artifact_unavailable", field="artifact_path") from exc
    report = scanned.report
    if expected_artifact_sha256 is not None and report.artifact_sha256 != expected_artifact_sha256:
        raise OutcomeActivationError("artifact_digest_mismatch", field="expected_sha256")
    cache_base = _cache_root(cache_root)
    destination = cache_base / report.artifact_sha256
    marker_bytes = _marker_bytes(report)
    marker_sha = hashlib.sha256(marker_bytes).hexdigest()
    cache_reused = False
    try:
        _validate_cache(destination, report, marker_bytes)
        cache_reused = True
    except OutcomeActivationError:
        _replace_cache(cache_base, destination, scanned.members, marker_bytes)
        _validate_cache(destination, report, marker_bytes)
    primary = next(
        item for item in report.manifest.artifacts
        if item.artifact_id == report.primary_artifact_id
    )
    artifacts = tuple(
        OutcomeActivationArtifact(
            item.artifact_id,
            item.role,
            item.presentation_role,
            item.path,
            item.media_type,
            item.sha256,
            item.size_bytes,
        )
        for item in report.manifest.artifacts
    )
    return OutcomeActivation(
        canonical_artifact_path=source,
        artifact_sha256=report.artifact_sha256,
        cache_path=destination,
        cache_manifest_sha256=marker_sha,
        package_id=report.package_id,
        name=report.name,
        version=report.version,
        presentation_profile=report.presentation_profile,
        primary_artifact_id=report.primary_artifact_id,
        entry_resource_path=primary.path,
        artifact_role=report.artifact_role,
        readiness=report.readiness,
        product_ready=report.product_ready,
        window=report.manifest.window.to_dict(),
        artifacts=artifacts,
        cache_reused=cache_reused,
    )


def _cache_root(value: Path) -> Path:
    try:
        root = Path(value).expanduser().resolve(strict=False)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        metadata = root.lstat()
    except OSError as exc:
        raise OutcomeActivationError("cache_root_unavailable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise OutcomeActivationError("cache_root_unsafe")
    return root


def _marker_bytes(report) -> bytes:
    return canonical_json_bytes(
        {
            "schema_version": 1,
            "artifact_sha256": report.artifact_sha256,
            "manifest_sha256": report.manifest_sha256,
            "presentation_profile": report.presentation_profile,
            "primary_artifact_id": report.primary_artifact_id,
            "members": [
                {
                    "path": item.path,
                    "sha256": item.sha256,
                    "size_bytes": item.size_bytes,
                }
                for item in report.manifest.artifacts
            ],
        }
    )


def _replace_cache(
    cache_root: Path,
    destination: Path,
    members: dict[str, bytes],
    marker_bytes: bytes,
) -> None:
    temporary = Path(tempfile.mkdtemp(prefix=".outcome-", dir=cache_root))
    try:
        content = temporary / "content"
        content.mkdir(mode=0o700)
        for path, data in sorted(members.items()):
            if not path.startswith("payload/"):
                continue
            relative = PurePosixPath(path)
            target = content.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            descriptor = os.open(target, flags, 0o600)
            try:
                os.write(descriptor, data)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        marker = temporary / OUTCOME_CACHE_MARKER
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, marker_bytes)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        prior = None
        if destination.exists():
            prior = cache_root / f".{destination.name}.old-{os.getpid()}"
            if prior.exists():
                shutil.rmtree(prior)
            os.replace(destination, prior)
        os.replace(temporary, destination)
        temporary = Path()
        if prior is not None:
            shutil.rmtree(prior, ignore_errors=True)
    except Exception as exc:
        if isinstance(exc, OutcomeActivationError):
            raise
        raise OutcomeActivationError("cache_write_failed") from exc
    finally:
        if temporary and temporary != Path() and temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)


def _validate_cache(destination: Path, report, marker_bytes: bytes) -> None:
    try:
        metadata = destination.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise OutcomeActivationError("cache_path_unsafe")
        marker = destination / OUTCOME_CACHE_MARKER
        if marker.read_bytes() != marker_bytes:
            raise OutcomeActivationError("cache_marker_mismatch")
        expected: set[str] = set()
        for item in report.manifest.artifacts:
            path = destination / "content" / Path(*PurePosixPath(item.path).parts)
            current = path.lstat()
            if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode):
                raise OutcomeActivationError("cache_member_unsafe", field=item.path)
            data = path.read_bytes()
            if len(data) != item.size_bytes or hashlib.sha256(data).hexdigest() != item.sha256:
                raise OutcomeActivationError("cache_member_mismatch", field=item.path)
            expected.add(path.relative_to(destination / "content").as_posix())
        actual = {
            path.relative_to(destination / "content").as_posix()
            for path in (destination / "content").rglob("*")
            if path.is_file()
        }
        if actual != expected:
            raise OutcomeActivationError("cache_member_closure_mismatch")
    except (OSError, RuntimeError) as exc:
        raise OutcomeActivationError("cache_invalid") from exc


__all__ = [
    "OUTCOME_ACTIVATION_SCHEMA_VERSION",
    "OUTCOME_CACHE_MARKER",
    "OutcomeActivation",
    "OutcomeActivationArtifact",
    "OutcomeActivationError",
    "prepare_outcome_activation",
]
