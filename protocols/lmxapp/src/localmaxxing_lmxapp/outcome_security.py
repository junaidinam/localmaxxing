"""Bounded, non-executing security scanner for LMXApp v2 outcomes."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import stat
import unicodedata
from zipfile import ZIP_STORED, BadZipFile, ZipFile, ZipInfo

from .generated_app_security import (
    MAX_ARCHIVE_BYTES,
    MAX_COMPRESSION_RATIO,
    MAX_EXPANDED_BYTES,
    MAX_JSON_MEMBER_BYTES,
    MAX_MEMBER_BYTES,
    MAX_MEMBER_COUNT,
)
from .outcome_schema import (
    OUTCOME_ARCHIVE_COMMENT,
    OUTCOME_CONTAINER_VERSION,
    PASSIVE_PRESENTATION_PROFILES,
    OutcomeControllerEnvelope,
    OutcomeManifest,
    OutcomeManifestError,
    canonical_json_bytes,
    parse_outcome_manifest,
)


_REQUIRED = frozenset(
    {
        "manifest.json",
        "manifest.sha256",
        "release/controller-envelope.json",
        "release/build-provenance.json",
        "release/artifact-index.json",
    }
)
_JSON_MEMBERS = frozenset(
    {
        "manifest.json",
        "release/controller-envelope.json",
        "release/build-provenance.json",
        "release/artifact-index.json",
    }
)
_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


class OutcomeSecurityError(ValueError):
    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class OutcomeSecurityReport:
    artifact_sha256: str
    artifact_size_bytes: int
    package_id: str
    name: str
    version: str
    atlas_profile: str
    presentation_profile: str
    primary_artifact_id: str
    artifact_role: str
    readiness: str
    product_ready: bool
    manifest_sha256: str
    artifact_index_sha256: str
    member_count: int
    expanded_size_bytes: int
    member_paths: tuple[str, ...]
    manifest: OutcomeManifest


@dataclass(frozen=True)
class ScannedOutcomeArchive:
    report: OutcomeSecurityReport
    members: dict[str, bytes]


def load_outcome_archive(path: Path) -> ScannedOutcomeArchive:
    data = _read_regular_package(Path(path))
    return _scan_bytes(data, include_members=True)


def scan_outcome_archive(path: Path) -> OutcomeSecurityReport:
    return load_outcome_archive(path).report


def scan_outcome_archive_bytes(data: bytes) -> OutcomeSecurityReport:
    return _scan_bytes(data, include_members=False).report


def _read_regular_package(path: Path) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise OutcomeSecurityError("archive_unavailable", field=str(path)) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise OutcomeSecurityError("archive_symlink_rejected", field=str(path))
    if not stat.S_ISREG(metadata.st_mode):
        raise OutcomeSecurityError("archive_regular_file_required", field=str(path))
    if metadata.st_size > MAX_ARCHIVE_BYTES:
        raise OutcomeSecurityError("archive_size_exceeded", field=str(path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise OutcomeSecurityError("archive_unavailable", field=str(path)) from exc
    try:
        chunks: list[bytes] = []
        remaining = MAX_ARCHIVE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        if len(data) > MAX_ARCHIVE_BYTES:
            raise OutcomeSecurityError("archive_size_exceeded", field=str(path))
        if (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) != (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_size,
            metadata.st_mtime_ns,
        ) or len(data) != metadata.st_size:
            raise OutcomeSecurityError("archive_changed_during_read", field=str(path))
        return data
    finally:
        os.close(descriptor)


def _scan_bytes(data: bytes, *, include_members: bool) -> ScannedOutcomeArchive:
    if not isinstance(data, bytes):
        raise OutcomeSecurityError("archive_bytes_required")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise OutcomeSecurityError("archive_size_exceeded")
    artifact_sha256 = hashlib.sha256(data).hexdigest()
    try:
        with ZipFile(BytesIO(data)) as archive:
            if archive.comment != OUTCOME_ARCHIVE_COMMENT:
                raise OutcomeSecurityError("outcome_archive_comment_invalid")
            infos = archive.infolist()
            expanded = _validate_headers(infos)
            members = _read_members(archive, infos)
    except OutcomeSecurityError:
        raise
    except (BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise OutcomeSecurityError("archive_invalid") from exc

    missing = sorted(_REQUIRED - set(members))
    if missing:
        raise OutcomeSecurityError("required_member_missing", field=missing[0])
    manifest, manifest_sha = _validate_manifest(members)
    envelope = _validate_envelope(members, manifest)
    index_sha = _validate_index(members)
    _validate_provenance(members, manifest, manifest_sha, envelope)
    _validate_payloads(members, manifest)
    _scan_passive_content(members, manifest)
    report = OutcomeSecurityReport(
        artifact_sha256=artifact_sha256,
        artifact_size_bytes=len(data),
        package_id=manifest.package_id,
        name=manifest.name,
        version=manifest.version,
        atlas_profile=manifest.atlas_profile,
        presentation_profile=manifest.presentation_profile,
        primary_artifact_id=manifest.primary_artifact_id,
        artifact_role=envelope.artifact_role,
        readiness=str(envelope.readiness),
        product_ready=envelope.artifact_role == "published_outcome",
        manifest_sha256=manifest_sha,
        artifact_index_sha256=index_sha,
        member_count=len(members),
        expanded_size_bytes=expanded,
        member_paths=tuple(sorted(members)),
        manifest=manifest,
    )
    return ScannedOutcomeArchive(report, members if include_members else {})


def _validate_headers(infos: list[ZipInfo]) -> int:
    if not infos or len(infos) > MAX_MEMBER_COUNT:
        raise OutcomeSecurityError("member_count_invalid")
    paths: list[str] = []
    normalized: set[str] = set()
    folded: set[str] = set()
    expanded = 0
    for info in infos:
        path = _safe_path(info.filename)
        if path in paths or path in normalized or path.casefold() in folded:
            raise OutcomeSecurityError("member_path_collision", field=path)
        paths.append(path)
        normalized.add(unicodedata.normalize("NFC", path))
        folded.add(path.casefold())
        if info.is_dir() or info.compress_type != ZIP_STORED or info.date_time != _ZIP_TIMESTAMP:
            raise OutcomeSecurityError("member_metadata_invalid", field=path)
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode and not stat.S_ISREG(mode):
            raise OutcomeSecurityError("member_regular_file_required", field=path)
        if info.file_size < 0 or info.file_size > MAX_MEMBER_BYTES:
            raise OutcomeSecurityError("member_size_exceeded", field=path)
        if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            raise OutcomeSecurityError("compression_ratio_exceeded", field=path)
        expanded += info.file_size
        if expanded > MAX_EXPANDED_BYTES:
            raise OutcomeSecurityError("expanded_size_exceeded")
    if paths != sorted(paths):
        raise OutcomeSecurityError("member_order_invalid")
    return expanded


def _safe_path(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 1_024:
        raise OutcomeSecurityError("member_path_invalid", field=str(value))
    if unicodedata.normalize("NFC", value) != value:
        raise OutcomeSecurityError("member_path_not_normalized", field=value)
    path = PurePosixPath(value)
    if (
        "\\" in value
        or "\x00" in value
        or path.is_absolute()
        or value.startswith(("~/", "//"))
        or not path.parts
        or any(part in {"", ".", ".."} or ":" in part for part in path.parts)
    ):
        raise OutcomeSecurityError("member_path_unsafe", field=value)
    return path.as_posix()


def _read_members(archive: ZipFile, infos: list[ZipInfo]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for info in infos:
        limit = MAX_JSON_MEMBER_BYTES if info.filename in _JSON_MEMBERS else MAX_MEMBER_BYTES
        data = archive.read(info)
        if len(data) != info.file_size or len(data) > limit:
            raise OutcomeSecurityError("member_length_mismatch", field=info.filename)
        result[info.filename] = data
    return result


def _json(data: bytes, field: str) -> object:
    try:
        text = data.decode("utf-8")
        if text.startswith("\ufeff"):
            raise ValueError
        return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise OutcomeSecurityError("json_invalid", field=field) from exc


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(value: str) -> object:
    raise ValueError(value)


def _validate_manifest(members: dict[str, bytes]) -> tuple[OutcomeManifest, str]:
    manifest_bytes = members["manifest.json"]
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    expected = members["manifest.sha256"]
    if expected != f"{digest}\n".encode("ascii"):
        raise OutcomeSecurityError("manifest_digest_mismatch", field="manifest.sha256")
    try:
        manifest = parse_outcome_manifest(_json(manifest_bytes, "manifest.json"))
    except OutcomeManifestError as exc:
        raise OutcomeSecurityError(exc.reason, field=exc.field) from exc
    if manifest.render() != manifest_bytes:
        raise OutcomeSecurityError("manifest_not_canonical", field="manifest.json")
    return manifest, digest


def _validate_envelope(
    members: dict[str, bytes], manifest: OutcomeManifest
) -> OutcomeControllerEnvelope:
    try:
        envelope = OutcomeControllerEnvelope.from_mapping(
            _json(members["release/controller-envelope.json"], "release/controller-envelope.json")
        )
    except OutcomeManifestError as exc:
        raise OutcomeSecurityError(exc.reason, field=exc.field) from exc
    expected_project_id = manifest.package_id.rsplit(".", 1)[-1]
    if envelope.project_id not in {manifest.package_id, expected_project_id}:
        raise OutcomeSecurityError("controller_project_mismatch", field="project_id")
    return envelope


def _validate_index(members: dict[str, bytes]) -> str:
    value = _json(members["release/artifact-index.json"], "release/artifact-index.json")
    if not isinstance(value, dict) or set(value) != {"container_version", "index_scope", "members"}:
        raise OutcomeSecurityError("artifact_index_invalid")
    if value["container_version"] != OUTCOME_CONTAINER_VERSION or value["index_scope"] != "all_members_except_self":
        raise OutcomeSecurityError("artifact_index_invalid")
    rows = value["members"]
    if not isinstance(rows, list):
        raise OutcomeSecurityError("artifact_index_invalid")
    expected_paths = sorted(set(members) - {"release/artifact-index.json"})
    seen: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "sha256", "size_bytes"}:
            raise OutcomeSecurityError("artifact_index_invalid")
        path = row["path"]
        if not isinstance(path, str) or path not in members:
            raise OutcomeSecurityError("artifact_index_member_missing", field=str(path))
        data = members[path]
        if row["size_bytes"] != len(data) or row["sha256"] != hashlib.sha256(data).hexdigest():
            raise OutcomeSecurityError("artifact_index_digest_mismatch", field=path)
        seen.append(path)
    if seen != expected_paths:
        raise OutcomeSecurityError("artifact_index_coverage_mismatch")
    canonical = canonical_json_bytes(value)
    if canonical != members["release/artifact-index.json"]:
        raise OutcomeSecurityError("artifact_index_not_canonical")
    return hashlib.sha256(canonical).hexdigest()


def _validate_provenance(
    members: dict[str, bytes],
    manifest: OutcomeManifest,
    manifest_sha256: str,
    envelope: OutcomeControllerEnvelope,
) -> None:
    value = _json(members["release/build-provenance.json"], "release/build-provenance.json")
    fields = {
        "builder_version",
        "container_version",
        "manifest_sha256",
        "package_id",
        "presentation_profile",
        "artifact_role",
        "readiness",
        "payload_files",
        "payload_bytes",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise OutcomeSecurityError("build_provenance_invalid")
    expected = {
        "container_version": OUTCOME_CONTAINER_VERSION,
        "manifest_sha256": manifest_sha256,
        "package_id": manifest.package_id,
        "presentation_profile": manifest.presentation_profile,
        "artifact_role": envelope.artifact_role,
        "readiness": envelope.readiness,
        "payload_files": len(manifest.artifacts),
        "payload_bytes": sum(item.size_bytes for item in manifest.artifacts),
    }
    if not isinstance(value.get("builder_version"), int) or value["builder_version"] < 1:
        raise OutcomeSecurityError("build_provenance_invalid", field="builder_version")
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise OutcomeSecurityError("build_provenance_mismatch", field=field)
    if canonical_json_bytes(value) != members["release/build-provenance.json"]:
        raise OutcomeSecurityError("build_provenance_not_canonical")


def _validate_payloads(members: dict[str, bytes], manifest: OutcomeManifest) -> None:
    declared = {item.path for item in manifest.artifacts}
    actual = {path for path in members if path.startswith("payload/")}
    if declared != actual:
        raise OutcomeSecurityError("payload_closure_mismatch")
    unexpected = set(members) - _REQUIRED - declared
    if unexpected:
        raise OutcomeSecurityError("undeclared_member", field=sorted(unexpected)[0])
    for artifact in manifest.artifacts:
        data = members.get(artifact.path)
        if data is None:
            raise OutcomeSecurityError("payload_missing", field=artifact.path)
        if len(data) != artifact.size_bytes:
            raise OutcomeSecurityError("payload_size_mismatch", field=artifact.path)
        if hashlib.sha256(data).hexdigest() != artifact.sha256:
            raise OutcomeSecurityError("payload_digest_mismatch", field=artifact.path)


def _scan_passive_content(members: dict[str, bytes], manifest: OutcomeManifest) -> None:
    if manifest.presentation_profile not in PASSIVE_PRESENTATION_PROFILES:
        return
    for artifact in manifest.artifacts:
        if artifact.media_type != "text/html":
            continue
        try:
            lowered = members[artifact.path].decode("utf-8").lower()
        except UnicodeError as exc:
            raise OutcomeSecurityError("passive_html_utf8_required", field=artifact.path) from exc
        forbidden = ("<script", "javascript:", "onload=", "onclick=", "<iframe", "<object", "<embed")
        if any(token in lowered for token in forbidden):
            raise OutcomeSecurityError("passive_active_content_rejected", field=artifact.path)


__all__ = [
    "OutcomeSecurityError",
    "OutcomeSecurityReport",
    "ScannedOutcomeArchive",
    "load_outcome_archive",
    "scan_outcome_archive",
    "scan_outcome_archive_bytes",
]
