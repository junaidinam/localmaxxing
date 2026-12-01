"""Pure LMXApp v2 portable-outcome records and validation.

LMXApp v1 remains the frozen generated-application contract.  V2 adds passive
and multi-payload outcomes without granting execution, trust, or Runtime
capabilities.  This module validates data only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
from types import MappingProxyType


OUTCOME_CONTAINER_VERSION = 2
OUTCOME_MANIFEST_VERSION = 2
OUTCOME_ARCHIVE_COMMENT = b"LMXApp portable outcome v2"
MAX_OUTCOME_ARTIFACTS = 1_000
MAX_OUTCOME_HINT_ITEMS = 1_000

PRESENTATION_PROFILES = frozenset(
    {
        "web-app-v1",
        "web-service-v1",
        "reader-v1",
        "document-v1",
        "research-report-v1",
        "data-explorer-v1",
        "media-viewer-v1",
        "collection-v1",
        "artifact-browser-v1",
    }
)
PASSIVE_PRESENTATION_PROFILES = frozenset(
    PRESENTATION_PROFILES - {"web-app-v1", "web-service-v1"}
)
PRESENTATION_ROLES = frozenset(
    {"primary", "supporting", "preview", "export_only"}
)
OUTCOME_ARTIFACT_ROLES = frozenset(
    {
        "primary_deliverable",
        "primary_manuscript",
        "primary_document",
        "research_report",
        "source_ledger",
        "primary_dataset",
        "data_card",
        "primary_media",
        "media_manifest",
        "cover_art",
        "attachment",
        "preview",
    }
)
OUTCOME_CAPABILITIES = frozenset(
    {"managed-data-v1", "supervised-loopback-v1"}
)
OUTCOME_ROLES = MappingProxyType(
    {
        "project_shell": "project_created",
        "outcome_preview": "verified_preview",
        "product_candidate": "verification_passed",
        "published_outcome": "product_ready",
    }
)

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PACKAGE_ID = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+){1,}$")
_SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MEDIA_TYPE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$"
)
_LANGUAGE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$")


class OutcomeManifestError(ValueError):
    """Stable field-addressed v2 manifest failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


def _mapping(value: object, field: str) -> Mapping[object, object]:
    if not isinstance(value, Mapping):
        raise OutcomeManifestError("mapping_required", field=field)
    return value


def _closed(value: Mapping[object, object], allowed: set[str], field: str) -> None:
    unknown = sorted(
        str(key) for key in value if not isinstance(key, str) or key not in allowed
    )
    if unknown:
        raise OutcomeManifestError("unknown_field", field=f"{field}.{unknown[0]}")


def _text(value: object, field: str, *, maximum: int = 500) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OutcomeManifestError("non_empty_text_required", field=field)
    normalized = value.strip()
    if len(normalized) > maximum:
        raise OutcomeManifestError("text_too_large", field=field)
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        raise OutcomeManifestError("control_character_rejected", field=field)
    return normalized


def _identifier(value: object, field: str) -> str:
    normalized = _text(value, field, maximum=128)
    if not _IDENTIFIER.fullmatch(normalized):
        raise OutcomeManifestError("invalid_identifier", field=field)
    return normalized


def _relative_path(value: object, field: str) -> str:
    normalized = _text(value, field, maximum=1_024)
    path = PurePosixPath(normalized)
    if (
        "\\" in normalized
        or "\x00" in normalized
        or path.is_absolute()
        or normalized.startswith(("~/", "//"))
        or not path.parts
        or any(part in {"", ".", ".."} or ":" in part for part in path.parts)
    ):
        raise OutcomeManifestError("unsafe_relative_path", field=field)
    return path.as_posix()


def _sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise OutcomeManifestError("invalid_sha256", field=field)
    return value


def _media_type(value: object, field: str) -> str:
    normalized = _text(value, field, maximum=127).lower()
    if not _MEDIA_TYPE.fullmatch(normalized):
        raise OutcomeManifestError("invalid_media_type", field=field)
    return normalized


def _bounded_int(value: object, field: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise OutcomeManifestError("integer_required", field=field)
    if value < minimum or value > maximum:
        raise OutcomeManifestError("integer_out_of_range", field=field)
    return value


def _identifier_list(value: object, field: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise OutcomeManifestError("list_required", field=field)
    if len(value) > MAX_OUTCOME_HINT_ITEMS:
        raise OutcomeManifestError("list_too_large", field=field)
    result = tuple(_identifier(item, f"{field}[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise OutcomeManifestError("duplicate_list_item", field=field)
    return result


@dataclass(frozen=True)
class OutcomeArtifact:
    artifact_id: str
    role: str
    presentation_role: str
    path: str
    media_type: str
    size_bytes: int
    sha256: str
    related_artifact_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        artifact_id = _identifier(self.artifact_id, "artifacts.id")
        role = _identifier(self.role, "artifacts.role")
        if role not in OUTCOME_ARTIFACT_ROLES and not role.startswith("custom."):
            raise OutcomeManifestError("unsupported_artifact_role", field=role)
        presentation_role = _text(
            self.presentation_role, "artifacts.presentation_role", maximum=32
        ).lower()
        if presentation_role not in PRESENTATION_ROLES:
            raise OutcomeManifestError(
                "unsupported_presentation_role", field=presentation_role
            )
        path = _relative_path(self.path, "artifacts.path")
        if not path.startswith(f"payload/{artifact_id}/"):
            raise OutcomeManifestError("artifact_path_scope_mismatch", field=path)
        object.__setattr__(self, "artifact_id", artifact_id)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "presentation_role", presentation_role)
        object.__setattr__(self, "path", path)
        object.__setattr__(
            self, "media_type", _media_type(self.media_type, "artifacts.media_type")
        )
        object.__setattr__(
            self,
            "size_bytes",
            _bounded_int(
                self.size_bytes,
                "artifacts.size_bytes",
                minimum=0,
                maximum=256 * 1024 * 1024,
            ),
        )
        object.__setattr__(self, "sha256", _sha256(self.sha256, "artifacts.sha256"))
        object.__setattr__(
            self,
            "related_artifact_ids",
            _identifier_list(self.related_artifact_ids, "artifacts.related_artifact_ids"),
        )

    @classmethod
    def from_mapping(cls, value: object) -> "OutcomeArtifact":
        mapping = _mapping(value, "artifacts")
        _closed(
            mapping,
            {
                "id",
                "role",
                "presentation_role",
                "path",
                "media_type",
                "size_bytes",
                "sha256",
                "related_artifact_ids",
            },
            "artifacts",
        )
        return cls(
            artifact_id=mapping.get("id"),  # type: ignore[arg-type]
            role=mapping.get("role"),  # type: ignore[arg-type]
            presentation_role=mapping.get("presentation_role"),  # type: ignore[arg-type]
            path=mapping.get("path"),  # type: ignore[arg-type]
            media_type=mapping.get("media_type"),  # type: ignore[arg-type]
            size_bytes=mapping.get("size_bytes"),  # type: ignore[arg-type]
            sha256=mapping.get("sha256"),  # type: ignore[arg-type]
            related_artifact_ids=mapping.get("related_artifact_ids", ()),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "id": self.artifact_id,
            "role": self.role,
            "presentation_role": self.presentation_role,
            "path": self.path,
            "media_type": self.media_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }
        if self.related_artifact_ids:
            result["related_artifact_ids"] = list(self.related_artifact_ids)
        return result


@dataclass(frozen=True)
class OutcomePresentationHints:
    ordered_artifact_ids: tuple[str, ...] = ()
    cover_artifact_id: str | None = None
    source_ledger_artifact_id: str | None = None
    data_card_artifact_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "ordered_artifact_ids",
            _identifier_list(self.ordered_artifact_ids, "presentation.ordered_artifact_ids"),
        )
        for field in (
            "cover_artifact_id",
            "source_ledger_artifact_id",
            "data_card_artifact_id",
        ):
            value = getattr(self, field)
            if value is not None:
                object.__setattr__(self, field, _identifier(value, f"presentation.{field}"))

    @classmethod
    def from_mapping(cls, value: object) -> "OutcomePresentationHints":
        mapping = _mapping(value, "presentation")
        _closed(
            mapping,
            {
                "ordered_artifact_ids",
                "cover_artifact_id",
                "source_ledger_artifact_id",
                "data_card_artifact_id",
            },
            "presentation",
        )
        return cls(
            ordered_artifact_ids=mapping.get("ordered_artifact_ids", ()),  # type: ignore[arg-type]
            cover_artifact_id=mapping.get("cover_artifact_id"),  # type: ignore[arg-type]
            source_ledger_artifact_id=mapping.get("source_ledger_artifact_id"),  # type: ignore[arg-type]
            data_card_artifact_id=mapping.get("data_card_artifact_id"),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {}
        if self.ordered_artifact_ids:
            result["ordered_artifact_ids"] = list(self.ordered_artifact_ids)
        for field in (
            "cover_artifact_id",
            "source_ledger_artifact_id",
            "data_card_artifact_id",
        ):
            value = getattr(self, field)
            if value is not None:
                result[field] = value
        return result


@dataclass(frozen=True)
class OutcomeWindow:
    width: int = 960
    height: int = 720
    minimum_width: int = 560
    minimum_height: int = 420

    def __post_init__(self) -> None:
        for field, minimum, maximum in (
            ("width", 320, 7680),
            ("height", 240, 4320),
            ("minimum_width", 320, 7680),
            ("minimum_height", 240, 4320),
        ):
            object.__setattr__(
                self,
                field,
                _bounded_int(getattr(self, field), f"window.{field}", minimum=minimum, maximum=maximum),
            )
        if self.minimum_width > self.width or self.minimum_height > self.height:
            raise OutcomeManifestError("minimum_exceeds_initial_size", field="window")

    @classmethod
    def from_mapping(cls, value: object) -> "OutcomeWindow":
        mapping = _mapping(value, "window")
        _closed(mapping, {"width", "height", "minimum_width", "minimum_height"}, "window")
        return cls(
            width=mapping.get("width"),  # type: ignore[arg-type]
            height=mapping.get("height"),  # type: ignore[arg-type]
            minimum_width=mapping.get("minimum_width"),  # type: ignore[arg-type]
            minimum_height=mapping.get("minimum_height"),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "width": self.width,
            "height": self.height,
            "minimum_width": self.minimum_width,
            "minimum_height": self.minimum_height,
        }


@dataclass(frozen=True)
class OutcomeManifest:
    package_id: str
    name: str
    version: str
    atlas_profile: str
    presentation_profile: str
    primary_artifact_id: str
    artifacts: tuple[OutcomeArtifact, ...]
    window: OutcomeWindow = OutcomeWindow()
    presentation: OutcomePresentationHints = OutcomePresentationHints()
    capabilities: tuple[str, ...] = ()
    language: str | None = None
    schema_version: int = OUTCOME_MANIFEST_VERSION
    container_version: int = OUTCOME_CONTAINER_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != OUTCOME_MANIFEST_VERSION:
            raise OutcomeManifestError("unsupported_schema_version", field="schema_version")
        if self.container_version != OUTCOME_CONTAINER_VERSION:
            raise OutcomeManifestError("unsupported_container_version", field="container_version")
        package_id = _text(self.package_id, "package_id", maximum=500).lower()
        if not _PACKAGE_ID.fullmatch(package_id):
            raise OutcomeManifestError("invalid_package_id", field="package_id")
        version = _text(self.version, "version", maximum=200)
        if not _SEMVER.fullmatch(version):
            raise OutcomeManifestError("invalid_semver", field="version")
        profile = _identifier(self.atlas_profile, "atlas_profile")
        presentation = _text(
            self.presentation_profile, "presentation_profile", maximum=64
        ).lower()
        if presentation not in PRESENTATION_PROFILES:
            raise OutcomeManifestError(
                "unsupported_presentation_profile", field="presentation_profile"
            )
        if not self.artifacts or len(self.artifacts) > MAX_OUTCOME_ARTIFACTS:
            raise OutcomeManifestError("artifact_count_invalid", field="artifacts")
        artifacts = tuple(
            item if isinstance(item, OutcomeArtifact) else OutcomeArtifact.from_mapping(item)
            for item in self.artifacts
        )
        ids = tuple(item.artifact_id for item in artifacts)
        paths = tuple(item.path for item in artifacts)
        if len(ids) != len(set(ids)):
            raise OutcomeManifestError("duplicate_artifact_id", field="artifacts")
        if len(paths) != len(set(paths)):
            raise OutcomeManifestError("duplicate_artifact_path", field="artifacts")
        primary = _identifier(self.primary_artifact_id, "primary_artifact_id")
        if primary not in ids:
            raise OutcomeManifestError("primary_artifact_missing", field=primary)
        selected = artifacts[ids.index(primary)]
        if selected.presentation_role not in {"primary", "preview"}:
            raise OutcomeManifestError("primary_artifact_not_renderable", field=primary)
        for artifact in artifacts:
            unknown = set(artifact.related_artifact_ids) - set(ids)
            if unknown or artifact.artifact_id in artifact.related_artifact_ids:
                raise OutcomeManifestError(
                    "artifact_relationship_invalid", field=artifact.artifact_id
                )
        hints = (
            self.presentation
            if isinstance(self.presentation, OutcomePresentationHints)
            else OutcomePresentationHints.from_mapping(self.presentation)
        )
        referenced = {
            *hints.ordered_artifact_ids,
            *(
                item
                for item in (
                    hints.cover_artifact_id,
                    hints.source_ledger_artifact_id,
                    hints.data_card_artifact_id,
                )
                if item is not None
            ),
        }
        if referenced - set(ids):
            raise OutcomeManifestError("presentation_artifact_missing", field="presentation")
        capabilities = tuple(
            _text(item, "capabilities", maximum=64).lower()
            for item in self.capabilities
        )
        if len(capabilities) != len(set(capabilities)) or not set(capabilities) <= OUTCOME_CAPABILITIES:
            raise OutcomeManifestError("unsupported_capability", field="capabilities")
        if presentation in PASSIVE_PRESENTATION_PROFILES and capabilities:
            raise OutcomeManifestError("passive_capability_rejected", field="capabilities")
        language = self.language
        if language is not None:
            language = _text(language, "language", maximum=63)
            if not _LANGUAGE.fullmatch(language):
                raise OutcomeManifestError("invalid_language", field="language")
        _validate_profile_shape(presentation, selected, artifacts)
        object.__setattr__(self, "package_id", package_id)
        object.__setattr__(self, "name", _text(self.name, "name", maximum=200))
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "atlas_profile", profile)
        object.__setattr__(self, "presentation_profile", presentation)
        object.__setattr__(self, "primary_artifact_id", primary)
        object.__setattr__(self, "artifacts", artifacts)
        object.__setattr__(self, "presentation", hints)
        object.__setattr__(self, "capabilities", capabilities)
        object.__setattr__(self, "language", language)

    @classmethod
    def from_mapping(cls, value: object) -> "OutcomeManifest":
        mapping = _mapping(value, "manifest")
        _closed(
            mapping,
            {
                "schema_version",
                "container_version",
                "package_id",
                "name",
                "version",
                "atlas_profile",
                "presentation_profile",
                "primary_artifact_id",
                "artifacts",
                "window",
                "presentation",
                "capabilities",
                "language",
            },
            "manifest",
        )
        raw_artifacts = mapping.get("artifacts")
        if isinstance(raw_artifacts, (str, bytes)) or not isinstance(raw_artifacts, Sequence):
            raise OutcomeManifestError("list_required", field="artifacts")
        raw_capabilities = mapping.get("capabilities", ())
        if isinstance(raw_capabilities, (str, bytes)) or not isinstance(raw_capabilities, Sequence):
            raise OutcomeManifestError("list_required", field="capabilities")
        return cls(
            schema_version=mapping.get("schema_version"),  # type: ignore[arg-type]
            container_version=mapping.get("container_version"),  # type: ignore[arg-type]
            package_id=mapping.get("package_id"),  # type: ignore[arg-type]
            name=mapping.get("name"),  # type: ignore[arg-type]
            version=mapping.get("version"),  # type: ignore[arg-type]
            atlas_profile=mapping.get("atlas_profile"),  # type: ignore[arg-type]
            presentation_profile=mapping.get("presentation_profile"),  # type: ignore[arg-type]
            primary_artifact_id=mapping.get("primary_artifact_id"),  # type: ignore[arg-type]
            artifacts=tuple(OutcomeArtifact.from_mapping(item) for item in raw_artifacts),
            window=OutcomeWindow.from_mapping(mapping.get("window")),
            presentation=OutcomePresentationHints.from_mapping(mapping.get("presentation", {})),
            capabilities=tuple(raw_capabilities),  # type: ignore[arg-type]
            language=mapping.get("language"),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "schema_version": self.schema_version,
            "container_version": self.container_version,
            "package_id": self.package_id,
            "name": self.name,
            "version": self.version,
            "atlas_profile": self.atlas_profile,
            "presentation_profile": self.presentation_profile,
            "primary_artifact_id": self.primary_artifact_id,
            "artifacts": [item.to_dict() for item in self.artifacts],
            "window": self.window.to_dict(),
            "presentation": self.presentation.to_dict(),
            "capabilities": list(self.capabilities),
        }
        if self.language is not None:
            result["language"] = self.language
        return result

    def render(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.render()).hexdigest()


@dataclass(frozen=True)
class OutcomeControllerEnvelope:
    artifact_role: str
    project_id: str
    schema_version: int = 2
    readiness: str | None = None

    def __post_init__(self) -> None:
        if self.schema_version != 2:
            raise OutcomeManifestError("unsupported_envelope_version", field="schema_version")
        role = _text(self.artifact_role, "artifact_role", maximum=64).lower()
        if role not in OUTCOME_ROLES:
            raise OutcomeManifestError("unsupported_artifact_role", field="artifact_role")
        expected = OUTCOME_ROLES[role]
        readiness = expected if self.readiness is None else _text(
            self.readiness, "readiness", maximum=64
        ).lower()
        if readiness != expected:
            raise OutcomeManifestError("artifact_readiness_mismatch", field="readiness")
        object.__setattr__(self, "artifact_role", role)
        object.__setattr__(self, "project_id", _identifier(self.project_id, "project_id"))
        object.__setattr__(self, "readiness", readiness)

    @classmethod
    def from_mapping(cls, value: object) -> "OutcomeControllerEnvelope":
        mapping = _mapping(value, "controller_envelope")
        _closed(mapping, {"schema_version", "artifact_role", "readiness", "project_id"}, "controller_envelope")
        return cls(
            schema_version=mapping.get("schema_version"),  # type: ignore[arg-type]
            artifact_role=mapping.get("artifact_role"),  # type: ignore[arg-type]
            readiness=mapping.get("readiness"),  # type: ignore[arg-type]
            project_id=mapping.get("project_id"),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "artifact_role": self.artifact_role,
            "readiness": self.readiness,
            "project_id": self.project_id,
        }


def _validate_profile_shape(
    profile: str,
    primary: OutcomeArtifact,
    artifacts: tuple[OutcomeArtifact, ...],
) -> None:
    media = primary.media_type
    if profile == "reader-v1" and media not in {"text/markdown", "text/plain"}:
        raise OutcomeManifestError("reader_media_type_required", field=media)
    if profile == "document-v1" and media not in {
        "text/markdown", "text/plain", "text/html", "application/pdf"
    }:
        raise OutcomeManifestError("document_media_type_required", field=media)
    if profile == "research-report-v1":
        if media not in {"text/markdown", "text/plain", "text/html", "application/pdf"}:
            raise OutcomeManifestError("research_media_type_required", field=media)
        if not any(item.role == "source_ledger" for item in artifacts):
            raise OutcomeManifestError("source_ledger_required", field="artifacts")
    if profile == "data-explorer-v1" and media not in {
        "text/csv", "text/tab-separated-values", "application/json", "application/x-ndjson"
    }:
        raise OutcomeManifestError("dataset_media_type_required", field=media)
    if profile == "media-viewer-v1" and not media.startswith(("image/", "audio/", "video/")):
        raise OutcomeManifestError("media_type_required", field=media)
    if profile == "artifact-browser-v1" and media not in {"text/markdown", "text/plain"}:
        raise OutcomeManifestError("artifact_preview_required", field=media)
    if profile == "collection-v1" and len(artifacts) < 2:
        raise OutcomeManifestError("collection_artifacts_required", field="artifacts")
    if profile == "web-app-v1" and media != "text/html":
        raise OutcomeManifestError("web_entry_required", field=media)


def canonical_json_bytes(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
        + "\n"
    ).encode("utf-8")


def parse_outcome_manifest(value: object) -> OutcomeManifest:
    if isinstance(value, OutcomeManifest):
        return value
    return OutcomeManifest.from_mapping(value)


__all__ = [
    "MAX_OUTCOME_ARTIFACTS",
    "OUTCOME_ARCHIVE_COMMENT",
    "OUTCOME_ARTIFACT_ROLES",
    "OUTCOME_CAPABILITIES",
    "OUTCOME_CONTAINER_VERSION",
    "OUTCOME_MANIFEST_VERSION",
    "OUTCOME_ROLES",
    "PASSIVE_PRESENTATION_PROFILES",
    "PRESENTATION_PROFILES",
    "PRESENTATION_ROLES",
    "OutcomeArtifact",
    "OutcomeControllerEnvelope",
    "OutcomeManifest",
    "OutcomeManifestError",
    "OutcomePresentationHints",
    "OutcomeWindow",
    "canonical_json_bytes",
    "parse_outcome_manifest",
]
