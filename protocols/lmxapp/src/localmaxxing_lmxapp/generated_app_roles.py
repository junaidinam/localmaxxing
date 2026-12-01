"""Controller-owned generated-application package roles.

Role is written into a trusted package-envelope member by the builder.  It is
never read from model-authored ``work/localmaxxing-app.json`` content.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import Mapping


CONTROLLER_ENVELOPE_PATH = "release/controller-envelope.json"
CONTROLLER_ENVELOPE_SCHEMA_VERSION = 1
LEGACY_PROJECT_PLACEHOLDER = "project_placeholder"

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ROLE_READINESS = {
    "project_shell": "project_created",
    "generated_preview": "verified_preview",
    "product_candidate": "verification_passed",
    "generated_application": "product_ready",
}


class GeneratedAppRole(str, Enum):
    PROJECT_SHELL = "project_shell"
    GENERATED_PREVIEW = "generated_preview"
    PRODUCT_CANDIDATE = "product_candidate"
    GENERATED_APPLICATION = "generated_application"


class GeneratedAppRoleError(ValueError):
    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppControllerEnvelope:
    schema_version: int
    artifact_role: GeneratedAppRole
    readiness: str
    project_id: str
    legacy_role: bool = False

    def __post_init__(self) -> None:
        if self.schema_version != CONTROLLER_ENVELOPE_SCHEMA_VERSION:
            raise GeneratedAppRoleError(
                "unsupported_controller_envelope_schema",
                field="schema_version",
            )
        if not isinstance(self.artifact_role, GeneratedAppRole):
            raise GeneratedAppRoleError("artifact_role_invalid", field="artifact_role")
        expected = _ROLE_READINESS[self.artifact_role.value]
        if self.readiness != expected:
            raise GeneratedAppRoleError("role_readiness_mismatch", field="readiness")
        if not isinstance(self.project_id, str) or not _IDENTIFIER.fullmatch(self.project_id):
            raise GeneratedAppRoleError("project_id_invalid", field="project_id")
        if type(self.legacy_role) is not bool:
            raise GeneratedAppRoleError("legacy_role_boolean_required", field="legacy_role")
        if self.legacy_role and self.artifact_role is not GeneratedAppRole.PROJECT_SHELL:
            raise GeneratedAppRoleError("legacy_role_mismatch", field="legacy_role")

    @property
    def product_ready(self) -> bool:
        return self.artifact_role is GeneratedAppRole.GENERATED_APPLICATION

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "artifact_role": self.artifact_role.value,
            "readiness": self.readiness,
            "project_id": self.project_id,
            "legacy_role": self.legacy_role,
        }


def controller_envelope(
    role: GeneratedAppRole | str,
    *,
    project_id: str,
) -> GeneratedAppControllerEnvelope:
    normalized = normalize_generated_app_role(role)
    return GeneratedAppControllerEnvelope(
        schema_version=CONTROLLER_ENVELOPE_SCHEMA_VERSION,
        artifact_role=normalized,
        readiness=_ROLE_READINESS[normalized.value],
        project_id=project_id,
    )


def normalize_generated_app_role(value: GeneratedAppRole | str) -> GeneratedAppRole:
    if isinstance(value, GeneratedAppRole):
        return value
    if not isinstance(value, str):
        raise GeneratedAppRoleError("artifact_role_invalid", field="artifact_role")
    normalized = value.strip().lower()
    if normalized == LEGACY_PROJECT_PLACEHOLDER:
        return GeneratedAppRole.PROJECT_SHELL
    try:
        return GeneratedAppRole(normalized)
    except ValueError:
        raise GeneratedAppRoleError("artifact_role_invalid", field="artifact_role") from None


def parse_controller_envelope(
    value: object,
    *,
    legacy_project_id: str = "",
) -> GeneratedAppControllerEnvelope:
    if value is None:
        if not legacy_project_id:
            raise GeneratedAppRoleError("controller_envelope_missing")
        return GeneratedAppControllerEnvelope(
            schema_version=CONTROLLER_ENVELOPE_SCHEMA_VERSION,
            artifact_role=GeneratedAppRole.PROJECT_SHELL,
            readiness=_ROLE_READINESS[GeneratedAppRole.PROJECT_SHELL.value],
            project_id=legacy_project_id,
            legacy_role=True,
        )
    if not isinstance(value, Mapping):
        raise GeneratedAppRoleError("controller_envelope_mapping_required")
    allowed = {
        "schema_version",
        "artifact_role",
        "readiness",
        "project_id",
        "legacy_role",
    }
    if set(value) != allowed:
        raise GeneratedAppRoleError("controller_envelope_fields_invalid")
    raw_role = value.get("artifact_role")
    if raw_role == LEGACY_PROJECT_PLACEHOLDER:
        role = GeneratedAppRole.PROJECT_SHELL
        legacy = True
    else:
        role = normalize_generated_app_role(raw_role)  # type: ignore[arg-type]
        legacy = value.get("legacy_role")
    return GeneratedAppControllerEnvelope(
        schema_version=value.get("schema_version"),  # type: ignore[arg-type]
        artifact_role=role,
        readiness=value.get("readiness"),  # type: ignore[arg-type]
        project_id=value.get("project_id"),  # type: ignore[arg-type]
        legacy_role=legacy,  # type: ignore[arg-type]
    )


def render_controller_envelope(envelope: GeneratedAppControllerEnvelope) -> bytes:
    if not isinstance(envelope, GeneratedAppControllerEnvelope):
        raise GeneratedAppRoleError("controller_envelope_instance_required")
    return (
        json.dumps(
            envelope.to_dict(),
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


__all__ = [
    "CONTROLLER_ENVELOPE_PATH",
    "CONTROLLER_ENVELOPE_SCHEMA_VERSION",
    "GeneratedAppControllerEnvelope",
    "GeneratedAppRole",
    "GeneratedAppRoleError",
    "controller_envelope",
    "normalize_generated_app_role",
    "parse_controller_envelope",
    "render_controller_envelope",
]
