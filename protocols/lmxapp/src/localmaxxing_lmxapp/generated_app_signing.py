"""Cycle-free generated-application package identity and signing records.

This module canonicalizes the bytes a platform signer receives.  It validates
only record structure and digest binding; cryptographic verification and local
publisher adoption belong to the native Runtime trust boundary.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
import unicodedata
from typing import Mapping

from .generated_app_roles import controller_envelope, normalize_generated_app_role
from .generated_app_schema import V2_TRUST_SIGNATURE_ALGORITHM


GENERATED_APP_PACKAGE_IDENTITY_SCHEMA_VERSION = 1
GENERATED_APP_SIGNING_SCHEMA_VERSION = 1
GENERATED_APP_SIGNATURE_ALGORITHM = V2_TRUST_SIGNATURE_ALGORITHM
GENERATED_APP_PUBLISHER_ENVELOPE_PATH = "release/publisher-envelope.json"
GENERATED_APP_SIGNING_DOMAIN = (
    b"LocalMaxxing generated application package identity v1\x00"
)

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RUNTIME_PROFILE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_PACKAGE_IDENTITY_FIELDS = frozenset(
    {
        "schema_version",
        "launch_manifest_sha256",
        "runtime_profile",
        "artifact_role",
        "readiness",
        "python_capability_manifest_sha256",
        "python_capability_build_receipt_sha256",
        "content_members",
    }
)
_MEMBER_FIELDS = frozenset({"path", "sha256", "size_bytes"})
_REQUEST_FIELDS = frozenset(
    {
        "schema_version",
        "algorithm",
        "publisher_identity_sha256",
        "package_identity_sha256",
        "signing_payload_base64",
    }
)
_RESULT_FIELDS = frozenset(
    {
        "schema_version",
        "request_sha256",
        "algorithm",
        "publisher_identity_sha256",
        "publisher_public_key_base64",
        "signature_base64",
    }
)
_ENVELOPE_FIELDS = frozenset(
    {
        "schema_version",
        "package_identity",
        "signing_request",
        "signing_result",
    }
)


class GeneratedAppSigningError(ValueError):
    """Stable structural or digest-binding failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppPackageMember:
    path: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        normalized = _content_member_path(self.path, "content_member.path")
        object.__setattr__(self, "path", normalized)
        object.__setattr__(
            self,
            "sha256",
            _digest(self.sha256, "content_member.sha256"),
        )
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise GeneratedAppSigningError(
                "member_size_invalid", field="content_member.size_bytes"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppPackageMember:
        item = _closed_mapping(value, _MEMBER_FIELDS, "content_member")
        return cls(
            path=item.get("path"),  # type: ignore[arg-type]
            sha256=item.get("sha256"),  # type: ignore[arg-type]
            size_bytes=item.get("size_bytes"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class GeneratedAppPackageIdentity:
    schema_version: int
    launch_manifest_sha256: str
    runtime_profile: str
    artifact_role: str
    readiness: str
    python_capability_manifest_sha256: str
    python_capability_build_receipt_sha256: str
    content_members: tuple[GeneratedAppPackageMember, ...]
    capability_manifest_sha256: str = ""

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version not in {1, 2}:
            raise GeneratedAppSigningError(
                "package_identity_schema_unsupported", field="schema_version"
            )
        object.__setattr__(
            self,
            "launch_manifest_sha256",
            _digest(self.launch_manifest_sha256, "launch_manifest_sha256"),
        )
        profile = _text(self.runtime_profile, "runtime_profile")
        if not _RUNTIME_PROFILE.fullmatch(profile):
            raise GeneratedAppSigningError(
                "runtime_profile_invalid", field="runtime_profile"
            )
        object.__setattr__(self, "runtime_profile", profile)
        try:
            role = normalize_generated_app_role(self.artifact_role)
            expected = controller_envelope(
                role, project_id="package-identity-validation"
            ).readiness
        except ValueError as exc:
            raise GeneratedAppSigningError(
                "artifact_role_invalid", field="artifact_role"
            ) from exc
        if self.readiness != expected:
            raise GeneratedAppSigningError(
                "role_readiness_mismatch", field="readiness"
            )
        object.__setattr__(self, "artifact_role", role.value)
        if self.schema_version == 2:
            if profile != "static-records-web-v1" or self.python_capability_manifest_sha256 or self.python_capability_build_receipt_sha256:
                raise GeneratedAppSigningError("static_package_identity_invalid")
            _digest(self.capability_manifest_sha256, "capability_manifest_sha256")
        else:
            if self.capability_manifest_sha256 or profile == "static-records-web-v1":
                raise GeneratedAppSigningError("static_package_identity_requires_v2")
            for field in ("python_capability_manifest_sha256", "python_capability_build_receipt_sha256"):
                object.__setattr__(self, field, _digest(getattr(self, field), field))
        if not isinstance(self.content_members, tuple) or not self.content_members:
            raise GeneratedAppSigningError(
                "content_members_required", field="content_members"
            )
        if any(
            not isinstance(item, GeneratedAppPackageMember)
            for item in self.content_members
        ):
            raise GeneratedAppSigningError(
                "content_member_typed_required", field="content_members"
            )
        members = tuple(sorted(self.content_members, key=lambda item: item.path))
        if len({item.path for item in members}) != len(members):
            raise GeneratedAppSigningError(
                "content_member_duplicate", field="content_members"
            )
        object.__setattr__(self, "content_members", members)

    def to_dict(self) -> dict[str, object]:
        value = {
            "schema_version": self.schema_version,
            "launch_manifest_sha256": self.launch_manifest_sha256,
            "runtime_profile": self.runtime_profile,
            "artifact_role": self.artifact_role,
            "readiness": self.readiness,
            "python_capability_manifest_sha256": (
                self.python_capability_manifest_sha256
            ),
            "python_capability_build_receipt_sha256": (
                self.python_capability_build_receipt_sha256
            ),
            "content_members": [item.to_dict() for item in self.content_members],
        }
        if self.schema_version == 2:
            value.pop("python_capability_manifest_sha256")
            value.pop("python_capability_build_receipt_sha256")
            value["capability_manifest_sha256"] = self.capability_manifest_sha256
        return value

    def canonical_bytes(self) -> bytes:
        return _canonical_bytes(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppPackageIdentity:
        static = isinstance(value, dict) and value.get("schema_version") == 2
        fields = ((_PACKAGE_IDENTITY_FIELDS - {"python_capability_manifest_sha256", "python_capability_build_receipt_sha256"}) | {"capability_manifest_sha256"}) if static else _PACKAGE_IDENTITY_FIELDS
        item = _closed_mapping(value, fields, "package_identity")
        members = item.get("content_members")
        if not isinstance(members, list):
            raise GeneratedAppSigningError(
                "content_member_list_required", field="content_members"
            )
        return cls(
            schema_version=item.get("schema_version"),  # type: ignore[arg-type]
            launch_manifest_sha256=item.get("launch_manifest_sha256"),  # type: ignore[arg-type]
            runtime_profile=item.get("runtime_profile"),  # type: ignore[arg-type]
            artifact_role=item.get("artifact_role"),  # type: ignore[arg-type]
            readiness=item.get("readiness"),  # type: ignore[arg-type]
            python_capability_manifest_sha256=item.get(  # type: ignore[arg-type]
                "python_capability_manifest_sha256", ""
            ),
            python_capability_build_receipt_sha256=item.get(  # type: ignore[arg-type]
                "python_capability_build_receipt_sha256", ""
            ),
            content_members=tuple(
                GeneratedAppPackageMember.from_mapping(member) for member in members
            ),
            capability_manifest_sha256=item.get("capability_manifest_sha256", ""),
        )


@dataclass(frozen=True)
class GeneratedAppSigningRequest:
    schema_version: int
    algorithm: str
    publisher_identity_sha256: str
    package_identity_sha256: str
    signing_payload_base64: str

    def __post_init__(self) -> None:
        if self.schema_version != GENERATED_APP_SIGNING_SCHEMA_VERSION:
            raise GeneratedAppSigningError(
                "signing_schema_unsupported", field="schema_version"
            )
        if self.algorithm != GENERATED_APP_SIGNATURE_ALGORITHM:
            raise GeneratedAppSigningError(
                "signature_algorithm_unsupported", field="algorithm"
            )
        object.__setattr__(
            self,
            "publisher_identity_sha256",
            _digest(self.publisher_identity_sha256, "publisher_identity_sha256"),
        )
        package_digest = _digest(
            self.package_identity_sha256, "package_identity_sha256"
        )
        object.__setattr__(self, "package_identity_sha256", package_digest)
        payload = _base64_bytes(
            self.signing_payload_base64,
            "signing_payload_base64",
            exact_size=len(GENERATED_APP_SIGNING_DOMAIN) + 32,
        )
        expected = GENERATED_APP_SIGNING_DOMAIN + bytes.fromhex(package_digest)
        if payload != expected:
            raise GeneratedAppSigningError(
                "signing_payload_mismatch", field="signing_payload_base64"
            )

    @classmethod
    def create(
        cls,
        identity: GeneratedAppPackageIdentity,
        *,
        publisher_identity_sha256: str,
    ) -> GeneratedAppSigningRequest:
        if not isinstance(identity, GeneratedAppPackageIdentity):
            raise GeneratedAppSigningError("package_identity_instance_required")
        package_digest = identity.digest()
        payload = GENERATED_APP_SIGNING_DOMAIN + bytes.fromhex(package_digest)
        return cls(
            schema_version=GENERATED_APP_SIGNING_SCHEMA_VERSION,
            algorithm=GENERATED_APP_SIGNATURE_ALGORITHM,
            publisher_identity_sha256=publisher_identity_sha256,
            package_identity_sha256=package_digest,
            signing_payload_base64=base64.b64encode(payload).decode("ascii"),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "algorithm": self.algorithm,
            "publisher_identity_sha256": self.publisher_identity_sha256,
            "package_identity_sha256": self.package_identity_sha256,
            "signing_payload_base64": self.signing_payload_base64,
        }

    def canonical_bytes(self) -> bytes:
        return _canonical_bytes(self.to_dict())

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppSigningRequest:
        item = _closed_mapping(value, _REQUEST_FIELDS, "signing_request")
        return cls(
            schema_version=item.get("schema_version"),  # type: ignore[arg-type]
            algorithm=item.get("algorithm"),  # type: ignore[arg-type]
            publisher_identity_sha256=item.get(  # type: ignore[arg-type]
                "publisher_identity_sha256"
            ),
            package_identity_sha256=item.get(  # type: ignore[arg-type]
                "package_identity_sha256"
            ),
            signing_payload_base64=item.get("signing_payload_base64"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class GeneratedAppSigningResult:
    schema_version: int
    request_sha256: str
    algorithm: str
    publisher_identity_sha256: str
    publisher_public_key_base64: str
    signature_base64: str

    def __post_init__(self) -> None:
        if self.schema_version != GENERATED_APP_SIGNING_SCHEMA_VERSION:
            raise GeneratedAppSigningError(
                "signing_schema_unsupported", field="schema_version"
            )
        object.__setattr__(
            self,
            "request_sha256",
            _digest(self.request_sha256, "request_sha256"),
        )
        if self.algorithm != GENERATED_APP_SIGNATURE_ALGORITHM:
            raise GeneratedAppSigningError(
                "signature_algorithm_unsupported", field="algorithm"
            )
        public_key = _base64_bytes(
            self.publisher_public_key_base64,
            "publisher_public_key_base64",
            exact_size=32,
        )
        publisher_digest = _digest(
            self.publisher_identity_sha256, "publisher_identity_sha256"
        )
        if hashlib.sha256(public_key).hexdigest() != publisher_digest:
            raise GeneratedAppSigningError(
                "publisher_identity_mismatch", field="publisher_identity_sha256"
            )
        object.__setattr__(
            self, "publisher_identity_sha256", publisher_digest
        )
        _base64_bytes(
            self.signature_base64,
            "signature_base64",
            exact_size=64,
        )

    def assert_matches(self, request: GeneratedAppSigningRequest) -> None:
        if not isinstance(request, GeneratedAppSigningRequest):
            raise GeneratedAppSigningError("signing_request_instance_required")
        if self.request_sha256 != request.digest():
            raise GeneratedAppSigningError(
                "signing_request_digest_mismatch", field="request_sha256"
            )
        if self.algorithm != request.algorithm:
            raise GeneratedAppSigningError(
                "signing_result_algorithm_mismatch", field="algorithm"
            )
        if self.publisher_identity_sha256 != request.publisher_identity_sha256:
            raise GeneratedAppSigningError(
                "signing_result_publisher_mismatch",
                field="publisher_identity_sha256",
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "request_sha256": self.request_sha256,
            "algorithm": self.algorithm,
            "publisher_identity_sha256": self.publisher_identity_sha256,
            "publisher_public_key_base64": self.publisher_public_key_base64,
            "signature_base64": self.signature_base64,
        }

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppSigningResult:
        item = _closed_mapping(value, _RESULT_FIELDS, "signing_result")
        return cls(
            schema_version=item.get("schema_version"),  # type: ignore[arg-type]
            request_sha256=item.get("request_sha256"),  # type: ignore[arg-type]
            algorithm=item.get("algorithm"),  # type: ignore[arg-type]
            publisher_identity_sha256=item.get(  # type: ignore[arg-type]
                "publisher_identity_sha256"
            ),
            publisher_public_key_base64=item.get(  # type: ignore[arg-type]
                "publisher_public_key_base64"
            ),
            signature_base64=item.get("signature_base64"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class GeneratedAppPublisherEnvelope:
    schema_version: int
    package_identity: GeneratedAppPackageIdentity
    signing_request: GeneratedAppSigningRequest
    signing_result: GeneratedAppSigningResult

    def __post_init__(self) -> None:
        if self.schema_version != GENERATED_APP_SIGNING_SCHEMA_VERSION:
            raise GeneratedAppSigningError(
                "signing_schema_unsupported", field="schema_version"
            )
        if not isinstance(self.package_identity, GeneratedAppPackageIdentity):
            raise GeneratedAppSigningError("package_identity_instance_required")
        if not isinstance(self.signing_request, GeneratedAppSigningRequest):
            raise GeneratedAppSigningError("signing_request_instance_required")
        if not isinstance(self.signing_result, GeneratedAppSigningResult):
            raise GeneratedAppSigningError("signing_result_instance_required")
        if self.package_identity.digest() != self.signing_request.package_identity_sha256:
            raise GeneratedAppSigningError(
                "package_identity_digest_mismatch", field="package_identity"
            )
        self.signing_result.assert_matches(self.signing_request)

    @property
    def verification_status(self) -> str:
        return "signature-unverified"

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "package_identity": self.package_identity.to_dict(),
            "signing_request": self.signing_request.to_dict(),
            "signing_result": self.signing_result.to_dict(),
        }

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppPublisherEnvelope:
        item = _closed_mapping(value, _ENVELOPE_FIELDS, "publisher_envelope")
        return cls(
            schema_version=item.get("schema_version"),  # type: ignore[arg-type]
            package_identity=GeneratedAppPackageIdentity.from_mapping(
                item.get("package_identity")
            ),
            signing_request=GeneratedAppSigningRequest.from_mapping(
                item.get("signing_request")
            ),
            signing_result=GeneratedAppSigningResult.from_mapping(
                item.get("signing_result")
            ),
        )


def render_generated_app_publisher_envelope(
    envelope: GeneratedAppPublisherEnvelope,
) -> bytes:
    if not isinstance(envelope, GeneratedAppPublisherEnvelope):
        raise GeneratedAppSigningError("publisher_envelope_instance_required")
    return _pretty_bytes(envelope.to_dict())


def parse_generated_app_publisher_envelope(
    value: bytes | str | Mapping[str, object],
) -> GeneratedAppPublisherEnvelope:
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GeneratedAppSigningError("publisher_envelope_utf8_invalid") from exc
    if isinstance(value, str):
        try:
            value = json.loads(
                value,
                object_pairs_hook=_strict_json_object,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise GeneratedAppSigningError("publisher_envelope_json_invalid") from exc
    return GeneratedAppPublisherEnvelope.from_mapping(value)


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"non-finite JSON number: {value}")


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _pretty_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _closed_mapping(
    value: object, fields: frozenset[str], field: str
) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise GeneratedAppSigningError("mapping_required", field=field)
    keys = set(value)
    if any(not isinstance(key, str) for key in keys):
        raise GeneratedAppSigningError("field_name_invalid", field=field)
    if keys != fields:
        missing = sorted(fields - keys)
        unknown = sorted(keys - fields)
        detail = missing[0] if missing else unknown[0]
        reason = "required_field_missing" if missing else "unknown_field"
        raise GeneratedAppSigningError(reason, field=f"{field}.{detail}")
    return value


def _text(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or unicodedata.normalize("NFC", value) != value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise GeneratedAppSigningError("text_invalid", field=field)
    return value


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise GeneratedAppSigningError("sha256_invalid", field=field)
    return value


def _content_member_path(value: object, field: str) -> str:
    selected = _text(value, field)
    if "\\" in selected:
        raise GeneratedAppSigningError("member_path_invalid", field=field)
    path = PurePosixPath(selected)
    if (
        path.is_absolute()
        or len(path.parts) < 2
        or path.parts[0] != "content"
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise GeneratedAppSigningError("member_path_invalid", field=field)
    return path.as_posix()


def _base64_bytes(
    value: object,
    field: str,
    *,
    exact_size: int,
) -> bytes:
    if not isinstance(value, str) or not value:
        raise GeneratedAppSigningError("base64_invalid", field=field)
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise GeneratedAppSigningError("base64_invalid", field=field) from exc
    if len(decoded) != exact_size or base64.b64encode(decoded).decode("ascii") != value:
        raise GeneratedAppSigningError("base64_invalid", field=field)
    return decoded


__all__ = [
    "GENERATED_APP_PACKAGE_IDENTITY_SCHEMA_VERSION",
    "GENERATED_APP_PUBLISHER_ENVELOPE_PATH",
    "GENERATED_APP_SIGNATURE_ALGORITHM",
    "GENERATED_APP_SIGNING_DOMAIN",
    "GENERATED_APP_SIGNING_SCHEMA_VERSION",
    "GeneratedAppPackageIdentity",
    "GeneratedAppPackageMember",
    "GeneratedAppPublisherEnvelope",
    "GeneratedAppSigningError",
    "GeneratedAppSigningRequest",
    "GeneratedAppSigningResult",
    "parse_generated_app_publisher_envelope",
    "render_generated_app_publisher_envelope",
]
