from __future__ import annotations

"""Runtime-owned package trust and effective application identity policy."""

from dataclasses import dataclass
import hashlib
import re


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,191}$")
STATIC_PROFILE = "static-web-v1"
MANAGED_PROFILE = "managed-data-web-v1"
PYTHON_PROFILE = "python-stdlib-web-v1"
PYTHON_HANDLER_PROFILE = "python-handler-web-v2"


class RuntimeTrustError(ValueError):
    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(":".join(part for part in (code, field) if part))


@dataclass(frozen=True)
class RuntimePackageEvidence:
    artifact_sha256: str
    app_id: str
    runtime_profile: str
    integrity_valid: bool
    signature_status: str = "unsigned"
    signature_valid: bool = False
    publisher_id: str = ""
    publisher_revoked: bool = False
    studio_attestation_sha256: str = ""
    local_adoption_id: str = ""
    prior_effective_publisher: str = ""
    publisher_identity_sha256: str = ""

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.artifact_sha256):
            raise RuntimeTrustError("artifact_digest_invalid", field="artifact_sha256")
        if not _IDENTIFIER.fullmatch(self.app_id):
            raise RuntimeTrustError("app_id_invalid", field="app_id")
        if self.runtime_profile not in {
            STATIC_PROFILE,
            MANAGED_PROFILE,
            PYTHON_PROFILE,
            PYTHON_HANDLER_PROFILE,
        }:
            raise RuntimeTrustError("runtime_profile_unknown", field="runtime_profile")
        if self.signature_status not in {
            "unsigned",
            "unknown",
            "recognized",
            "expired",
            "revoked",
            "malformed",
        }:
            raise RuntimeTrustError("signature_status_invalid", field="signature_status")
        if self.publisher_id and not _IDENTIFIER.fullmatch(self.publisher_id):
            raise RuntimeTrustError("publisher_id_invalid", field="publisher_id")
        for field, value in (
            ("studio_attestation_sha256", self.studio_attestation_sha256),
            ("local_adoption_id", self.local_adoption_id),
            ("publisher_identity_sha256", self.publisher_identity_sha256),
        ):
            if value and (
                not _SHA256.fullmatch(value)
                if field.endswith("sha256")
                else not _IDENTIFIER.fullmatch(value)
            ):
                raise RuntimeTrustError("identity_evidence_invalid", field=field)


@dataclass(frozen=True)
class RuntimeTrustDecision:
    allowed: bool
    tier: str
    code: str
    effective_publisher: str
    effective_app_identity: str
    capability_ceiling: tuple[str, ...]
    warning_required: bool
    artifact_sha256: str


def evaluate_runtime_trust(
    evidence: RuntimePackageEvidence,
    *,
    executable_release_capability: bool = False,
) -> RuntimeTrustDecision:
    if not evidence.integrity_valid or evidence.signature_status == "malformed":
        return _denied(evidence, "lmxapp_integrity_failed")
    if evidence.publisher_revoked or evidence.signature_status == "revoked":
        return _denied(evidence, "lmxapp_publisher_revoked")

    if evidence.runtime_profile == PYTHON_HANDLER_PROFILE:
        return _evaluate_python_handler_trust(
            evidence,
            executable_release_capability=executable_release_capability,
        )

    effective_publisher = ""
    if (
        evidence.signature_status == "recognized"
        and evidence.signature_valid
        and evidence.publisher_id
    ):
        effective_publisher = f"publisher:{evidence.publisher_id}"
    elif evidence.studio_attestation_sha256:
        effective_publisher = (
            f"studio:{evidence.studio_attestation_sha256}"
        )
    elif evidence.local_adoption_id:
        effective_publisher = f"local:{evidence.local_adoption_id}"

    if (
        evidence.prior_effective_publisher
        and evidence.prior_effective_publisher != effective_publisher
    ):
        return _denied(evidence, "lmxapp_trust_downgrade")

    if evidence.runtime_profile == STATIC_PROFILE:
        publisher = effective_publisher or f"unsigned:{evidence.artifact_sha256}"
        return _allowed(
            evidence,
            tier="unsigned-static" if not effective_publisher else "trusted-static",
            publisher=publisher,
            capabilities=(),
            warning_required=not bool(effective_publisher),
        )

    if not effective_publisher:
        return _denied(evidence, "lmxapp_managed_identity_required")
    if evidence.signature_status == "expired" and not (
        evidence.studio_attestation_sha256 or evidence.local_adoption_id
    ):
        return _denied(evidence, "lmxapp_publisher_expired")

    if evidence.runtime_profile == MANAGED_PROFILE:
        return _allowed(
            evidence,
            tier="managed-data",
            publisher=effective_publisher,
            capabilities=("managed-data",),
            warning_required=False,
        )

    if not executable_release_capability:
        return _denied(evidence, "lmxapp_executable_sandbox_unproven")
    if not effective_publisher.startswith("publisher:"):
        return _denied(evidence, "lmxapp_executable_publisher_unrecognized")
    return _allowed(
        evidence,
        tier="trusted-executable",
        publisher=effective_publisher,
        capabilities=("managed-data", "python-backend"),
        warning_required=False,
    )


def _allowed(
    evidence: RuntimePackageEvidence,
    *,
    tier: str,
    publisher: str,
    capabilities: tuple[str, ...],
    warning_required: bool,
) -> RuntimeTrustDecision:
    identity = _effective_identity(publisher, evidence.app_id)
    return RuntimeTrustDecision(
        allowed=True,
        tier=tier,
        code="ok",
        effective_publisher=publisher,
        effective_app_identity=identity,
        capability_ceiling=capabilities,
        warning_required=warning_required,
        artifact_sha256=evidence.artifact_sha256,
    )


def _denied(
    evidence: RuntimePackageEvidence,
    code: str,
) -> RuntimeTrustDecision:
    return RuntimeTrustDecision(
        allowed=False,
        tier="denied",
        code=code,
        effective_publisher="",
        effective_app_identity="",
        capability_ceiling=(),
        warning_required=False,
        artifact_sha256=evidence.artifact_sha256,
    )


def derive_v2_effective_app_identity(
    publisher_identity_sha256: str,
    app_id: str,
) -> str:
    """Derive the V2 storage/session identity from signer identity and app id."""

    if not isinstance(publisher_identity_sha256, str) or not _SHA256.fullmatch(
        publisher_identity_sha256
    ):
        raise RuntimeTrustError(
            "publisher_identity_invalid", field="publisher_identity_sha256"
        )
    if not isinstance(app_id, str) or not _IDENTIFIER.fullmatch(app_id):
        raise RuntimeTrustError("app_id_invalid", field="app_id")
    digest = hashlib.sha256(
        publisher_identity_sha256.encode("ascii") + app_id.encode("utf-8")
    ).hexdigest()
    return f"runtime-app-{digest}"


def _evaluate_python_handler_trust(
    evidence: RuntimePackageEvidence,
    *,
    executable_release_capability: bool,
) -> RuntimeTrustDecision:
    if (
        evidence.signature_status != "recognized"
        or not evidence.signature_valid
        or not evidence.publisher_identity_sha256
    ):
        return _denied(evidence, "lmxapp_executable_publisher_unrecognized")
    publisher = f"publisher-sha256:{evidence.publisher_identity_sha256}"
    if (
        evidence.prior_effective_publisher
        and evidence.prior_effective_publisher != publisher
    ):
        return _denied(evidence, "lmxapp_trust_downgrade")
    if not executable_release_capability:
        return _denied(evidence, "lmxapp_executable_sandbox_unproven")
    return RuntimeTrustDecision(
        allowed=True,
        tier="trusted-python-handler",
        code="ok",
        effective_publisher=publisher,
        effective_app_identity=derive_v2_effective_app_identity(
            evidence.publisher_identity_sha256,
            evidence.app_id,
        ),
        capability_ceiling=(
            "managed-data",
            "python-handler",
            "runtime-brokered-files",
        ),
        warning_required=False,
        artifact_sha256=evidence.artifact_sha256,
    )


def _effective_identity(publisher: str, app_id: str) -> str:
    digest = hashlib.sha256(f"{publisher}\0{app_id}".encode("utf-8")).hexdigest()
    return f"runtime-app-{digest}"


__all__ = [
    "MANAGED_PROFILE",
    "PYTHON_PROFILE",
    "PYTHON_HANDLER_PROFILE",
    "RuntimePackageEvidence",
    "RuntimeTrustDecision",
    "RuntimeTrustError",
    "STATIC_PROFILE",
    "derive_v2_effective_app_identity",
    "evaluate_runtime_trust",
]


# Explicit V2 alias for callers using the contract's neutral terminology.
derive_effective_app_identity = derive_v2_effective_app_identity
__all__.append("derive_effective_app_identity")
