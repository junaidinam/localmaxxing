from __future__ import annotations

"""Pure, bounded LMXApp inspection and validation facade."""

from dataclasses import dataclass
from io import BytesIO
import json
import stat
from pathlib import Path
import sys
import sysconfig
from typing import Any

from .generated_app_security import (
    GENERATED_APP_V2_CLASSIFICATION,
    GENERATED_APP_V3_CLASSIFICATION,
    MAX_ARCHIVE_BYTES,
    GeneratedAppSecurityError,
    GeneratedAppSecurityReport,
    load_scanned_generated_app_archive,
)
from .outcome_schema import OUTCOME_ARCHIVE_COMMENT
from .outcome_security import OutcomeSecurityError, scan_outcome_archive


OUTPUT_SCHEMA_VERSION = 1
ERROR_REGISTRY_RELATIVE = Path("schemas/lmxapp/v1/error-codes.json")
OUTCOME_ERROR_REGISTRY_RELATIVE = Path("schemas/lmxapp/v2/error-codes.json")


@dataclass(frozen=True)
class LMXAppValidationResult:
    valid: bool
    payload: dict[str, Any]
    exit_status: int


def _registry_path(relative: Path = ERROR_REGISTRY_RELATIVE) -> Path:
    source_path = Path(__file__).resolve().parents[2] / relative
    if source_path.is_file():
        return source_path
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        frozen_path = Path(frozen_root) / relative
        if frozen_path.is_file():
            return frozen_path
    return Path(sysconfig.get_path("data")) / relative


def load_error_registry() -> dict[str, Any]:
    try:
        value = json.loads(_registry_path().read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("lmxapp_error_registry_unavailable") from exc
    if value.get("schema_version") != 1 or not isinstance(value.get("errors"), list):
        raise RuntimeError("lmxapp_error_registry_invalid")
    return value


def load_outcome_error_registry() -> dict[str, Any]:
    try:
        value = json.loads(
            _registry_path(OUTCOME_ERROR_REGISTRY_RELATIVE).read_text(encoding="utf-8")
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("lmxapp_outcome_error_registry_unavailable") from exc
    if value.get("schema_version") != 2 or not isinstance(value.get("errors"), list):
        raise RuntimeError("lmxapp_outcome_error_registry_invalid")
    return value


def public_error_for_reason(reason: str) -> tuple[str, str]:
    registry = load_error_registry()
    for row in registry["errors"]:
        if reason in row["implementation_reasons"]:
            return str(row["code"]), str(row["explanation"])
    return (
        "LMXAPP-E-INTERNAL-VALIDATION",
        "Validation failed with a typed implementation error not yet assigned a public v1 code.",
    )


def public_outcome_error_for_reason(reason: str) -> tuple[str, str]:
    registry = load_outcome_error_registry()
    for row in registry["errors"]:
        if reason in row["implementation_reasons"]:
            return str(row["code"]), str(row["explanation"])
    return (
        "LMXAPP2-E-INTERNAL-VALIDATION",
        "Validation failed with a typed implementation error not yet assigned a public v2 code.",
    )


def inspect_lmxapp(path: Path) -> LMXAppValidationResult:
    """Inspect without extraction, activation, project mutation, or data creation."""

    if _is_outcome_v2(Path(path)):
        return _inspect_outcome_v2(Path(path))

    try:
        scanned = load_scanned_generated_app_archive(Path(path))
    except GeneratedAppSecurityError as exc:
        code, explanation = public_error_for_reason(exc.reason)
        return LMXAppValidationResult(
            valid=False,
            exit_status=2,
            payload={
                "output_schema_version": OUTPUT_SCHEMA_VERSION,
                "valid": False,
                "error": {
                    "code": code,
                    "stage": _stage_for_code(code),
                    "implementation_reason": exc.reason,
                    "field": exc.field,
                    "explanation": explanation,
                },
                "side_effects": "none",
            },
        )

    report = scanned.report
    launch_plan_version = _launch_plan_version_bytes(scanned.archive_bytes)
    if report.package_classification in {GENERATED_APP_V2_CLASSIFICATION, GENERATED_APP_V3_CLASSIFICATION}:
        return _inspect_generated_app_v2(report, launch_plan_version)

    python_profile = report.runtime_profile == "python-stdlib-web-v1"
    warnings = []
    if python_profile:
        warnings.append(
            {
                "code": "LMXAPP-W-PYTHON-EXECUTION-DENIED",
                "message": "Format compatibility does not authorize public Runtime Python execution.",
            }
        )
    return LMXAppValidationResult(
        valid=True,
        exit_status=0,
        payload={
            "output_schema_version": OUTPUT_SCHEMA_VERSION,
            "valid": True,
            "package": {
                "artifact_sha256": report.artifact_sha256,
                "size_bytes": report.artifact_size_bytes,
                "app_id": report.app_id,
                "name": report.name,
                "version": report.version,
                "runtime_profile": report.runtime_profile,
                "launch_plan_version": launch_plan_version,
                "artifact_role": report.artifact_role,
                "readiness": report.readiness,
                "product_ready": report.product_ready,
                "entry_path": report.entry_path,
            },
            "members": {
                "count": report.member_count,
                "expanded_size_bytes": report.expanded_size_bytes,
                "paths": list(report.member_paths),
            },
            "capabilities": {
                "network": "loopback-only" if python_profile else "none",
                "filesystem": "app-data-only",
                "python_execution": "denied-without-executable-trust",
            },
            "trust": {
                "integrity": "verified",
                "publisher": "unverified",
                "local_studio_attestation": "not_present",
                "capability_grants": "not_evaluated",
            },
            "runtime_compatibility": {
                "format": "lmxapp-v1",
                "inspect": "supported",
                "public_execution": "denied" if python_profile else "static-policy-eligible",
            },
            "warnings": warnings,
            "side_effects": "none",
        },
    )


def _inspect_generated_app_v2(
    report: GeneratedAppSecurityReport,
    launch_plan_version: int,
) -> LMXAppValidationResult:
    """Project structurally valid V2 code only as a native-trust candidate."""

    static = report.package_classification == GENERATED_APP_V3_CLASSIFICATION
    if (
        report.package_identity_sha256 is None
        or report.publisher_identity_sha256 is None
        or report.signature_algorithm is None
        or report.signature_verification != "signature-unverified"
        or (static and report.capability_manifest_sha256 is None)
        or (not static and (report.python_capability_manifest_sha256 is None
                            or report.python_capability_build_receipt_sha256 is None))
    ):
        raise RuntimeError("generated_app_v2_security_report_incomplete")
    return LMXAppValidationResult(
        valid=True,
        exit_status=0,
        payload={
            "output_schema_version": OUTPUT_SCHEMA_VERSION,
            "valid": True,
            "package": {
                "artifact_sha256": report.artifact_sha256,
                "size_bytes": report.artifact_size_bytes,
                "app_id": report.app_id,
                "name": report.name,
                "version": report.version,
                "runtime_profile": report.runtime_profile,
                "package_classification": report.package_classification,
                "launch_plan_version": launch_plan_version,
                "artifact_role": report.artifact_role,
                "readiness": report.readiness,
                "product_ready": False,
                "entry_path": report.entry_path,
                "package_identity_sha256": report.package_identity_sha256,
            },
            "members": {
                "count": report.member_count,
                "expanded_size_bytes": report.expanded_size_bytes,
                "paths": list(report.member_paths),
            },
            "capabilities": ({"network": "none", "filesystem": "runtime-brokered-only",
                "python_execution": "not_present", "records": "publisher-app-isolated",
                "capability_manifest_sha256": report.capability_manifest_sha256} if static else {
                "network": "none",
                "filesystem": "runtime-brokered-only",
                "python_execution": "trust-required",
                "python_capability_manifest_sha256": (
                    report.python_capability_manifest_sha256
                ),
                "python_capability_build_receipt_sha256": (
                    report.python_capability_build_receipt_sha256
                ),
            }),
            "trust": {
                "integrity": "verified",
                "publisher_identity_sha256": report.publisher_identity_sha256,
                "signature_algorithm": report.signature_algorithm,
                "signature": "signature-unverified",
                "publisher_adoption": "native-required",
                "capability_grants": "not_evaluated",
            },
            "runtime_compatibility": {
                "format": report.package_classification,
                "inspect": "supported",
                "public_execution": "trust-required",
                "cryptographic_verification": "native-required",
            },
            "warnings": [
                {
                    "code": "LMXAPP-W-SIGNATURE-UNVERIFIED",
                    "message": (
                        "Pure-Python inspection validates structure only; native "
                        "Runtime verification and publisher adoption are required."
                    ),
                }
            ],
            "side_effects": "none",
        },
    )


def _inspect_outcome_v2(path: Path) -> LMXAppValidationResult:
    try:
        report = scan_outcome_archive(path)
    except OutcomeSecurityError as exc:
        code, explanation = public_outcome_error_for_reason(exc.reason)
        return LMXAppValidationResult(
            valid=False,
            exit_status=2,
            payload={
                "output_schema_version": OUTPUT_SCHEMA_VERSION,
                "valid": False,
                "error": {
                    "code": code,
                    "stage": _stage_for_outcome_code(code),
                    "implementation_reason": exc.reason,
                    "field": exc.field,
                    "explanation": explanation,
                },
                "side_effects": "none",
            },
        )
    passive = report.presentation_profile not in {"web-app-v1", "web-service-v1"}
    return LMXAppValidationResult(
        valid=True,
        exit_status=0,
        payload={
            "output_schema_version": OUTPUT_SCHEMA_VERSION,
            "valid": True,
            "package": {
                "artifact_sha256": report.artifact_sha256,
                "size_bytes": report.artifact_size_bytes,
                "package_id": report.package_id,
                "name": report.name,
                "version": report.version,
                "atlas_profile": report.atlas_profile,
                "presentation_profile": report.presentation_profile,
                "container_version": 2,
                "artifact_role": report.artifact_role,
                "readiness": report.readiness,
                "product_ready": report.product_ready,
                "primary_artifact_id": report.primary_artifact_id,
            },
            "members": {
                "count": report.member_count,
                "expanded_size_bytes": report.expanded_size_bytes,
                "paths": list(report.member_paths),
            },
            "capabilities": {
                "execution": "denied" if passive else "requires-runtime-trust",
                "declared": list(report.manifest.capabilities),
            },
            "trust": {
                "integrity": "verified",
                "publisher": "unverified",
                "capability_grants": "not_evaluated",
            },
            "runtime_compatibility": {
                "format": "lmxapp-v2",
                "inspect": "supported",
                "presentation_profile": report.presentation_profile,
                "public_execution": "passive" if passive else "trust-required",
            },
            "warnings": [],
            "side_effects": "none",
        },
    )


def validate_lmxapp(path: Path) -> LMXAppValidationResult:
    return inspect_lmxapp(path)


def _stage_for_code(code: str) -> str:
    registry = load_error_registry()
    for row in registry["errors"]:
        if row["code"] == code:
            return str(row["stage"])
    return "internal"


def _stage_for_outcome_code(code: str) -> str:
    for row in load_outcome_error_registry()["errors"]:
        if row["code"] == code:
            return str(row["stage"])
    return "internal"


def _is_outcome_v2(path: Path) -> bool:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_ARCHIVE_BYTES:
            return False
        with path.open("rb") as stream:
            stream.seek(max(0, metadata.st_size - len(OUTCOME_ARCHIVE_COMMENT) - 2))
            tail = stream.read(len(OUTCOME_ARCHIVE_COMMENT) + 2)
    except OSError:
        return False
    return tail.endswith(OUTCOME_ARCHIVE_COMMENT)


def _launch_plan_version_bytes(archive_bytes: bytes) -> int:
    """Read metadata only from the exact bytes accepted by the scanner."""

    from zipfile import ZipFile

    try:
        with ZipFile(BytesIO(archive_bytes)) as archive:
            value = json.loads(archive.read("manifest.json"))
    except (OSError, ValueError, KeyError):
        return 0
    version = value.get("schema_version")
    return version if type(version) is int else 0


__all__ = [
    "ERROR_REGISTRY_RELATIVE",
    "OUTCOME_ERROR_REGISTRY_RELATIVE",
    "LMXAppValidationResult",
    "OUTPUT_SCHEMA_VERSION",
    "inspect_lmxapp",
    "load_error_registry",
    "load_outcome_error_registry",
    "public_error_for_reason",
    "public_outcome_error_for_reason",
    "validate_lmxapp",
]
