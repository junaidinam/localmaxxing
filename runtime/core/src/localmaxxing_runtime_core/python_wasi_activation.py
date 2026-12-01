from __future__ import annotations

"""Fail-closed release activation for the immutable WASI capability base."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
from typing import Any, Mapping


ACTIVATION_RECEIPT_NAME = "lmxapp-software-three-heldout-proof.receipt.json"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FAMILIES = {
    "rule_heavy_form_calculator",
    "persistent_record_tracker",
    "csv_backed_dashboard",
}
_RESTART_BOUNDARIES = {
    "task_lease",
    "relay_challenge",
    "candidate_patch",
    "package_publication",
    "first_runtime_use",
    "before_reopen",
}


class PythonWasiActivationError(ValueError):
    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


def _canonical_sha256(value: object) -> str:
    encoded = (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _file_sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise PythonWasiActivationError("python_activation_receipt_unsafe")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def signature_independent_executable_sha256(path: Path) -> str:
    """Hash executable content without its replaceable Mach-O signature blob.

    Developer ID signing replaces the ``LC_CODE_SIGNATURE`` payload even when
    the executable's code is unchanged.  Release qualification must survive
    that required signing step, while still changing when executable code or
    load commands change.  Non-Mach-O fixtures retain the historical whole-file
    digest used by unit tests and non-release callers.
    """

    raw = Path(path).expanduser()
    if raw.is_symlink() or not raw.is_file():
        raise PythonWasiActivationError(
            "python_activation_runtime_executable_unsafe"
        )
    value = raw.read_bytes()
    if len(value) < 32:
        return hashlib.sha256(value).hexdigest()
    if value[:4] == b"\xcf\xfa\xed\xfe":
        endian = "<"
    elif value[:4] == b"\xfe\xed\xfa\xcf":
        endian = ">"
    else:
        return hashlib.sha256(value).hexdigest()
    try:
        command_count, command_bytes = struct.unpack_from(
            f"{endian}II", value, 16
        )
    except struct.error as exc:
        raise PythonWasiActivationError(
            "python_activation_runtime_executable_invalid"
        ) from exc
    command_offset = 32
    commands_end = command_offset + command_bytes
    if command_count > 4096 or commands_end > len(value):
        raise PythonWasiActivationError(
            "python_activation_runtime_executable_invalid"
        )
    signature: tuple[int, int, int] | None = None
    normalized_ranges: list[tuple[int, int]] = []
    for _ in range(command_count):
        if command_offset + 8 > commands_end:
            raise PythonWasiActivationError(
                "python_activation_runtime_executable_invalid"
            )
        command, command_size = struct.unpack_from(
            f"{endian}II", value, command_offset
        )
        if command_size < 8 or command_offset + command_size > commands_end:
            raise PythonWasiActivationError(
                "python_activation_runtime_executable_invalid"
            )
        if command == 0x1D:  # LC_CODE_SIGNATURE
            if signature is not None or command_size < 16:
                raise PythonWasiActivationError(
                    "python_activation_runtime_executable_invalid"
                )
            signature_offset, signature_size = struct.unpack_from(
                f"{endian}II", value, command_offset + 8
            )
            if (
                signature_size == 0
                or signature_offset < commands_end
                or signature_offset + signature_size > len(value)
            ):
                raise PythonWasiActivationError(
                    "python_activation_runtime_executable_invalid"
                )
            signature = (
                command_offset + 8,
                signature_offset,
                signature_size,
            )
        elif command == 0x19 and command_size >= 72:  # LC_SEGMENT_64
            segment_name = value[command_offset + 8 : command_offset + 24]
            if segment_name.rstrip(b"\0") == b"__LINKEDIT":
                # codesign grows or shrinks __LINKEDIT to fit its replaceable
                # signature blob. The section contents before that blob remain
                # part of the digest below.
                normalized_ranges.extend(
                    (
                        (command_offset + 32, 8),  # vmsize
                        (command_offset + 48, 8),  # filesize
                    )
                )
        command_offset += command_size
    if command_offset != commands_end or signature is None:
        return hashlib.sha256(value).hexdigest()
    signature_command_offset, signature_offset, signature_size = signature
    normalized = bytearray(value[:signature_offset])
    normalized[signature_command_offset : signature_command_offset + 8] = b"\0" * 8
    for offset, size in normalized_ranges:
        normalized[offset : offset + size] = b"\0" * size
    normalized.extend(value[signature_offset + signature_size :])
    return hashlib.sha256(
        b"localmaxxing-macho-code-v1\0" + normalized
    ).hexdigest()


def _digest(value: object, field: str) -> str:
    selected = str(value or "")
    if not _SHA256.fullmatch(selected):
        raise PythonWasiActivationError(
            "python_activation_digest_invalid", field=field
        )
    return selected


def _relative_path(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise PythonWasiActivationError(
            "python_activation_path_invalid", field=field
        )
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise PythonWasiActivationError(
            "python_activation_path_invalid", field=field
        )
    return path.as_posix()


def _contains_absolute_path(value: object) -> bool:
    if isinstance(value, Mapping):
        return any(_contains_absolute_path(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_absolute_path(item) for item in value)
    return isinstance(value, str) and value.startswith(("/", "file://"))


def _evidence_item(value: object, field: str) -> None:
    if not isinstance(value, Mapping):
        raise PythonWasiActivationError(
            "python_activation_evidence_invalid", field=field
        )
    _relative_path(value.get("path"), f"{field}.path")
    _digest(value.get("sha256"), f"{field}.sha256")


@dataclass(frozen=True)
class PythonWasiActivationReceipt:
    receipt_sha256: str
    capability_manifest_sha256: str
    runtime_bundle_sha256: str
    case_ids: tuple[str, ...]


def validate_python_wasi_activation_receipt(
    path: Path,
) -> PythonWasiActivationReceipt:
    raw = Path(path).expanduser()
    if raw.is_symlink() or not raw.is_file():
        raise PythonWasiActivationError("python_activation_receipt_unsafe")
    selected = raw.resolve(strict=True)
    try:
        value = json.loads(selected.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PythonWasiActivationError(
            "python_activation_receipt_invalid"
        ) from exc
    if not isinstance(value, Mapping):
        raise PythonWasiActivationError("python_activation_receipt_invalid")
    claimed = _digest(value.get("receipt_sha256"), "receipt_sha256")
    unsigned = dict(value)
    unsigned.pop("receipt_sha256", None)
    if claimed != _canonical_sha256(unsigned):
        raise PythonWasiActivationError("python_activation_receipt_digest_mismatch")
    if (
        value.get("schema_version") != 1
        or value.get("kind") != "localmaxxing_v2_three_heldout_qualification"
        or value.get("cohort_id") != "lmxapp-software-heldout-v2"
        or value.get("runtime_profile") != "python-handler-web-v2"
        or value.get("sole_product_artifact") != ".lmxapp"
        or value.get("native_qualification_status") != "go"
        or value.get("relay_qualification_status") != "go"
        or value.get("normal_entry_qualification_status") != "go"
        or value.get("restart_qualification_status") != "go"
        or value.get("dependency_fallback_qualification_status") != "go"
        or value.get("activation_status") != "go"
        or value.get("qualification_blockers") != []
        or value.get("case_count") != 3
        or value.get("passed_case_count") != 3
        or _contains_absolute_path(value)
    ):
        raise PythonWasiActivationError("python_activation_receipt_not_go")
    capability = _digest(
        value.get("capability_manifest_sha256"),
        "capability_manifest_sha256",
    )
    runtime = _digest(value.get("runtime_bundle_sha256"), "runtime_bundle_sha256")
    cases = value.get("cases")
    if not isinstance(cases, list) or len(cases) != 3:
        raise PythonWasiActivationError("python_activation_case_evidence_invalid")
    case_ids: list[str] = []
    families: set[str] = set()
    dependency_fallback_passed = False
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise PythonWasiActivationError(
                "python_activation_case_evidence_invalid", field=str(index)
            )
        case_id = str(case.get("case_id") or "")
        family = str(case.get("family") or "")
        native = case.get("native")
        repair = case.get("repair")
        lifecycle = case.get("helper_lifecycle")
        package_path = case.get("package_path")
        normal_entry = case.get("normal_entry")
        restart_proof = case.get("restart_proof")
        dependency_fallback = case.get("dependency_fallback")
        if (
            not case_id
            or family not in _FAMILIES
            or case.get("passed") is not True
            or not isinstance(native, Mapping)
            or native.get("outcome") != "passed"
            or not isinstance(repair, Mapping)
            or repair.get("frontier_relay_qualified") is not True
            or repair.get("provider") != "codex-cli"
            or repair.get("independent_verification_passed") is not True
            or not (
                repair.get("local_correction_changed") is True
                or repair.get("frontier_candidate_committed") is True
            )
            or not isinstance(lifecycle, list)
            or len(lifecycle) != 2
            or package_path is None
            or not isinstance(normal_entry, Mapping)
            or normal_entry.get("outcome") != "passed"
            or normal_entry.get("endpoint") != "api/projects/create"
            or normal_entry.get("provider") != "codex-cli"
            or normal_entry.get("application_session_started") is not True
            # Studio freezes and admits the canonical task graph during V2
            # intake.  The reconciler therefore dispatches the first
            # controller-owned implementation task; a separate generic plan
            # action would be stale workflow behavior.
            or normal_entry.get("first_controller_action") != "implement"
            or not isinstance(restart_proof, Mapping)
            or restart_proof.get("outcome") != "passed"
            or restart_proof.get("zero_duplicate_effects") is not True
            or not isinstance(restart_proof.get("boundaries"), list)
            or any(
                not isinstance(item, str)
                for item in restart_proof["boundaries"]
            )
            or len(restart_proof["boundaries"]) != len(_RESTART_BOUNDARIES)
            or set(restart_proof["boundaries"]) != _RESTART_BOUNDARIES
            or not isinstance(dependency_fallback, Mapping)
            or dependency_fallback.get("outcome")
            not in {"passed", "not_applicable"}
        ):
            raise PythonWasiActivationError(
                "python_activation_case_evidence_invalid", field=case_id or str(index)
            )
        _relative_path(package_path, f"cases[{index}].package_path")
        _digest(case.get("package_sha256"), f"cases[{index}].package_sha256")
        _evidence_item(
            normal_entry.get("evidence"), f"{case_id}.normal_entry"
        )
        _evidence_item(
            restart_proof.get("evidence"), f"{case_id}.restart_proof"
        )
        if dependency_fallback.get("outcome") == "passed":
            if (
                dependency_fallback.get("attempted_external_dependency")
                is not True
                or dependency_fallback.get("dependency_rejected") is not True
                or dependency_fallback.get("selected_strategy")
                != "dependency_free"
                or dependency_fallback.get("no_second_start") is not True
            ):
                raise PythonWasiActivationError(
                    "python_activation_dependency_evidence_invalid",
                    field=case_id,
                )
            _evidence_item(
                dependency_fallback.get("evidence"),
                f"{case_id}.dependency_fallback",
            )
            dependency_fallback_passed = True
        for lifecycle_index, item in enumerate(lifecycle):
            if (
                not isinstance(item, Mapping)
                or item.get("close_outcome") not in {"exited", "already-exited"}
            ):
                raise PythonWasiActivationError(
                    "python_activation_lifecycle_evidence_invalid",
                    field=f"{case_id}:{lifecycle_index}",
                )
            _relative_path(
                item.get("path"),
                f"cases[{index}].helper_lifecycle[{lifecycle_index}].path",
            )
            _digest(
                item.get("sha256"),
                f"cases[{index}].helper_lifecycle[{lifecycle_index}].sha256",
            )
        evidence = repair.get("evidence")
        required = {
            "application_recovery",
            "provider_launch",
            "provider_result",
            "independent_verification",
        }
        if not isinstance(evidence, Mapping) or not required <= set(evidence):
            raise PythonWasiActivationError(
                "python_activation_relay_evidence_invalid", field=case_id
            )
        for name in required:
            item = evidence[name]
            if not isinstance(item, Mapping):
                raise PythonWasiActivationError(
                    "python_activation_relay_evidence_invalid", field=case_id
                )
            _relative_path(item.get("path"), f"{case_id}.{name}.path")
            _digest(item.get("sha256"), f"{case_id}.{name}.sha256")
        case_ids.append(case_id)
        families.add(family)
    if len(set(case_ids)) != 3 or families != _FAMILIES:
        raise PythonWasiActivationError("python_activation_case_coverage_invalid")
    if not dependency_fallback_passed:
        raise PythonWasiActivationError(
            "python_activation_dependency_evidence_invalid"
        )
    return PythonWasiActivationReceipt(
        receipt_sha256=_file_sha256(selected),
        capability_manifest_sha256=capability,
        runtime_bundle_sha256=runtime,
        case_ids=tuple(case_ids),
    )


def activated_execution_gate(
    receipt: PythonWasiActivationReceipt,
) -> dict[str, object]:
    if not isinstance(receipt, PythonWasiActivationReceipt):
        raise PythonWasiActivationError("python_activation_receipt_required")
    return {
        "schema_version": 1,
        "status": "go",
        "v2_python_execution": "enabled",
        "helper_composed": True,
        "blockers": [],
        "activation_receipt": ACTIVATION_RECEIPT_NAME,
        "activation_receipt_sha256": receipt.receipt_sha256,
        "capability_manifest_sha256": receipt.capability_manifest_sha256,
        "qualified_runtime_bundle_sha256": receipt.runtime_bundle_sha256,
    }


def validate_python_wasi_execution_gate(
    gate_path: Path,
    *,
    activation_receipt_path: Path | None,
    capability_manifest_sha256: str,
    qualification_mode: bool,
) -> tuple[str, str]:
    try:
        value = json.loads(Path(gate_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PythonWasiActivationError("python_execution_gate_invalid") from exc
    if not isinstance(value, Mapping) or value.get("schema_version") != 1:
        raise PythonWasiActivationError("python_execution_gate_invalid")
    status = str(value.get("status") or "")
    execution = str(value.get("v2_python_execution") or "")
    if qualification_mode:
        if status != "no-go" or execution != "disabled":
            raise PythonWasiActivationError("python_qualification_gate_invalid")
        return status, execution
    expected_manifest = _digest(
        capability_manifest_sha256, "capability_manifest_sha256"
    )
    if status == "developer":
        from .python_developer_runtime import validate_developer_execution_gate
        try:
            return validate_developer_execution_gate(gate_path, expected_manifest)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise PythonWasiActivationError("python_developer_gate_invalid") from exc
    if activation_receipt_path is None:
        raise PythonWasiActivationError("python_activation_receipt_missing")
    receipt = validate_python_wasi_activation_receipt(activation_receipt_path)
    expected = activated_execution_gate(receipt)
    if dict(value) != expected:
        raise PythonWasiActivationError("python_execution_gate_activation_mismatch")
    if receipt.capability_manifest_sha256 != expected_manifest:
        raise PythonWasiActivationError("python_activation_manifest_mismatch")
    return status, execution


__all__ = [
    "ACTIVATION_RECEIPT_NAME",
    "PythonWasiActivationError",
    "PythonWasiActivationReceipt",
    "activated_execution_gate",
    "signature_independent_executable_sha256",
    "validate_python_wasi_activation_receipt",
    "validate_python_wasi_execution_gate",
]
