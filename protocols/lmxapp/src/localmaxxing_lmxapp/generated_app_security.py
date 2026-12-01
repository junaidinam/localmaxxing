"""Fail-closed security validation for generated ``.lmxapp`` containers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import unicodedata
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from .generated_app_profiles import (
    GeneratedAppLaunchPlan,
    PythonHandlerWebRuntimePlan,
    PythonStdlibWebRuntimePlan,
    GeneratedAppProfileError,
    parse_generated_app_launch_plan,
)
from .generated_app_roles import (
    CONTROLLER_ENVELOPE_PATH,
    GeneratedAppControllerEnvelope,
    GeneratedAppRoleError,
    parse_controller_envelope,
)
from .generated_app_signing import (
    GENERATED_APP_PUBLISHER_ENVELOPE_PATH,
    GeneratedAppPublisherEnvelope,
    GeneratedAppSigningError,
    parse_generated_app_publisher_envelope,
    render_generated_app_publisher_envelope,
)


MAX_ARCHIVE_BYTES = 270 * 1024 * 1024
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_MEMBER_COUNT = 10_000
MAX_MEMBER_PATH_BYTES = 512
MAX_COMPRESSION_RATIO = 100
MAX_JSON_MEMBER_BYTES = 1 * 1024 * 1024

GENERATED_APP_V1_CLASSIFICATION = "generated-app-v1"
GENERATED_APP_V2_CLASSIFICATION = "generated-app-v2"
GENERATED_APP_V3_CLASSIFICATION = "generated-app-v3"

_EXPECTED_COMMENT = b"LocalMaxxing generated app v1"
_EXPECTED_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_EXPECTED_MODE = 0o100644
_ALLOWED_FLAG_BITS = 0x800
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_NAMES = {
    ".env",
    ".git",
    ".github-token",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".ssh",
    ".aws",
    "authorized_keys",
    "credentials",
    "credentials.json",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
}
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_FORBIDDEN_V2_RUNTIME_PARTS = {
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "node_modules",
    "pip-cache",
    "site-packages",
    "venv",
}
_FORBIDDEN_V2_RUNTIME_SUFFIXES = {
    ".a",
    ".db",
    ".dll",
    ".dylib",
    ".egg",
    ".exe",
    ".lib",
    ".node",
    ".o",
    ".obj",
    ".pyd",
    ".pyc",
    ".pyo",
    ".so",
    ".sqlite",
    ".sqlite3",
    ".whl",
}
_FORBIDDEN_V2_NATIVE_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
)
_V2_INTERPRETER_NAME = re.compile(r"^(?:pypy|python)(?:[0-9]+(?:\.[0-9]+)*)?(?:\.exe)?$")
_SECRET_PATTERNS = (
    ("private_key", re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("openai_token", re.compile(rb"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_token", re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(rb"\bgh[opusr]_[A-Za-z0-9]{30,}\b")),
    ("aws_access_key", re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("home_directory", re.compile(rb"(?:/Users/[^/\s]+/|/home/[^/\s]+/|[A-Za-z]:\\Users\\[^\\\s]+\\)")),
    (
        "assigned_secret",
        re.compile(
            rb"(?im)^\s*[A-Z0-9_]*(?:API_KEY|TOKEN|PASSWORD|SECRET)\s*=\s*"
            rb"[\"']?(?!example\b|placeholder\b|changeme\b|your[_-])[^\s\"']{8,}"
        ),
    ),
)
_CONTROLLER_CHANNEL_PATTERNS = (
    (
        "desktop_control_token",
        re.compile(
            rb"(?i)(?:X-LocalMaxxing-Desktop-Token|LOCALMAXXING_DESKTOP_CONTROL_TOKEN)"
        ),
    ),
    (
        "controller_api",
        re.compile(
            rb"(?i)/api/(?:autopilot(?:-[a-z0-9-]+)?|local-(?:run|resume|pause|stop)"
            rb"|generated-app-build|open-project|projects/create)(?:[/?#\"'\s]|$)"
        ),
    ),
    (
        "native_script_bridge",
        re.compile(
            rb"(?i)(?:window\.webkit\.messageHandlers\.(?:localmaxxing|controller)"
            rb"|chrome\.webview\.(?:hostObjects|postMessage))"
        ),
    ),
    (
        "reserved_native_chrome",
        re.compile(
            rb"(?i)(?:data-localmaxxing-control|localmaxxing://control"
            rb"|id=[\"']localmaxxing-native-chrome[\"'])"
        ),
    ),
)


class GeneratedAppSecurityError(ValueError):
    """A stable package-security rejection."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppSecurityReport:
    artifact_sha256: str
    artifact_size_bytes: int
    member_count: int
    expanded_size_bytes: int
    manifest_sha256: str
    source_manifest_sha256: str
    artifact_index_sha256: str
    app_id: str
    name: str
    version: str
    runtime_profile: str
    package_classification: str
    artifact_role: str
    readiness: str
    product_ready: bool
    legacy_role: bool
    entry_path: str
    acceptance_workflows: tuple[str, ...]
    member_paths: tuple[str, ...]
    package_identity_sha256: str | None
    publisher_identity_sha256: str | None
    signature_algorithm: str | None
    signature_verification: str | None
    python_capability_manifest_sha256: str | None
    python_capability_build_receipt_sha256: str | None
    capability_manifest_sha256: str | None = None

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "artifact_sha256": self.artifact_sha256,
            "artifact_size_bytes": self.artifact_size_bytes,
            "member_count": self.member_count,
            "expanded_size_bytes": self.expanded_size_bytes,
            "manifest_sha256": self.manifest_sha256,
            "source_manifest_sha256": self.source_manifest_sha256,
            "artifact_index_sha256": self.artifact_index_sha256,
            "app_id": self.app_id,
            "name": self.name,
            "version": self.version,
            "runtime_profile": self.runtime_profile,
            "artifact_role": self.artifact_role,
            "readiness": self.readiness,
            "product_ready": self.product_ready,
            "legacy_role": self.legacy_role,
            "entry_path": self.entry_path,
            "acceptance_workflows": list(self.acceptance_workflows),
            "member_paths": list(self.member_paths),
        }
        if self.package_classification in {GENERATED_APP_V2_CLASSIFICATION, GENERATED_APP_V3_CLASSIFICATION}:
            payload.update(
                {
                    "package_classification": self.package_classification,
                    "package_identity_sha256": self.package_identity_sha256,
                    "publisher_identity_sha256": self.publisher_identity_sha256,
                    "signature_algorithm": self.signature_algorithm,
                    "signature_verification": self.signature_verification,
                    "python_capability_manifest_sha256": (
                        self.python_capability_manifest_sha256
                    ),
                    "python_capability_build_receipt_sha256": (
                        self.python_capability_build_receipt_sha256
                    ),
                }
            )
            if self.package_classification == GENERATED_APP_V3_CLASSIFICATION:
                payload.pop("python_capability_manifest_sha256")
                payload.pop("python_capability_build_receipt_sha256")
                payload["capability_manifest_sha256"] = self.capability_manifest_sha256
        return payload


@dataclass(frozen=True)
class ScannedGeneratedAppArchive:
    """One canonical artifact path and the exact bytes accepted by the scanner."""

    canonical_artifact_path: Path
    archive_bytes: bytes
    report: GeneratedAppSecurityReport
    device: int
    inode: int
    size_bytes: int
    modified_ns: int


def scan_generated_app_archive(path: Path) -> GeneratedAppSecurityReport:
    """Read one regular, non-symlink artifact and validate its exact bytes."""

    return load_scanned_generated_app_archive(path).report


def load_scanned_generated_app_archive(path: Path) -> ScannedGeneratedAppArchive:
    """Read and scan once so later phases cannot reopen a swapped artifact."""

    artifact = Path(path).expanduser()
    try:
        metadata = artifact.lstat()
    except OSError as exc:
        raise GeneratedAppSecurityError("artifact_unreadable", field="artifact") from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppSecurityError("artifact_symlink_rejected", field="artifact")
    if not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppSecurityError("artifact_regular_file_required", field="artifact")
    if metadata.st_size > MAX_ARCHIVE_BYTES:
        raise GeneratedAppSecurityError("archive_size_exceeded", field="artifact")
    canonical = Path(os.path.abspath(artifact))
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        # Windows defaults to text mode without O_BINARY; newline translation
        # changes zip length and false-triggers artifact_changed_during_scan,
        # which Runtime surfaces as activation_core_rejected.
        | getattr(os, "O_BINARY", 0)
    )
    try:
        descriptor = os.open(artifact, flags)
    except OSError as exc:
        raise GeneratedAppSecurityError("artifact_unreadable", field="artifact") from exc
    try:
        before = os.fstat(descriptor)
        if _identity(metadata) != _identity(before):
            raise GeneratedAppSecurityError(
                "artifact_changed_during_scan", field="artifact"
            )
        if not stat.S_ISREG(before.st_mode):
            raise GeneratedAppSecurityError(
                "artifact_regular_file_required", field="artifact"
            )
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
            raise GeneratedAppSecurityError("archive_size_exceeded", field="artifact")
        if _identity(before) != _identity(after) or len(data) != before.st_size:
            raise GeneratedAppSecurityError("artifact_changed_during_scan", field="artifact")
    finally:
        os.close(descriptor)
    report = scan_generated_app_archive_bytes(data)
    return ScannedGeneratedAppArchive(
        canonical_artifact_path=canonical,
        archive_bytes=data,
        report=report,
        device=int(before.st_dev),
        inode=int(before.st_ino),
        size_bytes=int(before.st_size),
        modified_ns=int(before.st_mtime_ns),
    )


def scan_generated_app_archive_bytes(data: bytes) -> GeneratedAppSecurityReport:
    """Validate structure, digests, capability contract, and secret indicators."""

    if type(data) is not bytes or not data:
        raise GeneratedAppSecurityError("artifact_bytes_required", field="artifact")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise GeneratedAppSecurityError("archive_size_exceeded", field="artifact")
    _validate_end_record(data)
    try:
        with ZipFile(BytesIO(data), mode="r") as archive:
            infos = archive.infolist()
            expanded = _validate_headers(archive, infos)
            _validate_canonical_zip_byte_coverage(data, infos)
            members = _read_members(archive, infos)
    except GeneratedAppSecurityError:
        raise
    except (BadZipFile, EOFError, OSError, RuntimeError, ValueError) as exc:
        raise GeneratedAppSecurityError(
            "invalid_zip_container", field=type(exc).__name__
        ) from None

    plan, manifest_sha256 = _validate_manifest(members)
    classification = _classification_for_plan(plan)
    envelope = _validate_controller_envelope(members, plan)
    publisher_envelope = _validate_v2_publisher_envelope(
        members,
        plan,
        manifest_sha256,
        envelope,
    )
    index_sha256 = _validate_artifact_index(members)
    capability_receipt_sha256 = _validate_provenance(
        members,
        plan,
        manifest_sha256,
        envelope,
        publisher_envelope,
    )
    if classification in {GENERATED_APP_V2_CLASSIFICATION, GENERATED_APP_V3_CLASSIFICATION}:
        _scan_for_forbidden_v2_runtime_artifacts(members)
    _validate_profile_member_scope(members, plan)
    _scan_for_secrets(members)
    _scan_for_controller_channels(members)
    return GeneratedAppSecurityReport(
        artifact_sha256=hashlib.sha256(data).hexdigest(),
        artifact_size_bytes=len(data),
        member_count=len(members),
        expanded_size_bytes=expanded,
        manifest_sha256=manifest_sha256,
        source_manifest_sha256=plan.source_manifest_sha256,
        artifact_index_sha256=index_sha256,
        app_id=plan.app_id,
        name=plan.name,
        version=plan.version,
        runtime_profile=plan.runtime_profile,
        package_classification=classification,
        artifact_role=envelope.artifact_role.value,
        readiness=envelope.readiness,
        # Product readiness is the controller's artifact role, not a claim that
        # the portable scanner performed platform cryptography. V2 execution
        # still requires the native Runtime to verify the Ed25519 envelope,
        # publisher adoption, capability receipt, and release gate.
        product_ready=envelope.product_ready,
        legacy_role=envelope.legacy_role,
        entry_path=plan.runtime.entry_path,
        acceptance_workflows=plan.acceptance_workflows,
        member_paths=tuple(sorted(members)),
        package_identity_sha256=(
            publisher_envelope.package_identity.digest()
            if publisher_envelope is not None
            else None
        ),
        publisher_identity_sha256=(
            publisher_envelope.signing_request.publisher_identity_sha256
            if publisher_envelope is not None
            else None
        ),
        signature_algorithm=(
            publisher_envelope.signing_request.algorithm
            if publisher_envelope is not None
            else None
        ),
        signature_verification=(
            publisher_envelope.verification_status
            if publisher_envelope is not None
            else None
        ),
        python_capability_manifest_sha256=(
            plan.runtime.python_capability_manifest_sha256
            if isinstance(plan.runtime, PythonHandlerWebRuntimePlan)
            else None
        ),
        python_capability_build_receipt_sha256=capability_receipt_sha256,
        capability_manifest_sha256=(plan.runtime.capability_manifest_sha256
            if plan.runtime_profile == "static-records-web-v1" else None),
    )


def _validate_headers(archive: ZipFile, infos: list[ZipInfo]) -> int:
    if not infos:
        raise GeneratedAppSecurityError("empty_archive", field="artifact")
    if len(infos) > MAX_MEMBER_COUNT:
        raise GeneratedAppSecurityError("member_count_exceeded", field="artifact")
    if archive.comment != _EXPECTED_COMMENT:
        raise GeneratedAppSecurityError("unexpected_archive_comment", field="artifact")
    paths = [info.filename for info in infos]
    if infos[0].header_offset != 0:
        raise GeneratedAppSecurityError("archive_prefix_rejected", field="artifact")

    seen: set[str] = set()
    expanded = 0
    for info in infos:
        path = _validate_member_path(info.filename)
        portable = unicodedata.normalize("NFC", path).casefold()
        if portable in seen:
            raise GeneratedAppSecurityError("duplicate_normalized_member", field=path)
        seen.add(portable)
        if info.date_time != _EXPECTED_TIMESTAMP:
            raise GeneratedAppSecurityError("non_deterministic_timestamp", field=path)
        if info.compress_type != ZIP_STORED:
            if info.file_size > max(1, info.compress_size) * MAX_COMPRESSION_RATIO:
                raise GeneratedAppSecurityError("compression_ratio_exceeded", field=path)
            raise GeneratedAppSecurityError("unsupported_compression", field=path)
        if info.flag_bits & ~_ALLOWED_FLAG_BITS or info.flag_bits & 0x1:
            raise GeneratedAppSecurityError("unsupported_zip_flags", field=path)
        if info.create_system != 3:
            raise GeneratedAppSecurityError("unix_metadata_required", field=path)
        if info.extra:
            raise GeneratedAppSecurityError("zip_extra_fields_rejected", field=path)
        if info.is_dir() or stat.S_IFMT(info.external_attr >> 16) != stat.S_IFREG:
            raise GeneratedAppSecurityError("regular_member_required", field=path)
        if info.external_attr >> 16 != _EXPECTED_MODE:
            raise GeneratedAppSecurityError("unexpected_member_mode", field=path)
        if info.file_size > MAX_MEMBER_BYTES:
            raise GeneratedAppSecurityError("member_size_exceeded", field=path)
        expanded += info.file_size
        if expanded > MAX_EXPANDED_BYTES:
            raise GeneratedAppSecurityError("expanded_size_exceeded", field=path)
    if paths != sorted(paths):
        raise GeneratedAppSecurityError("members_not_sorted", field="artifact")
    return expanded


def _validate_member_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise GeneratedAppSecurityError("unsafe_member_path", field="member")
    if len(value.encode("utf-8")) > MAX_MEMBER_PATH_BYTES:
        raise GeneratedAppSecurityError("member_path_too_long", field="member")
    if "\\" in value or value.startswith("/") or _WINDOWS_DRIVE.match(value):
        raise GeneratedAppSecurityError("unsafe_member_path", field=value)
    raw_parts = value.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise GeneratedAppSecurityError("unsafe_member_path", field=value)
    if unicodedata.normalize("NFC", value) != value:
        raise GeneratedAppSecurityError("non_normalized_member_path", field=value)
    path = PurePosixPath(value)
    if path.is_absolute() or any(part == ".." for part in path.parts):
        raise GeneratedAppSecurityError("unsafe_member_path", field=value)
    return value


def _read_members(archive: ZipFile, infos: list[ZipInfo]) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    for info in infos:
        try:
            data = archive.read(info)
        except (BadZipFile, EOFError, OSError, RuntimeError) as exc:
            raise GeneratedAppSecurityError("member_read_failed", field=info.filename) from exc
        if len(data) != info.file_size:
            raise GeneratedAppSecurityError("member_size_mismatch", field=info.filename)
        members[info.filename] = data
    return members


def _validate_canonical_zip_byte_coverage(
    data: bytes,
    infos: list[ZipInfo],
) -> None:
    """Prove every archive byte belongs to one declared canonical ZIP record."""

    end_offset = data.rfind(b"PK\x05\x06")
    if end_offset < 0 or end_offset + 22 > len(data):
        raise GeneratedAppSecurityError(
            "non_canonical_zip_layout", field="end_record"
        )
    disk_number = int.from_bytes(data[end_offset + 4 : end_offset + 6], "little")
    central_disk = int.from_bytes(data[end_offset + 6 : end_offset + 8], "little")
    disk_entries = int.from_bytes(data[end_offset + 8 : end_offset + 10], "little")
    total_entries = int.from_bytes(data[end_offset + 10 : end_offset + 12], "little")
    central_size = int.from_bytes(data[end_offset + 12 : end_offset + 16], "little")
    central_offset = int.from_bytes(data[end_offset + 16 : end_offset + 20], "little")
    if (
        disk_number != 0
        or central_disk != 0
        or disk_entries != len(infos)
        or total_entries != len(infos)
        or central_offset + central_size != end_offset
    ):
        raise GeneratedAppSecurityError(
            "non_canonical_zip_layout", field="central_directory"
        )

    expected_local_offset = 0
    for info in infos:
        offset = info.header_offset
        if offset != expected_local_offset or data[offset : offset + 4] != b"PK\x03\x04":
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        if offset + 30 > len(data):
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        flags = int.from_bytes(data[offset + 6 : offset + 8], "little")
        compression = int.from_bytes(data[offset + 8 : offset + 10], "little")
        crc = int.from_bytes(data[offset + 14 : offset + 18], "little")
        compressed_size = int.from_bytes(data[offset + 18 : offset + 22], "little")
        expanded_size = int.from_bytes(data[offset + 22 : offset + 26], "little")
        name_size = int.from_bytes(data[offset + 26 : offset + 28], "little")
        extra_size = int.from_bytes(data[offset + 28 : offset + 30], "little")
        name_start = offset + 30
        name_end = name_start + name_size
        data_end = name_end + extra_size + compressed_size
        if data_end > central_offset:
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        encoding = "utf-8" if flags & 0x800 else "cp437"
        try:
            local_name = data[name_start:name_end].decode(encoding)
        except UnicodeDecodeError as exc:
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            ) from exc
        if (
            flags != info.flag_bits
            or compression != info.compress_type
            or crc != info.CRC
            or compressed_size != info.compress_size
            or expanded_size != info.file_size
            or extra_size != 0
            or local_name != info.filename
        ):
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        expected_local_offset = data_end
    if expected_local_offset != central_offset:
        raise GeneratedAppSecurityError(
            "non_canonical_zip_layout", field="local_records"
        )

    cursor = central_offset
    for info in infos:
        if cursor + 46 > end_offset or data[cursor : cursor + 4] != b"PK\x01\x02":
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        flags = int.from_bytes(data[cursor + 8 : cursor + 10], "little")
        name_size = int.from_bytes(data[cursor + 28 : cursor + 30], "little")
        extra_size = int.from_bytes(data[cursor + 30 : cursor + 32], "little")
        comment_size = int.from_bytes(data[cursor + 32 : cursor + 34], "little")
        local_offset = int.from_bytes(data[cursor + 42 : cursor + 46], "little")
        name_start = cursor + 46
        name_end = name_start + name_size
        record_end = name_end + extra_size + comment_size
        if record_end > end_offset:
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        encoding = "utf-8" if flags & 0x800 else "cp437"
        try:
            central_name = data[name_start:name_end].decode(encoding)
        except UnicodeDecodeError as exc:
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            ) from exc
        if (
            flags != info.flag_bits
            or local_offset != info.header_offset
            or extra_size != 0
            or comment_size != 0
            or central_name != info.filename
        ):
            raise GeneratedAppSecurityError(
                "non_canonical_zip_layout", field=info.filename
            )
        cursor = record_end
    if cursor != end_offset:
        raise GeneratedAppSecurityError(
            "non_canonical_zip_layout", field="central_directory"
        )


def _validate_manifest(members: dict[str, bytes]) -> tuple[GeneratedAppLaunchPlan, str]:
    manifest = _required_member(members, "manifest.json")
    digest_file = _required_member(members, "manifest.sha256")
    manifest_sha256 = hashlib.sha256(manifest).hexdigest()
    if digest_file != f"{manifest_sha256}\n".encode("ascii"):
        raise GeneratedAppSecurityError("manifest_digest_mismatch", field="manifest.sha256")
    payload = _load_json(manifest, "manifest.json")
    try:
        plan = parse_generated_app_launch_plan(payload)
    except GeneratedAppProfileError as exc:
        raise GeneratedAppSecurityError("invalid_package_manifest", field=exc.field) from None
    return plan, manifest_sha256


def _classification_for_plan(plan: GeneratedAppLaunchPlan) -> str:
    """Classify generated applications from the closed parsed launch plan."""

    if plan.runtime_profile == "static-records-web-v1":
        return GENERATED_APP_V3_CLASSIFICATION
    if isinstance(plan.runtime, PythonHandlerWebRuntimePlan):
        return GENERATED_APP_V2_CLASSIFICATION
    return GENERATED_APP_V1_CLASSIFICATION


def _validate_controller_envelope(
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
) -> GeneratedAppControllerEnvelope:
    raw = members.get(CONTROLLER_ENVELOPE_PATH)
    try:
        value = (
            None
            if raw is None
            else _load_json(raw, CONTROLLER_ENVELOPE_PATH)
        )
        envelope = parse_controller_envelope(
            value,
            legacy_project_id=plan.app_id,
        )
    except GeneratedAppRoleError as exc:
        raise GeneratedAppSecurityError(
            "invalid_controller_envelope",
            field=exc.field or CONTROLLER_ENVELOPE_PATH,
        ) from None
    if envelope.project_id != plan.app_id:
        raise GeneratedAppSecurityError(
            "controller_envelope_project_mismatch",
            field="project_id",
        )
    return envelope


def _validate_v2_publisher_envelope(
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
    manifest_sha256: str,
    controller: GeneratedAppControllerEnvelope,
) -> GeneratedAppPublisherEnvelope | None:
    from .static_records_contract import StaticRecordsRuntimePlan
    static = isinstance(plan.runtime, StaticRecordsRuntimePlan)
    if not isinstance(plan.runtime, (PythonHandlerWebRuntimePlan, StaticRecordsRuntimePlan)):
        return None
    raw = _required_member(members, GENERATED_APP_PUBLISHER_ENVELOPE_PATH)
    try:
        value = _load_json(raw, GENERATED_APP_PUBLISHER_ENVELOPE_PATH)
        envelope = parse_generated_app_publisher_envelope(value)
    except GeneratedAppSigningError as exc:
        raise GeneratedAppSecurityError(
            "invalid_publisher_envelope",
            field=(
                f"{GENERATED_APP_PUBLISHER_ENVELOPE_PATH}:{exc.field}"
                if exc.field
                else GENERATED_APP_PUBLISHER_ENVELOPE_PATH
            ),
        ) from None
    if raw != render_generated_app_publisher_envelope(envelope):
        raise GeneratedAppSecurityError(
            "publisher_envelope_not_canonical",
            field=GENERATED_APP_PUBLISHER_ENVELOPE_PATH,
        )

    identity = envelope.package_identity
    expected_content = tuple(
        (path, hashlib.sha256(data).hexdigest(), len(data))
        for path, data in sorted(members.items())
        if path.startswith("content/")
    )
    actual_content = tuple(
        (item.path, item.sha256, item.size_bytes)
        for item in identity.content_members
    )
    bindings = (
        (
            identity.launch_manifest_sha256 == manifest_sha256,
            "package_identity.launch_manifest_sha256",
        ),
        (
            identity.runtime_profile == plan.runtime_profile,
            "package_identity.runtime_profile",
        ),
        (
            identity.artifact_role == controller.artifact_role.value,
            "package_identity.artifact_role",
        ),
        (
            identity.readiness == controller.readiness,
            "package_identity.readiness",
        ),
        (
            (identity.schema_version == 2 and identity.capability_manifest_sha256 == plan.runtime.capability_manifest_sha256)
            if static else (identity.schema_version == 1 and identity.python_capability_manifest_sha256 == plan.runtime.python_capability_manifest_sha256),
            "package_identity.capability_manifest_sha256" if static else "package_identity.python_capability_manifest_sha256",
        ),
        (
            actual_content == expected_content,
            "package_identity.content_members",
        ),
        (
            envelope.signing_request.publisher_identity_sha256
            == plan.runtime.publisher_identity_sha256,
            "signing_request.publisher_identity_sha256",
        ),
        (
            envelope.signing_result.publisher_identity_sha256
            == plan.runtime.publisher_identity_sha256,
            "signing_result.publisher_identity_sha256",
        ),
        (
            envelope.signing_request.algorithm == plan.runtime.signature_algorithm,
            "signing_request.algorithm",
        ),
        (
            envelope.signing_result.algorithm == plan.runtime.signature_algorithm,
            "signing_result.algorithm",
        ),
    )
    for matches, field in bindings:
        if not matches:
            raise GeneratedAppSecurityError(
                "publisher_envelope_binding_mismatch",
                field=field,
            )
    if controller.legacy_role:
        raise GeneratedAppSecurityError(
            "v2_legacy_role_forbidden",
            field=CONTROLLER_ENVELOPE_PATH,
        )
    return envelope


def _validate_artifact_index(members: dict[str, bytes]) -> str:
    path = "release/artifact-index.json"
    raw = _required_member(members, path)
    value = _load_json(raw, path)
    if not isinstance(value, dict) or set(value) != {"container_version", "index_scope", "members"}:
        raise GeneratedAppSecurityError("invalid_artifact_index", field=path)
    if value.get("container_version") != 1 or value.get("index_scope") != "all_members_except_self":
        raise GeneratedAppSecurityError("invalid_artifact_index", field=path)
    records = value.get("members")
    if not isinstance(records, list):
        raise GeneratedAppSecurityError("invalid_artifact_index", field=path)
    expected_paths = sorted(set(members) - {path})
    record_paths: list[str] = []
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size_bytes"}:
            raise GeneratedAppSecurityError("invalid_artifact_index_record", field=path)
        member_path = record.get("path")
        digest = record.get("sha256")
        size = record.get("size_bytes")
        if not isinstance(member_path, str) or member_path not in members or member_path == path:
            raise GeneratedAppSecurityError("invalid_artifact_index_record", field=path)
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise GeneratedAppSecurityError("invalid_artifact_index_record", field=member_path)
        if type(size) is not int or size < 0:
            raise GeneratedAppSecurityError("invalid_artifact_index_record", field=member_path)
        data = members[member_path]
        if digest != hashlib.sha256(data).hexdigest() or size != len(data):
            raise GeneratedAppSecurityError("artifact_index_digest_mismatch", field=member_path)
        record_paths.append(member_path)
    if record_paths != expected_paths:
        raise GeneratedAppSecurityError("artifact_index_coverage_mismatch", field=path)
    return hashlib.sha256(raw).hexdigest()


def _validate_provenance(
    members: dict[str, bytes],
    plan: GeneratedAppLaunchPlan,
    manifest_sha256: str,
    envelope: GeneratedAppControllerEnvelope,
    publisher_envelope: GeneratedAppPublisherEnvelope | None,
) -> str | None:
    path = "release/build-provenance.json"
    value = _load_json(_required_member(members, path), path)
    fields = {
        "builder_version",
        "container_version",
        "content_bytes",
        "content_files",
        "launch_plan_sha256",
        "runtime_profile",
        "source_manifest_sha256",
    }
    if CONTROLLER_ENVELOPE_PATH in members:
        fields.update({"artifact_role", "readiness"})
    if publisher_envelope is not None:
        fields.update(
            {
                "package_identity_sha256",
                "publisher_identity_sha256",
                "signature_algorithm",
                "signature_verification",
                "capability_manifest_sha256" if plan.runtime_profile == "static-records-web-v1" else "python_capability_build_receipt_sha256",
            }
        )
    if not isinstance(value, dict) or set(value) != fields:
        raise GeneratedAppSecurityError("invalid_build_provenance", field=path)
    content = [data for member, data in members.items() if member.startswith("content/")]
    expected = {
        "builder_version": 1,
        "container_version": 1,
        "content_bytes": sum(map(len, content)),
        "content_files": len(content),
        "launch_plan_sha256": manifest_sha256,
        "runtime_profile": plan.runtime_profile,
        "source_manifest_sha256": plan.source_manifest_sha256,
    }
    if CONTROLLER_ENVELOPE_PATH in members:
        expected.update(
            {
                "artifact_role": envelope.artifact_role.value,
                "readiness": envelope.readiness,
            }
        )
    receipt_sha256: str | None = None
    from .static_records_contract import StaticRecordsRuntimePlan
    static = isinstance(plan.runtime, StaticRecordsRuntimePlan)
    if publisher_envelope is not None:
        receipt_field = "capability_manifest_sha256" if static else "python_capability_build_receipt_sha256"
        receipt = value.get(receipt_field)
        if not isinstance(receipt, str) or not _SHA256.fullmatch(receipt):
            raise GeneratedAppSecurityError(
                "invalid_build_provenance",
                field="python_capability_build_receipt_sha256",
            )
        receipt_sha256 = None if static else receipt
        if (
            receipt
            != (publisher_envelope.package_identity.capability_manifest_sha256 if static else publisher_envelope.package_identity.python_capability_build_receipt_sha256)
        ):
            raise GeneratedAppSecurityError(
                "python_capability_build_receipt_mismatch",
                field="python_capability_build_receipt_sha256",
            )
        expected.update(
            {
                "package_identity_sha256": (
                    publisher_envelope.package_identity.digest()
                ),
                "publisher_identity_sha256": (
                    publisher_envelope.signing_request.publisher_identity_sha256
                ),
                "signature_algorithm": (
                    publisher_envelope.signing_request.algorithm
                ),
                "signature_verification": "native-required",
                receipt_field: receipt,
            }
        )
    if value != expected:
        raise GeneratedAppSecurityError("build_provenance_mismatch", field=path)
    return receipt_sha256


def _validate_profile_member_scope(
    members: dict[str, bytes], plan: GeneratedAppLaunchPlan
) -> None:
    from .static_records_contract import StaticRecordsRuntimePlan
    if isinstance(plan.runtime, (PythonHandlerWebRuntimePlan, StaticRecordsRuntimePlan)):
        _validate_v2_member_closure(members, plan)
        if isinstance(plan.runtime, StaticRecordsRuntimePlan):
            from .static_records_migrations import decode_migration, validate_migration_chain, RecordsMigrationError
            try:
                migrations = [decode_migration(members[f"content/{path}"]) for path in plan.data_migrations]
                validate_migration_chain(migrations, plan.data_schema_version)
            except RecordsMigrationError as exc:
                raise GeneratedAppSecurityError(exc.reason, field="data_migrations") from exc
        return
    fixed = {
        "manifest.json",
        "manifest.sha256",
        CONTROLLER_ENVELOPE_PATH,
        "release/artifact-index.json",
        "release/build-provenance.json",
    }
    content_prefix = f"content/{plan.runtime.content_root}/"
    backend_entry = (
        f"content/{plan.runtime.backend_entry_path}"
        if isinstance(plan.runtime, PythonStdlibWebRuntimePlan)
        else None
    )
    backend_sources = (
        {f"content/{path}" for path in plan.runtime.backend_source_paths}
        if isinstance(plan.runtime, PythonStdlibWebRuntimePlan)
        else set()
    )
    migration_entries = {f"content/{path}" for path in plan.data_migrations}
    for path in members:
        if (
            path not in fixed
            and not path.startswith(content_prefix)
            and path != backend_entry
            and path not in backend_sources
            and path not in migration_entries
        ):
            raise GeneratedAppSecurityError("member_outside_profile_scope", field=path)
    entry = f"content/{plan.runtime.entry_path}"
    if entry not in members:
        raise GeneratedAppSecurityError("package_entry_missing", field=entry)
    if backend_entry is not None and backend_entry not in members:
        raise GeneratedAppSecurityError(
            "package_backend_entry_missing", field=backend_entry
        )
    for backend_source in sorted(backend_sources):
        if backend_source not in members:
            raise GeneratedAppSecurityError(
                "package_backend_source_missing", field=backend_source
            )
    for migration_entry in sorted(migration_entries):
        if migration_entry not in members:
            raise GeneratedAppSecurityError(
                "package_migration_missing", field=migration_entry
            )


def _validate_v2_member_closure(
    members: dict[str, bytes], plan: GeneratedAppLaunchPlan
) -> None:
    runtime = plan.runtime
    from .static_records_contract import StaticRecordsRuntimePlan
    assert isinstance(runtime, (PythonHandlerWebRuntimePlan, StaticRecordsRuntimePlan))
    frontend_assets = getattr(runtime, "frontend_asset_paths", None)
    if not isinstance(frontend_assets, tuple) or not frontend_assets:
        raise GeneratedAppSecurityError(
            "v2_frontend_asset_paths_required",
            field="runtime.frontend_asset_paths",
        )
    frontend_root = PurePosixPath(runtime.content_root)
    if not frontend_root.parts or frontend_root.parts[0] != "content":
        raise GeneratedAppSecurityError(
            "v2_frontend_root_invalid",
            field="runtime.content_root",
        )
    frontend_paths = (runtime.entry_path, *frontend_assets)
    if any(
        not PurePosixPath(path).is_relative_to(frontend_root)
        for path in frontend_paths
    ):
        raise GeneratedAppSecurityError(
            "v2_frontend_asset_outside_root",
            field="runtime.frontend_asset_paths",
        )
    bridge_client = members.get(runtime.bridge_client_path)
    if bridge_client is None:
        raise GeneratedAppSecurityError(
            "v2_bridge_client_missing", field=runtime.bridge_client_path
        )
    if hashlib.sha256(bridge_client).hexdigest() != runtime.bridge_client_sha256:
        raise GeneratedAppSecurityError(
            "v2_bridge_client_digest_mismatch",
            field=runtime.bridge_client_path,
        )
    handler_paths = () if isinstance(runtime, StaticRecordsRuntimePlan) else (runtime.handler_entry_path, *runtime.handler_source_paths)
    if any(
        len(PurePosixPath(path).parts) < 2
        or PurePosixPath(path).parts[0] != "handler"
        for path in handler_paths
    ):
        raise GeneratedAppSecurityError(
            "v2_handler_root_invalid",
            field="runtime.handler_entry_path",
        )
    if any(
        len(PurePosixPath(path).parts) < 2
        or PurePosixPath(path).parts[0] != "migrations"
        for path in plan.data_migrations
    ):
        raise GeneratedAppSecurityError(
            "v2_migration_root_invalid",
            field="data_migrations",
        )
    declared_content = {
        runtime.entry_path,
        *(f"content/{path}" for path in handler_paths),
        *(f"content/{path}" for path in plan.data_migrations),
        *frontend_assets,
    }
    fixed = {
        "manifest.json",
        "manifest.sha256",
        CONTROLLER_ENVELOPE_PATH,
        GENERATED_APP_PUBLISHER_ENVELOPE_PATH,
        "release/artifact-index.json",
        "release/build-provenance.json",
    }
    expected = fixed | declared_content
    actual = set(members)
    if actual != expected:
        extra = sorted(actual - expected)
        missing = sorted(expected - actual)
        field = extra[0] if extra else missing[0]
        raise GeneratedAppSecurityError(
            "v2_declared_member_closure_mismatch",
            field=field,
        )


def _scan_for_forbidden_v2_runtime_artifacts(members: dict[str, bytes]) -> None:
    for path, data in members.items():
        if not path.startswith("content/"):
            continue
        pure = PurePosixPath(path)
        parts = tuple(part.casefold() for part in pure.parts)
        name = parts[-1]
        suffix = pure.suffix.casefold()
        if any(part in _FORBIDDEN_V2_RUNTIME_PARTS for part in parts):
            raise GeneratedAppSecurityError(
                "forbidden_v2_runtime_artifact",
                field=path,
            )
        if (
            suffix in _FORBIDDEN_V2_RUNTIME_SUFFIXES
            or any(
                part.endswith((".dist-info", ".egg-info")) for part in parts
            )
            or name.endswith(("-journal", "-shm", "-wal"))
            or _V2_INTERPRETER_NAME.fullmatch(name)
            or any(data.startswith(magic) for magic in _FORBIDDEN_V2_NATIVE_MAGICS)
        ):
            raise GeneratedAppSecurityError(
                "forbidden_v2_runtime_artifact",
                field=path,
            )


def _scan_for_secrets(members: dict[str, bytes]) -> None:
    for path, data in members.items():
        if not path.startswith("content/"):
            continue
        for part in PurePosixPath(path).parts:
            lowered = part.casefold()
            if (
                lowered in _FORBIDDEN_NAMES
                or lowered.startswith(".env.")
                or lowered.endswith(_FORBIDDEN_SUFFIXES)
                or lowered in {".bash_history", ".zsh_history", ".python_history"}
            ):
                raise GeneratedAppSecurityError("forbidden_secret_path", field=path)
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(data):
                raise GeneratedAppSecurityError("secret_material_detected", field=f"{path}:{label}")


def _scan_for_controller_channels(members: dict[str, bytes]) -> None:
    """Keep generated bytes unable to request or imitate controller authority."""

    for path, data in members.items():
        if not path.startswith("content/"):
            continue
        filename = PurePosixPath(path).name.casefold()
        if filename.startswith(("localmaxxing-logo.", "localmaxxing-control.")):
            raise GeneratedAppSecurityError(
                "controller_brand_asset_rejected", field=path
            )
        for label, pattern in _CONTROLLER_CHANNEL_PATTERNS:
            if pattern.search(data):
                raise GeneratedAppSecurityError(
                    "controller_channel_detected",
                    field=f"{path}:{label}",
                )


def _load_json(data: bytes, field: str) -> object:
    if len(data) > MAX_JSON_MEMBER_BYTES:
        raise GeneratedAppSecurityError("json_member_too_large", field=field)
    try:
        text = data.decode("utf-8")
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise GeneratedAppSecurityError("invalid_json_member", field=field) from None


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def _required_member(members: dict[str, bytes], path: str) -> bytes:
    try:
        return members[path]
    except KeyError:
        raise GeneratedAppSecurityError("required_member_missing", field=path) from None


def _validate_end_record(data: bytes) -> None:
    offset = data.rfind(b"PK\x05\x06")
    if offset < 0 or offset + 22 > len(data):
        raise GeneratedAppSecurityError("invalid_zip_container", field="end_record")
    comment_size = int.from_bytes(data[offset + 20 : offset + 22], "little")
    if offset + 22 + comment_size != len(data):
        raise GeneratedAppSecurityError("archive_suffix_rejected", field="artifact")


def _identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)


__all__ = [
    "GENERATED_APP_V1_CLASSIFICATION",
    "GENERATED_APP_V2_CLASSIFICATION",
    "GENERATED_APP_V3_CLASSIFICATION",
    "GeneratedAppSecurityError",
    "GeneratedAppSecurityReport",
    "MAX_ARCHIVE_BYTES",
    "MAX_COMPRESSION_RATIO",
    "MAX_EXPANDED_BYTES",
    "MAX_JSON_MEMBER_BYTES",
    "MAX_MEMBER_BYTES",
    "MAX_MEMBER_COUNT",
    "MAX_MEMBER_PATH_BYTES",
    "ScannedGeneratedAppArchive",
    "load_scanned_generated_app_archive",
    "scan_generated_app_archive",
    "scan_generated_app_archive_bytes",
]
