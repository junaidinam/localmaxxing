from __future__ import annotations

"""Closed, digest-addressed preparation contract for the WASI Python proof.

This file does not claim that WASI Python is qualified.  It makes the reviewed
candidate and every remaining blocker machine-readable, and refuses activation
until a later real-host receipt replaces the explicit No-Go state.
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Sequence


WASI_CAPABILITY_SCHEMA_VERSION = 1
WASI_CAPABILITY_MANIFEST_ID = "localmaxxing-python-wasi-capabilities-v1"
WASI_RUNTIME_PROFILE = "python-handler-web-v2"
MAX_WASI_CAPABILITY_MANIFEST_BYTES = 128 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IMPORT = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_AUTHORITY = re.compile(r"^[a-z][a-z0-9-]*$")
_BLOCKER = re.compile(r"^LMXAPP-V2-[A-Z0-9-]+$")

_FIELDS = {
    "activation_status",
    "allowed_modules",
    "build_profile",
    "build_tools",
    "denied_authorities",
    "engine",
    "host_abi",
    "host_imports",
    "limits",
    "manifest_id",
    "python",
    "qualification_blockers",
    "runtime_profile",
    "schema_version",
    "toolchain",
    "update_policy",
}
_BUILD_FIELDS = {"engine_mode", "source_date_epoch", "target", "wamr_features"}
_FEATURE_FIELDS = {
    "aot",
    "bulk_memory",
    "builtin_libc",
    "fast_interpreter",
    "fast_jit",
    "instruction_metering",
    "jit",
    "libc_wasi",
    "mini_loader",
    "multi_module",
    "reference_types",
    "shared_memory",
    "threads",
    "wasi_socket",
    "wasi_threads",
}
_ENGINE_FIELDS = {
    "license_expression",
    "local_patch_path",
    "local_patch_sha256",
    "name",
    "source_commit",
    "source_repository",
    "source_sha256",
    "source_tag",
    "version",
}
_HOST_ABI_FIELDS = {
    "abi_id",
    "header_path",
    "header_sha256",
    "manifest_path",
    "manifest_sha256",
}
_PYTHON_FIELDS = {
    "implementation",
    "license_expression",
    "local_patch_path",
    "local_patch_sha256",
    "native_module_profile_path",
    "native_module_profile_sha256",
    "native_module_inventory_path",
    "native_module_inventory_sha256",
    "source_sha256",
    "source_url",
    "target",
    "version",
}
_TOOLCHAIN_FIELDS = {
    "license_expression",
    "name",
    "source_sha256",
    "source_url",
    "version",
}
_BUILD_TOOLS_FIELDS = {"cmake", "wasmtime"}
_LIMIT_FIELDS = {
    "instruction_budget",
    "linear_memory_bytes",
    "maximum_frame_bytes",
    "maximum_log_bytes_per_request",
    "maximum_output_bytes",
    "maximum_requests_per_session",
    "request_wall_time_milliseconds",
    "stack_bytes",
    "table_elements",
}
_REQUIRED_DENIALS = {
    "ambient-environment",
    "dynamic-code",
    "dynamic-native-loading",
    "filesystem-paths",
    "network",
    "process-create",
    "process-replace",
    "shell",
    "subprocess",
    "wasi-preopens",
}
_REQUIRED_HOST_IMPORTS = {
    "cancellation.check.v1",
    "clock.now.v1",
    "identifiers.new.v1",
    "log.emit.v1",
    "migrations.apply.v1",
    "records.mutate.v1",
    "records.read.v1",
    "request.read.v1",
    "result.write.v1",
    "selected-file-read.read.v1",
    "serialization.json.v1",
    "shutdown.request.v1",
}
_EXPECTED_DISABLED_FEATURES = {
    "aot",
    "builtin_libc",
    "fast_interpreter",
    "fast_jit",
    "jit",
    "mini_loader",
    "multi_module",
    "shared_memory",
    "threads",
    "wasi_socket",
    "wasi_threads",
}


class PythonWasiCapabilityError(ValueError):
    """Stable fail-closed WASI candidate validation error."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


@dataclass(frozen=True)
class PythonWasiCapabilityManifest:
    schema_version: int
    manifest_id: str
    runtime_profile: str
    activation_status: str
    engine_name: str
    engine_version: str
    python_version: str
    toolchain_version: str
    allowed_modules: tuple[str, ...]
    host_imports: tuple[str, ...]
    denied_authorities: tuple[str, ...]
    qualification_blockers: tuple[str, ...]
    sha256: str

    @property
    def eligible_for_activation(self) -> bool:
        return self.activation_status == "go" and not self.qualification_blockers

    def require_activation(self) -> None:
        if not self.eligible_for_activation:
            raise PythonWasiCapabilityError("python_wasi_activation_forbidden")

    def require_digest(self, expected_sha256: str) -> None:
        if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(
            expected_sha256
        ):
            raise PythonWasiCapabilityError(
                "python_wasi_manifest_digest_invalid", field="expected_sha256"
            )
        if self.sha256 != expected_sha256:
            raise PythonWasiCapabilityError(
                "python_wasi_manifest_digest_mismatch", field="expected_sha256"
            )


@dataclass(frozen=True)
class WasmDefinedResourceLimits:
    memory_initial_pages: int
    memory_maximum_pages: int | None
    table_initial_elements: int
    table_maximum_elements: int | None


def default_python_wasi_capability_manifest_path() -> Path:
    return Path(__file__).resolve().parents[2] / "resources/python-wasi-capabilities-v1.json"


def load_python_wasi_capability_manifest(
    path: Path | None = None,
    *,
    expected_sha256: str | None = None,
) -> PythonWasiCapabilityManifest:
    selected = Path(path) if path is not None else default_python_wasi_capability_manifest_path()
    encoded = _read_regular_file(selected)
    try:
        value = json.loads(encoded, object_pairs_hook=_closed_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PythonWasiCapabilityError("python_wasi_manifest_invalid") from exc
    manifest = _parse_manifest(value, encoded)
    if expected_sha256 is not None:
        manifest.require_digest(expected_sha256)
    return manifest


def inspect_wasm_defined_resource_limits(path: Path) -> WasmDefinedResourceLimits:
    """Read the single defined memory/table limits from a bounded Wasm image.

    The production scanner will also reject imported memory and tables. This
    checkpoint helper intentionally accepts only the simpler CPython shape:
    exactly one memory section and one table section defined in the module.
    """

    encoded = _read_regular_file(path, maximum_bytes=64 * 1024 * 1024)
    if not encoded.startswith(b"\x00asm\x01\x00\x00\x00"):
        raise PythonWasiCapabilityError("python_wasi_image_invalid")

    memory: tuple[int, int | None] | None = None
    table: tuple[int, int | None] | None = None
    offset = 8
    while offset < len(encoded):
        section_id = encoded[offset]
        offset += 1
        section_size, offset = _read_unsigned_leb128(encoded, offset, len(encoded))
        section_end = offset + section_size
        if section_end > len(encoded):
            raise PythonWasiCapabilityError("python_wasi_image_invalid")
        if section_id == 4:
            table = _read_single_table_section(encoded, offset, section_end)
        elif section_id == 5:
            memory = _read_single_limits_section(encoded, offset, section_end)
        offset = section_end

    if memory is None or table is None:
        raise PythonWasiCapabilityError("python_wasi_image_limits_missing")
    return WasmDefinedResourceLimits(
        memory_initial_pages=memory[0],
        memory_maximum_pages=memory[1],
        table_initial_elements=table[0],
        table_maximum_elements=table[1],
    )


def inspect_wasm_function_imports(path: Path) -> tuple[tuple[str, str], ...]:
    """Return the ordered function imports from a bounded WebAssembly image.

    The parser consumes every import descriptor, including non-function kinds,
    so a malformed or ambiguous import section fails closed instead of being
    hidden by a text-tool rendering difference.
    """

    encoded = _read_regular_file(path, maximum_bytes=64 * 1024 * 1024)
    if not encoded.startswith(b"\x00asm\x01\x00\x00\x00"):
        raise PythonWasiCapabilityError("python_wasi_image_invalid")
    imports: tuple[tuple[str, str], ...] | None = None
    offset = 8
    while offset < len(encoded):
        section_id = encoded[offset]
        offset += 1
        section_size, offset = _read_unsigned_leb128(encoded, offset, len(encoded))
        section_end = offset + section_size
        if section_end > len(encoded):
            raise PythonWasiCapabilityError("python_wasi_image_invalid")
        if section_id == 2:
            if imports is not None:
                raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
            imports = _read_function_import_section(encoded, offset, section_end)
        offset = section_end
    return imports or ()


def _parse_manifest(value: Any, encoded: bytes) -> PythonWasiCapabilityManifest:
    root = _closed_mapping(value, _FIELDS, "manifest")
    if root["schema_version"] != WASI_CAPABILITY_SCHEMA_VERSION:
        raise PythonWasiCapabilityError("python_wasi_manifest_schema_unsupported")
    if root["manifest_id"] != WASI_CAPABILITY_MANIFEST_ID:
        raise PythonWasiCapabilityError("python_wasi_manifest_id_invalid")
    if root["runtime_profile"] != WASI_RUNTIME_PROFILE:
        raise PythonWasiCapabilityError("python_wasi_runtime_profile_invalid")
    if root["activation_status"] != "no-go":
        raise PythonWasiCapabilityError("python_wasi_unproved_activation_forbidden")
    if root["update_policy"] != "review-pin-rebuild-reprobe-resign":
        raise PythonWasiCapabilityError("python_wasi_update_policy_invalid")

    build = _closed_mapping(root["build_profile"], _BUILD_FIELDS, "build_profile")
    if build["engine_mode"] != "classic-interpreter" or build["target"] != "wasm32-wasip1":
        raise PythonWasiCapabilityError("python_wasi_build_profile_invalid")
    if build["source_date_epoch"] != 1_785_932_743:
        raise PythonWasiCapabilityError("python_wasi_build_profile_invalid")
    features = _closed_mapping(build["wamr_features"], _FEATURE_FIELDS, "wamr_features")
    if any(features[name] is not False for name in _EXPECTED_DISABLED_FEATURES):
        raise PythonWasiCapabilityError("python_wasi_authority_feature_enabled")
    if features["instruction_metering"] is not True or features["libc_wasi"] is not True:
        raise PythonWasiCapabilityError("python_wasi_required_feature_missing")
    if features["bulk_memory"] is not True or features["reference_types"] is not True:
        raise PythonWasiCapabilityError("python_wasi_required_feature_missing")

    engine = _closed_mapping(root["engine"], _ENGINE_FIELDS, "engine")
    _require_exact(
        engine,
        {
            "license_expression": "Apache-2.0 WITH LLVM-exception",
            "local_patch_path": "engineering/tools/packaging/macos/patches/wamr-2.4.5-darwin-map-jit-exec-only.patch",
            "local_patch_sha256": "5c57d0d2edf60b03ddcaeced18ed12b89de446453f14f7aa3b581a5ed0e925f6",
            "name": "WAMR",
            "source_commit": "25bd7eb63e828e4bd242cc9b38d260b4b31c6605",
            "source_repository": "https://github.com/wasm-micro-runtime/wasm-micro-runtime.git",
            "source_sha256": "4ea552d9d979f3c3d5f9e298a1594150820d2b76e8328ad68779578edea7a873",
            "source_tag": "WAMR-2.4.5",
            "version": "2.4.5",
        },
        "engine",
    )
    python = _closed_mapping(root["python"], _PYTHON_FIELDS, "python")
    _require_exact(
        python,
        {
            "implementation": "CPython",
            "license_expression": "Python-2.0",
            "local_patch_path": "engineering/tools/packaging/macos/patches/cpython-3.13.15-localmaxxing-frozen-stdlib.patch",
            "local_patch_sha256": "a918dcb918b303e8e2d880d5377d441eded65dda594d60bccf46cebd0b8da10e",
            "native_module_inventory_path": "products/runtime/core/resources/python-wasi-native-modules-v1.json",
            "native_module_inventory_sha256": "1eb25bf5cb6a816893e6013963c1a1113aca40cd0eb2b3f2b1f9900f29047506",
            "native_module_profile_path": "engineering/tools/packaging/macos/support/cpython-wasi-setup.local",
            "native_module_profile_sha256": "24bb2e5bc6f8b4417f28ee877efc75dd1112257fa9f94b793a8552a386b20277",
            "source_sha256": "1e66a7945a48390ee4c2a4268a0e4185884059a13c4aab6d148aa208deea4a76",
            "source_url": "https://www.python.org/ftp/python/3.13.15/Python-3.13.15.tar.xz",
            "target": "wasm32-wasip1",
            "version": "3.13.15",
        },
        "python",
    )
    _require_exact(
        _closed_mapping(root["host_abi"], _HOST_ABI_FIELDS, "host_abi"),
        {
            "abi_id": "localmaxxing-python-wasi-host-abi-v1",
            "header_path": "engineering/tools/packaging/macos/support/localmaxxing-wasi-host-abi-v1.h",
            "header_sha256": "66618d0bed5b52958e0a4fdb07460de57cea165644e73f7668c9058e8a6fedb3",
            "manifest_path": "products/runtime/core/resources/python-wasi-host-abi-v1.json",
            "manifest_sha256": "65f8dfa054d0cc4217f681a416d27a3f1a885e6a58b3a3ff4e8ded934c8b09cd",
        },
        "host_abi",
    )
    toolchain = _closed_mapping(root["toolchain"], _TOOLCHAIN_FIELDS, "toolchain")
    _require_exact(
        toolchain,
        {
            "license_expression": "Apache-2.0",
            "name": "wasi-sdk",
            "source_sha256": "85c997a2665ead91673b5bb88b7d0df3fc8900df3bfa244f720d478187bbdc78",
            "source_url": "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-33/wasi-sdk-33.0-arm64-macos.tar.gz",
            "version": "33.0",
        },
        "toolchain",
    )
    build_tools = _closed_mapping(root["build_tools"], _BUILD_TOOLS_FIELDS, "build_tools")
    _require_exact(
        _closed_mapping(build_tools["cmake"], _TOOLCHAIN_FIELDS, "build_tools.cmake"),
        {
            "license_expression": "BSD-3-Clause",
            "name": "CMake",
            "source_sha256": "5221a13450c7a0219a2a0d1b6c9085eb06489721fafd8488ccebc1584175d2fb",
            "source_url": "https://github.com/Kitware/CMake/releases/download/v4.3.3/cmake-4.3.3-macos-universal.tar.gz",
            "version": "4.3.3",
        },
        "build_tools.cmake",
    )
    _require_exact(
        _closed_mapping(build_tools["wasmtime"], _TOOLCHAIN_FIELDS, "build_tools.wasmtime"),
        {
            "license_expression": "Apache-2.0 WITH LLVM-exception",
            "name": "Wasmtime",
            "source_sha256": "8c589a1feb6578ddfd76d4ee07bac551d7f3069d6cef9b2ae5e87e630b5198db",
            "source_url": "https://github.com/bytecodealliance/wasmtime/releases/download/v45.0.0/wasmtime-v45.0.0-aarch64-macos.tar.xz",
            "version": "45.0.0",
        },
        "build_tools.wasmtime",
    )

    modules = _closed_sorted_strings(root["allowed_modules"], _MODULE, "allowed_modules", 1, 256)
    imports = _closed_sorted_strings(root["host_imports"], _IMPORT, "host_imports", 1, 64)
    if set(imports) != _REQUIRED_HOST_IMPORTS:
        raise PythonWasiCapabilityError("python_wasi_host_imports_invalid")
    denials = _closed_sorted_strings(root["denied_authorities"], _AUTHORITY, "denied_authorities", 1, 64)
    if not _REQUIRED_DENIALS.issubset(denials):
        raise PythonWasiCapabilityError("python_wasi_required_denial_missing")
    blockers = _closed_sorted_strings(root["qualification_blockers"], _BLOCKER, "qualification_blockers", 1, 32)

    limits = _closed_mapping(root["limits"], _LIMIT_FIELDS, "limits")
    for name, limit in limits.items():
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise PythonWasiCapabilityError("python_wasi_limit_invalid", field=name)
    if limits["maximum_frame_bytes"] != 65_536:
        raise PythonWasiCapabilityError("python_wasi_frame_limit_invalid")
    if limits["linear_memory_bytes"] > 256 * 1024 * 1024:
        raise PythonWasiCapabilityError("python_wasi_memory_limit_invalid")
    if limits["request_wall_time_milliseconds"] > 30_000:
        raise PythonWasiCapabilityError("python_wasi_wall_time_limit_invalid")

    return PythonWasiCapabilityManifest(
        schema_version=root["schema_version"],
        manifest_id=root["manifest_id"],
        runtime_profile=root["runtime_profile"],
        activation_status=root["activation_status"],
        engine_name=engine["name"],
        engine_version=engine["version"],
        python_version=python["version"],
        toolchain_version=toolchain["version"],
        allowed_modules=modules,
        host_imports=imports,
        denied_authorities=denials,
        qualification_blockers=blockers,
        sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _read_regular_file(
    path: Path, *, maximum_bytes: int = MAX_WASI_CAPABILITY_MANIFEST_BYTES
) -> bytes:
    try:
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
            raise PythonWasiCapabilityError("python_wasi_manifest_unavailable")
        if path.stat().st_size > maximum_bytes:
            raise PythonWasiCapabilityError("python_wasi_manifest_too_large")
        return path.read_bytes()
    except (OSError, ValueError) as exc:
        if isinstance(exc, PythonWasiCapabilityError):
            raise
        raise PythonWasiCapabilityError("python_wasi_manifest_unavailable") from exc


def _read_unsigned_leb128(encoded: bytes, offset: int, end: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 35, 7):
        if offset >= end:
            raise PythonWasiCapabilityError("python_wasi_image_invalid")
        byte = encoded[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, offset
    raise PythonWasiCapabilityError("python_wasi_image_invalid")


def _read_limits(encoded: bytes, offset: int, end: int) -> tuple[tuple[int, int | None], int]:
    flags, offset = _read_unsigned_leb128(encoded, offset, end)
    if flags not in {0, 1}:
        raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    initial, offset = _read_unsigned_leb128(encoded, offset, end)
    maximum = None
    if flags == 1:
        maximum, offset = _read_unsigned_leb128(encoded, offset, end)
        if maximum < initial:
            raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    return (initial, maximum), offset


def _read_single_limits_section(encoded: bytes, offset: int, end: int) -> tuple[int, int | None]:
    count, offset = _read_unsigned_leb128(encoded, offset, end)
    if count != 1:
        raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    limits, offset = _read_limits(encoded, offset, end)
    if offset != end:
        raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    return limits


def _read_single_table_section(encoded: bytes, offset: int, end: int) -> tuple[int, int | None]:
    count, offset = _read_unsigned_leb128(encoded, offset, end)
    if count != 1 or offset >= end or encoded[offset] not in {0x6F, 0x70}:
        raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    limits, offset = _read_limits(encoded, offset + 1, end)
    if offset != end:
        raise PythonWasiCapabilityError("python_wasi_image_limits_invalid")
    return limits


def _read_wasm_name(encoded: bytes, offset: int, end: int) -> tuple[str, int]:
    length, offset = _read_unsigned_leb128(encoded, offset, end)
    if length > 1_024 or length > end - offset:
        raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
    try:
        value = encoded[offset : offset + length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PythonWasiCapabilityError("python_wasi_image_imports_invalid") from exc
    if not value or "\x00" in value:
        raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
    return value, offset + length


def _read_function_import_section(
    encoded: bytes, offset: int, end: int
) -> tuple[tuple[str, str], ...]:
    count, offset = _read_unsigned_leb128(encoded, offset, end)
    if count > 4_096:
        raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
    functions: list[tuple[str, str]] = []
    for _ in range(count):
        module_name, offset = _read_wasm_name(encoded, offset, end)
        field_name, offset = _read_wasm_name(encoded, offset, end)
        if offset >= end:
            raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
        kind = encoded[offset]
        offset += 1
        if kind == 0:  # function type index
            _, offset = _read_unsigned_leb128(encoded, offset, end)
            functions.append((module_name, field_name))
        elif kind == 1:  # table type
            if offset >= end or encoded[offset] not in {0x6F, 0x70}:
                raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
            _, offset = _read_limits(encoded, offset + 1, end)
        elif kind == 2:  # memory type
            _, offset = _read_limits(encoded, offset, end)
        elif kind == 3:  # global type: value type and mutability
            if end - offset < 2 or encoded[offset + 1] not in {0, 1}:
                raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
            offset += 2
        elif kind == 4:  # tag type: zero attribute and function type index
            if offset >= end or encoded[offset] != 0:
                raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
            _, offset = _read_unsigned_leb128(encoded, offset + 1, end)
        else:
            raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
    if offset != end:
        raise PythonWasiCapabilityError("python_wasi_image_imports_invalid")
    return tuple(functions)


def _closed_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise PythonWasiCapabilityError("python_wasi_manifest_duplicate_field", field=key)
        value[key] = item
    return value


def _closed_mapping(value: Any, fields: set[str], field: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise PythonWasiCapabilityError("python_wasi_manifest_fields_invalid", field=field)
    return value


def _require_exact(value: Mapping[str, Any], expected: Mapping[str, str], field: str) -> None:
    if value != expected:
        raise PythonWasiCapabilityError("python_wasi_supply_chain_pin_invalid", field=field)


def _closed_sorted_strings(
    value: Any,
    pattern: re.Pattern[str],
    field: str,
    minimum: int,
    maximum: int,
) -> tuple[str, ...]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise PythonWasiCapabilityError("python_wasi_string_list_invalid", field=field)
    if any(not isinstance(item, str) or not pattern.fullmatch(item) for item in value):
        raise PythonWasiCapabilityError("python_wasi_string_list_invalid", field=field)
    normalized = tuple(value)
    if normalized != tuple(sorted(set(normalized))):
        raise PythonWasiCapabilityError("python_wasi_string_list_not_canonical", field=field)
    return normalized


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate the closed WASI Python candidate manifest.")
    parser.add_argument(
        "command",
        choices=("inspect-wasm", "inspect-wasm-imports", "validate", "print-digest"),
    )
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--wasm", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.command == "inspect-wasm":
        if arguments.wasm is None:
            raise PythonWasiCapabilityError("python_wasi_image_unavailable")
        limits = inspect_wasm_defined_resource_limits(arguments.wasm)
        print(
            json.dumps(
                {
                    "memory_initial_pages": limits.memory_initial_pages,
                    "memory_maximum_pages": limits.memory_maximum_pages,
                    "table_initial_elements": limits.table_initial_elements,
                    "table_maximum_elements": limits.table_maximum_elements,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 0
    if arguments.command == "inspect-wasm-imports":
        if arguments.wasm is None:
            raise PythonWasiCapabilityError("python_wasi_image_unavailable")
        print(
            json.dumps(
                [
                    {"module_name": module_name, "function_name": function_name}
                    for module_name, function_name in inspect_wasm_function_imports(
                        arguments.wasm
                    )
                ],
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 0
    manifest = load_python_wasi_capability_manifest(arguments.manifest)
    if arguments.command == "print-digest":
        print(manifest.sha256)
    else:
        print(
            json.dumps(
                {
                    "activation_status": manifest.activation_status,
                    "manifest_sha256": manifest.sha256,
                    "qualification_blockers": list(manifest.qualification_blockers),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
