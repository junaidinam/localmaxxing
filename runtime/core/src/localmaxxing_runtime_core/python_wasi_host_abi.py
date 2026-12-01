from __future__ import annotations

"""Closed contracts for the LocalMaxxing CPython/WAMR host boundary."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Sequence


HOST_ABI_SCHEMA_VERSION = 1
HOST_ABI_ID = "localmaxxing-python-wasi-host-abi-v1"
HOST_ABI_MODULE = "localmaxxing_v1"
NATIVE_INVENTORY_SCHEMA_VERSION = 1
NATIVE_INVENTORY_ID = "localmaxxing-python-wasi-native-modules-v1"
MAX_CONTRACT_BYTES = 128 * 1024

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CAPABILITY = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+$")
_FUNCTION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EFFECTS = {"control", "mutation", "read"}
_ROOT_FIELDS = {
    "abi_id",
    "buffer_contract",
    "module_name",
    "operations",
    "return_codes",
    "schema_version",
}
_BUFFER_FIELDS = {
    "encoding",
    "maximum_request_bytes",
    "maximum_response_bytes",
    "wamr_signature",
}
_OPERATION_FIELDS = {"capability_import", "effect_class", "function_name"}
_RETURN_FIELDS = {"code", "name"}
_INVENTORY_FIELDS = {
    "built_in_modules",
    "disabled_modules",
    "inventory_id",
    "python_version",
    "review_status",
    "schema_version",
    "sensitive_modules",
    "target",
}
_EXPECTED_RETURN_CODES = {
    -8: "in_doubt",
    -7: "quota_exceeded",
    -6: "host_error",
    -5: "cancelled",
    -4: "session_closed",
    -3: "response_buffer_too_small",
    -2: "capability_denied",
    -1: "invalid_request",
}
_EXPECTED_SENSITIVE_MODULES = {"_signal", "_thread", "faulthandler", "posix"}
_FORBIDDEN_BUILTINS = {"_ctypes", "_socket", "select"}


class PythonWasiHostAbiError(ValueError):
    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


@dataclass(frozen=True)
class PythonWasiHostOperation:
    capability_import: str
    effect_class: str
    function_name: str


@dataclass(frozen=True)
class PythonWasiHostAbi:
    schema_version: int
    abi_id: str
    module_name: str
    maximum_request_bytes: int
    maximum_response_bytes: int
    wamr_signature: str
    operations: tuple[PythonWasiHostOperation, ...]
    return_codes: tuple[tuple[int, str], ...]
    sha256: str


@dataclass(frozen=True)
class PythonWasiNativeModuleInventory:
    schema_version: int
    inventory_id: str
    python_version: str
    target: str
    review_status: str
    built_in_modules: tuple[str, ...]
    disabled_modules: tuple[str, ...]
    sensitive_modules: tuple[str, ...]
    sha256: str


def default_host_abi_path() -> Path:
    return Path(__file__).resolve().parents[2] / "resources/python-wasi-host-abi-v1.json"


def default_native_inventory_path() -> Path:
    return (
        Path(__file__).resolve().parents[2]
        / "resources/python-wasi-native-modules-v1.json"
    )


def load_python_wasi_host_abi(
    path: Path | None = None,
    *,
    expected_imports: Sequence[str] | None = None,
    expected_sha256: str | None = None,
) -> PythonWasiHostAbi:
    selected = Path(path) if path is not None else default_host_abi_path()
    encoded = _read_contract(selected)
    value = _decode_contract(encoded)
    root = _closed_mapping(value, _ROOT_FIELDS, "host_abi")
    if root["schema_version"] != HOST_ABI_SCHEMA_VERSION:
        raise PythonWasiHostAbiError("python_wasi_host_abi_schema_unsupported")
    if root["abi_id"] != HOST_ABI_ID or root["module_name"] != HOST_ABI_MODULE:
        raise PythonWasiHostAbiError("python_wasi_host_abi_identity_invalid")

    buffer = _closed_mapping(root["buffer_contract"], _BUFFER_FIELDS, "buffer_contract")
    if buffer != {
        "encoding": "utf-8-json",
        "maximum_request_bytes": 65_536,
        "maximum_response_bytes": 65_536,
        "wamr_signature": "(*~*~)i",
    }:
        raise PythonWasiHostAbiError("python_wasi_host_abi_buffer_invalid")

    raw_operations = root["operations"]
    if not isinstance(raw_operations, list) or not raw_operations:
        raise PythonWasiHostAbiError("python_wasi_host_abi_operations_invalid")
    operations: list[PythonWasiHostOperation] = []
    for index, raw in enumerate(raw_operations):
        operation = _closed_mapping(raw, _OPERATION_FIELDS, f"operations.{index}")
        capability = operation["capability_import"]
        function = operation["function_name"]
        effect = operation["effect_class"]
        if (
            not isinstance(capability, str)
            or not _CAPABILITY.fullmatch(capability)
            or not isinstance(function, str)
            or not _FUNCTION.fullmatch(function)
            or effect not in _EFFECTS
        ):
            raise PythonWasiHostAbiError("python_wasi_host_abi_operation_invalid")
        operations.append(PythonWasiHostOperation(capability, effect, function))
    if tuple(operation.capability_import for operation in operations) != tuple(
        sorted({operation.capability_import for operation in operations})
    ) or len({operation.function_name for operation in operations}) != len(operations):
        raise PythonWasiHostAbiError("python_wasi_host_abi_operations_invalid")
    if expected_imports is not None and set(expected_imports) != {
        operation.capability_import for operation in operations
    }:
        raise PythonWasiHostAbiError("python_wasi_host_abi_capability_mismatch")

    raw_codes = root["return_codes"]
    if not isinstance(raw_codes, list):
        raise PythonWasiHostAbiError("python_wasi_host_abi_return_codes_invalid")
    codes: list[tuple[int, str]] = []
    for index, raw in enumerate(raw_codes):
        item = _closed_mapping(raw, _RETURN_FIELDS, f"return_codes.{index}")
        if type(item["code"]) is not int or not isinstance(item["name"], str):
            raise PythonWasiHostAbiError("python_wasi_host_abi_return_codes_invalid")
        codes.append((item["code"], item["name"]))
    if dict(codes) != _EXPECTED_RETURN_CODES or codes != sorted(codes):
        raise PythonWasiHostAbiError("python_wasi_host_abi_return_codes_invalid")

    digest = hashlib.sha256(encoded).hexdigest()
    _require_digest(expected_sha256, digest)
    return PythonWasiHostAbi(
        schema_version=root["schema_version"],
        abi_id=root["abi_id"],
        module_name=root["module_name"],
        maximum_request_bytes=buffer["maximum_request_bytes"],
        maximum_response_bytes=buffer["maximum_response_bytes"],
        wamr_signature=buffer["wamr_signature"],
        operations=tuple(operations),
        return_codes=tuple(codes),
        sha256=digest,
    )


def load_python_wasi_native_module_inventory(
    path: Path | None = None,
    *,
    expected_sha256: str | None = None,
) -> PythonWasiNativeModuleInventory:
    selected = Path(path) if path is not None else default_native_inventory_path()
    encoded = _read_contract(selected)
    root = _closed_mapping(_decode_contract(encoded), _INVENTORY_FIELDS, "inventory")
    if root["schema_version"] != NATIVE_INVENTORY_SCHEMA_VERSION:
        raise PythonWasiHostAbiError("python_wasi_native_inventory_schema_unsupported")
    if (
        root["inventory_id"] != NATIVE_INVENTORY_ID
        or root["python_version"] != "3.13.15"
        or root["target"] != "wasm32-wasip1"
        or root["review_status"] != "reviewed-no-go"
    ):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_identity_invalid")
    builtins = _closed_modules(root["built_in_modules"], "built_in_modules")
    disabled = _closed_modules(root["disabled_modules"], "disabled_modules")
    sensitive = _closed_modules(root["sensitive_modules"], "sensitive_modules")
    if len(builtins) != 58 or len(disabled) != 21:
        raise PythonWasiHostAbiError("python_wasi_native_inventory_count_invalid")
    if _FORBIDDEN_BUILTINS.intersection(builtins):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_authority_invalid")
    if set(sensitive) != _EXPECTED_SENSITIVE_MODULES or not set(sensitive).issubset(builtins):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_sensitive_invalid")
    if set(builtins).intersection(disabled):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_overlap")
    digest = hashlib.sha256(encoded).hexdigest()
    _require_digest(expected_sha256, digest)
    return PythonWasiNativeModuleInventory(
        schema_version=root["schema_version"],
        inventory_id=root["inventory_id"],
        python_version=root["python_version"],
        target=root["target"],
        review_status=root["review_status"],
        built_in_modules=builtins,
        disabled_modules=disabled,
        sensitive_modules=sensitive,
        sha256=digest,
    )


def render_c_header(abi: PythonWasiHostAbi) -> str:
    operation_lines = []
    for index, operation in enumerate(abi.operations):
        suffix = " " + chr(92) if index + 1 < len(abi.operations) else ""
        operation_lines.append(
            "    X("
            f"{operation.function_name.upper()}, {operation.function_name}, "
            f"\"{operation.capability_import}\", {operation.effect_class.upper()}){suffix}"
        )
    statuses = [
        f"    LMX_WASI_HOST_{name.upper()} = {code},"
        for code, name in abi.return_codes
    ]
    return "\n".join(
        [
            "/* Generated from python-wasi-host-abi-v1.json. Do not edit. */",
            "#ifndef LOCALMAXXING_WASI_HOST_ABI_V1_H",
            "#define LOCALMAXXING_WASI_HOST_ABI_V1_H",
            "",
            f'#define LMX_WASI_HOST_ABI_MODULE "{abi.module_name}"',
            f'#define LMX_WASI_HOST_ABI_SIGNATURE "{abi.wamr_signature}"',
            f"#define LMX_WASI_HOST_MAX_REQUEST_BYTES {abi.maximum_request_bytes}",
            f"#define LMX_WASI_HOST_MAX_RESPONSE_BYTES {abi.maximum_response_bytes}",
            "",
            "typedef enum {",
            *statuses,
            "} lmx_wasi_host_status_v1;",
            "",
            "#define LMX_WASI_HOST_ABI_OPERATIONS(X) \\",
            *operation_lines,
            "",
            "#endif",
            "",
        ]
    )


def _decode_contract(encoded: bytes) -> Any:
    try:
        return json.loads(encoded, object_pairs_hook=_closed_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PythonWasiHostAbiError("python_wasi_contract_invalid") from exc


def _read_contract(path: Path) -> bytes:
    try:
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
            raise PythonWasiHostAbiError("python_wasi_contract_unavailable")
        if path.stat().st_size > MAX_CONTRACT_BYTES:
            raise PythonWasiHostAbiError("python_wasi_contract_too_large")
        return path.read_bytes()
    except OSError as exc:
        raise PythonWasiHostAbiError("python_wasi_contract_unavailable") from exc


def _closed_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise PythonWasiHostAbiError("python_wasi_contract_duplicate_field", field=key)
        value[key] = item
    return value


def _closed_mapping(value: Any, fields: set[str], field: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise PythonWasiHostAbiError("python_wasi_contract_fields_invalid", field=field)
    return value


def _closed_modules(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not _MODULE.fullmatch(item) for item in value
    ):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_modules_invalid", field=field)
    modules = tuple(value)
    if modules != tuple(sorted(set(modules))):
        raise PythonWasiHostAbiError("python_wasi_native_inventory_modules_invalid", field=field)
    return modules


def _require_digest(expected: str | None, actual: str) -> None:
    if expected is None:
        return
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        raise PythonWasiHostAbiError("python_wasi_contract_digest_invalid")
    if expected != actual:
        raise PythonWasiHostAbiError("python_wasi_contract_digest_mismatch")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate the closed WASI host ABI.")
    parser.add_argument("command", choices=("validate", "render-c-header"))
    parser.add_argument("--abi", type=Path)
    parser.add_argument("--inventory", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    abi = load_python_wasi_host_abi(arguments.abi)
    inventory = load_python_wasi_native_module_inventory(arguments.inventory)
    if arguments.command == "render-c-header":
        print(render_c_header(abi), end="")
    else:
        print(
            json.dumps(
                {
                    "abi_sha256": abi.sha256,
                    "inventory_sha256": inventory.sha256,
                    "operation_count": len(abi.operations),
                    "review_status": inventory.review_status,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
