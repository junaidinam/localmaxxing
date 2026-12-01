from __future__ import annotations

"""Closed Runtime Python capability manifest and import preflight.

The manifest is an allowlist, not a Python sandbox.  Build verification proves
that every admitted module is present in the exact frozen Runtime artifact;
OS/process isolation remains a separate mandatory admission gate.
"""

import argparse
import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from typing import Any, Iterable, Mapping, Sequence
import zipfile


PYTHON_CAPABILITY_SCHEMA_VERSION = 1
PYTHON_CAPABILITY_MANIFEST_ID = "localmaxxing-python-capabilities-v1"
PYTHON_HANDLER_RUNTIME_PROFILE = "python-handler-web-v2"
MAX_CAPABILITY_MANIFEST_BYTES = 64 * 1024
MAX_HANDLER_SOURCE_BYTES = 2 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_SERVICE = re.compile(r"^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+$")
_AUTHORITY = re.compile(r"^[a-z][a-z0-9-]*$")
_MANIFEST_FIELDS = {
    "schema_version",
    "manifest_id",
    "runtime_profile",
    "python",
    "allowed_modules",
    "runtime_services",
    "denied_authorities",
}
_PYTHON_FIELDS = {
    "implementation",
    "minimum_version",
    "maximum_version_exclusive",
}
_DYNAMIC_IMPORT_CALLS = {
    "__import__",
    "compile",
    "eval",
    "exec",
    "importlib.import_module",
}


class PythonCapabilityError(ValueError):
    """Stable fail-closed capability or build validation failure."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


@dataclass(frozen=True)
class PythonCapabilityManifest:
    schema_version: int
    manifest_id: str
    runtime_profile: str
    implementation: str
    minimum_version: tuple[int, int]
    maximum_version_exclusive: tuple[int, int]
    allowed_modules: tuple[str, ...]
    runtime_services: tuple[str, ...]
    denied_authorities: tuple[str, ...]
    sha256: str

    def admits_module(self, name: str) -> bool:
        top_level = _validated_module(name, field="module").split(".", 1)[0]
        return top_level in self.allowed_modules

    def require_digest(self, expected_sha256: str) -> None:
        if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(
            expected_sha256
        ):
            raise PythonCapabilityError(
                "python_capability_manifest_digest_invalid",
                field="expected_sha256",
            )
        if self.sha256 != expected_sha256:
            raise PythonCapabilityError(
                "python_capability_manifest_digest_mismatch",
                field="expected_sha256",
            )


@dataclass(frozen=True)
class PythonImportPreflight:
    manifest_sha256: str
    imported_modules: tuple[str, ...]
    local_modules: tuple[str, ...]


@dataclass(frozen=True)
class PythonRuntimeBuildReceipt:
    schema_version: int
    manifest_sha256: str
    runtime_core_sha256: str
    inventory_sha256: str
    python_implementation: str
    python_version: str
    available_modules: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "manifest_sha256": self.manifest_sha256,
            "runtime_core_sha256": self.runtime_core_sha256,
            "inventory_sha256": self.inventory_sha256,
            "python_implementation": self.python_implementation,
            "python_version": self.python_version,
            "available_modules": list(self.available_modules),
        }


def default_python_capability_manifest_path() -> Path:
    return Path(__file__).resolve().parents[2] / "resources/python-capabilities-v1.json"


def load_python_capability_manifest(
    path: Path | None = None,
    *,
    expected_sha256: str | None = None,
) -> PythonCapabilityManifest:
    selected = Path(path) if path is not None else default_python_capability_manifest_path()
    data = _read_regular_file(
        selected,
        maximum_bytes=MAX_CAPABILITY_MANIFEST_BYTES,
        error_code="python_capability_manifest_unavailable",
    )
    try:
        value = json.loads(data, object_pairs_hook=_closed_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PythonCapabilityError("python_capability_manifest_invalid") from exc
    manifest = _parse_manifest(value, data)
    if expected_sha256 is not None:
        manifest.require_digest(expected_sha256)
    return manifest


def validate_python_source_imports(
    source: str | bytes,
    manifest: PythonCapabilityManifest,
    *,
    expected_manifest_sha256: str,
    local_modules: Iterable[str] = (),
) -> PythonImportPreflight:
    """Reject any import not present in the exact digest-bound manifest."""

    if not isinstance(manifest, PythonCapabilityManifest):
        raise PythonCapabilityError("python_capability_manifest_required")
    manifest.require_digest(expected_manifest_sha256)
    if isinstance(source, str):
        encoded = source.encode("utf-8")
        text = source
    elif isinstance(source, bytes):
        encoded = source
        try:
            text = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PythonCapabilityError("python_source_encoding_invalid") from exc
    else:
        raise PythonCapabilityError("python_source_type_invalid")
    if len(encoded) > MAX_HANDLER_SOURCE_BYTES:
        raise PythonCapabilityError("python_source_too_large")
    try:
        tree = ast.parse(text, mode="exec", type_comments=True)
    except (SyntaxError, ValueError) as exc:
        raise PythonCapabilityError("python_source_syntax_invalid") from exc

    local = tuple(sorted({_validated_module(item, field="local_modules") for item in local_modules}))
    local_top = {item.split(".", 1)[0] for item in local}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                raise PythonCapabilityError(
                    "python_relative_import_forbidden",
                    field=f"line:{node.lineno}",
                )
            if node.module == "__future__":
                continue
            if not node.module:
                raise PythonCapabilityError(
                    "python_import_invalid", field=f"line:{node.lineno}"
                )
            imported.add(node.module)
        elif isinstance(node, ast.Call):
            call_name = _call_name(node.func)
            if call_name in _DYNAMIC_IMPORT_CALLS:
                raise PythonCapabilityError(
                    "python_dynamic_code_forbidden",
                    field=f"line:{node.lineno}",
                )

    normalized = tuple(sorted({_validated_module(item, field="imports") for item in imported}))
    for item in normalized:
        top_level = item.split(".", 1)[0]
        if top_level in local_top:
            continue
        if not manifest.admits_module(item):
            raise PythonCapabilityError(
                "python_import_not_admitted",
                field=item,
            )
    return PythonImportPreflight(
        manifest_sha256=manifest.sha256,
        imported_modules=normalized,
        local_modules=local,
    )


def verify_python_runtime_build(
    manifest: PythonCapabilityManifest,
    runtime_core: Path,
    *,
    available_modules: Iterable[str] | None = None,
    python_implementation: str | None = None,
    python_version: tuple[int, int, int] | None = None,
) -> PythonRuntimeBuildReceipt:
    """Bind a manifest to one frozen core and fail if any module is absent.

    ``available_modules`` is injectable only for deterministic unit testing.
    Production build scripts omit it, forcing inspection of the PyInstaller
    archive and adjacent frozen standard-library files.
    """

    if not isinstance(manifest, PythonCapabilityManifest):
        raise PythonCapabilityError("python_capability_manifest_required")
    selected = Path(runtime_core)
    core_data = _read_regular_file(
        selected,
        maximum_bytes=512 * 1024 * 1024,
        error_code="python_runtime_core_unavailable",
    )
    implementation = python_implementation or sys.implementation.name
    version = python_version or (
        sys.version_info.major,
        sys.version_info.minor,
        sys.version_info.micro,
    )
    normalized_implementation = (
        "CPython" if implementation.lower() == "cpython" else implementation
    )
    if normalized_implementation != manifest.implementation:
        raise PythonCapabilityError(
            "python_runtime_implementation_mismatch",
            field=normalized_implementation,
        )
    major_minor = (version[0], version[1])
    if not (
        manifest.minimum_version
        <= major_minor
        < manifest.maximum_version_exclusive
    ):
        raise PythonCapabilityError(
            "python_runtime_version_unsupported",
            field=f"{version[0]}.{version[1]}.{version[2]}",
        )
    inventory = (
        {_validated_module(item, field="available_modules").split(".", 1)[0] for item in available_modules}
        if available_modules is not None
        else _inspect_pyinstaller_modules(selected)
    )
    missing = sorted(set(manifest.allowed_modules) - inventory)
    if missing:
        raise PythonCapabilityError(
            "python_runtime_module_missing",
            field=missing[0],
        )
    available = tuple(sorted(set(manifest.allowed_modules)))
    inventory_digest = hashlib.sha256(
        ("\n".join(sorted(inventory)) + "\n").encode("utf-8")
    ).hexdigest()
    return PythonRuntimeBuildReceipt(
        schema_version=1,
        manifest_sha256=manifest.sha256,
        runtime_core_sha256=hashlib.sha256(core_data).hexdigest(),
        inventory_sha256=inventory_digest,
        python_implementation=normalized_implementation,
        python_version=f"{version[0]}.{version[1]}.{version[2]}",
        available_modules=available,
    )


def write_python_runtime_build_receipt(
    path: Path,
    receipt: PythonRuntimeBuildReceipt,
) -> None:
    selected = Path(path)
    selected.parent.mkdir(parents=True, exist_ok=True)
    data = _canonical_json_bytes(receipt.to_dict())
    temporary = selected.with_name(f".{selected.name}.tmp")
    temporary.write_bytes(data)
    temporary.chmod(0o600)
    temporary.replace(selected)


def _parse_manifest(value: Any, encoded: bytes) -> PythonCapabilityManifest:
    if not isinstance(value, dict) or set(value) != _MANIFEST_FIELDS:
        raise PythonCapabilityError("python_capability_manifest_fields_invalid")
    if value.get("schema_version") != PYTHON_CAPABILITY_SCHEMA_VERSION:
        raise PythonCapabilityError("python_capability_manifest_schema_unsupported")
    if value.get("manifest_id") != PYTHON_CAPABILITY_MANIFEST_ID:
        raise PythonCapabilityError("python_capability_manifest_id_invalid")
    if value.get("runtime_profile") != PYTHON_HANDLER_RUNTIME_PROFILE:
        raise PythonCapabilityError("python_capability_runtime_profile_invalid")
    python = value.get("python")
    if not isinstance(python, dict) or set(python) != _PYTHON_FIELDS:
        raise PythonCapabilityError("python_capability_python_fields_invalid")
    if python.get("implementation") != "CPython":
        raise PythonCapabilityError("python_capability_implementation_invalid")
    minimum = _version_pair(python.get("minimum_version"), field="minimum_version")
    maximum = _version_pair(
        python.get("maximum_version_exclusive"),
        field="maximum_version_exclusive",
    )
    if minimum < (3, 11) or maximum <= minimum:
        raise PythonCapabilityError("python_capability_version_range_invalid")
    modules = _closed_sorted_strings(
        value.get("allowed_modules"),
        validator=_MODULE,
        field="allowed_modules",
        minimum=1,
        maximum=256,
    )
    if any("." in item for item in modules):
        raise PythonCapabilityError(
            "python_capability_top_level_module_required",
            field="allowed_modules",
        )
    services = _closed_sorted_strings(
        value.get("runtime_services"),
        validator=_SERVICE,
        field="runtime_services",
        minimum=1,
        maximum=64,
    )
    denied = _closed_sorted_strings(
        value.get("denied_authorities"),
        validator=_AUTHORITY,
        field="denied_authorities",
        minimum=1,
        maximum=64,
    )
    required_denials = {
        "ambient-environment",
        "dynamic-code",
        "dynamic-native-loading",
        "filesystem-paths",
        "network",
        "raw-sql",
        "shell",
        "subprocess",
    }
    if not required_denials.issubset(denied):
        raise PythonCapabilityError("python_capability_required_denial_missing")
    if encoded != _canonical_json_bytes(value):
        raise PythonCapabilityError("python_capability_manifest_not_canonical")
    return PythonCapabilityManifest(
        schema_version=1,
        manifest_id=PYTHON_CAPABILITY_MANIFEST_ID,
        runtime_profile=PYTHON_HANDLER_RUNTIME_PROFILE,
        implementation="CPython",
        minimum_version=minimum,
        maximum_version_exclusive=maximum,
        allowed_modules=modules,
        runtime_services=services,
        denied_authorities=denied,
        sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _inspect_pyinstaller_modules(executable: Path) -> set[str]:
    try:
        from PyInstaller.archive.readers import CArchiveReader
    except ImportError as exc:
        raise PythonCapabilityError(
            "python_runtime_inventory_reader_unavailable"
        ) from exc
    try:
        archive = CArchiveReader(str(executable))
        pyz_names = [name for name, row in archive.toc.items() if row[-1] == "z"]
        if len(pyz_names) != 1:
            raise PythonCapabilityError("python_runtime_archive_invalid")
        pyz = archive.open_embedded_archive(pyz_names[0])
        inventory = {name.split(".", 1)[0] for name in pyz.toc}
    except PythonCapabilityError:
        raise
    except Exception as exc:
        raise PythonCapabilityError("python_runtime_archive_invalid") from exc

    internal = executable.parent / "_internal"
    try:
        metadata = internal.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise OSError
        internal = internal.resolve(strict=True)
    except OSError as exc:
        raise PythonCapabilityError("python_runtime_inventory_root_invalid") from exc
    base_library = internal / "base_library.zip"
    try:
        with zipfile.ZipFile(base_library) as archive_zip:
            for name in archive_zip.namelist():
                first = name.split("/", 1)[0]
                if first.endswith(".pyc"):
                    first = first[:-4]
                if _MODULE.fullmatch(first):
                    inventory.add(first)
    except (OSError, zipfile.BadZipFile) as exc:
        raise PythonCapabilityError("python_runtime_base_library_invalid") from exc
    for candidate in internal.rglob("*"):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        name = candidate.name
        for suffix in (".abi3.so", ".so", ".dylib"):
            marker = name.find(suffix)
            if marker >= 0:
                name = name[:marker]
                break
        name = name.split(".cpython-", 1)[0]
        if _MODULE.fullmatch(name):
            inventory.add(name)
            if name.startswith("_") and len(name) > 1:
                inventory.add(name[1:])
    inventory.update(sys.builtin_module_names)
    return {item.split(".", 1)[0] for item in inventory if _MODULE.fullmatch(item)}


def _read_regular_file(path: Path, *, maximum_bytes: int, error_code: str) -> bytes:
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise OSError
        if metadata.st_size > maximum_bytes:
            raise PythonCapabilityError(error_code, field="too_large")
        data = path.read_bytes()
    except PythonCapabilityError:
        raise
    except OSError as exc:
        raise PythonCapabilityError(error_code) from exc
    if len(data) > maximum_bytes:
        raise PythonCapabilityError(error_code, field="too_large")
    return data


def _closed_json_object(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise PythonCapabilityError(
                "python_capability_manifest_duplicate_key", field=key
            )
        value[key] = item
    return value


def _canonical_json_bytes(value: Mapping[str, Any] | dict[str, object]) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _version_pair(value: Any, *, field: str) -> tuple[int, int]:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+", value):
        raise PythonCapabilityError("python_capability_version_invalid", field=field)
    major, minor = (int(part) for part in value.split("."))
    return major, minor


def _closed_sorted_strings(
    value: Any,
    *,
    validator: re.Pattern[str],
    field: str,
    minimum: int,
    maximum: int,
) -> tuple[str, ...]:
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise PythonCapabilityError("python_capability_list_invalid", field=field)
    if any(not isinstance(item, str) or not validator.fullmatch(item) for item in value):
        raise PythonCapabilityError("python_capability_value_invalid", field=field)
    if value != sorted(value) or len(value) != len(set(value)):
        raise PythonCapabilityError("python_capability_list_not_canonical", field=field)
    return tuple(value)


def _validated_module(value: str, *, field: str) -> str:
    if not isinstance(value, str) or not _MODULE.fullmatch(value):
        raise PythonCapabilityError("python_module_name_invalid", field=field)
    return value


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python-capabilities")
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate")
    validate.add_argument("--manifest", type=Path, required=True)
    validate.add_argument("--expected-sha256")
    verify = subparsers.add_parser("verify-build")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--runtime-core", type=Path, required=True)
    verify.add_argument("--receipt", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        manifest = load_python_capability_manifest(
            arguments.manifest,
            expected_sha256=getattr(arguments, "expected_sha256", None),
        )
        if arguments.command == "validate":
            print(manifest.sha256)
            return 0
        receipt = verify_python_runtime_build(manifest, arguments.runtime_core)
        write_python_runtime_build_receipt(arguments.receipt, receipt)
        print(json.dumps(receipt.to_dict(), sort_keys=True, separators=(",", ":")))
        return 0
    except PythonCapabilityError as exc:
        print(
            json.dumps(
                {"ok": False, "code": exc.code, "field": exc.field or None},
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(_cli())


__all__ = [
    "MAX_CAPABILITY_MANIFEST_BYTES",
    "MAX_HANDLER_SOURCE_BYTES",
    "PYTHON_CAPABILITY_MANIFEST_ID",
    "PYTHON_CAPABILITY_SCHEMA_VERSION",
    "PYTHON_HANDLER_RUNTIME_PROFILE",
    "PythonCapabilityError",
    "PythonCapabilityManifest",
    "PythonImportPreflight",
    "PythonRuntimeBuildReceipt",
    "default_python_capability_manifest_path",
    "load_python_capability_manifest",
    "validate_python_source_imports",
    "verify_python_runtime_build",
    "write_python_runtime_build_receipt",
]
