from __future__ import annotations

import json
from pathlib import Path

import pytest

from localmaxxing_runtime_core.python_capabilities import (
    PYTHON_HANDLER_RUNTIME_PROFILE,
    PythonCapabilityError,
    load_python_capability_manifest,
    validate_python_source_imports,
    verify_python_runtime_build,
)


ROOT = Path(__file__).resolve().parents[4]
MANIFEST_PATH = ROOT / "products/runtime/core/resources/python-capabilities-v1.json"


def test_manifest_is_canonical_digest_addressed_and_closed() -> None:
    manifest = load_python_capability_manifest(MANIFEST_PATH)

    assert manifest.runtime_profile == PYTHON_HANDLER_RUNTIME_PROFILE
    assert len(manifest.sha256) == 64
    assert manifest.allowed_modules == tuple(sorted(manifest.allowed_modules))
    assert "files.selected_read.v1" in manifest.runtime_services
    assert "files.selected_csv_read.v1" in manifest.runtime_services
    assert {
        "network",
        "filesystem-paths",
        "subprocess",
        "dynamic-code",
        "dynamic-native-loading",
        "ambient-environment",
    } <= set(manifest.denied_authorities)
    assert not {
        "ctypes",
        "importlib",
        "multiprocessing",
        "os",
        "pathlib",
        "socket",
        "sqlite3",
        "subprocess",
    }.intersection(manifest.allowed_modules)
    load_python_capability_manifest(
        MANIFEST_PATH,
        expected_sha256=manifest.sha256,
    )
    with pytest.raises(PythonCapabilityError, match="digest_mismatch"):
        load_python_capability_manifest(
            MANIFEST_PATH,
            expected_sha256="0" * 64,
        )


def test_manifest_rejects_unknown_duplicate_and_noncanonical_fields(
    tmp_path: Path,
) -> None:
    raw = MANIFEST_PATH.read_text(encoding="utf-8")
    value = json.loads(raw)
    value["ambient_filesystem"] = True
    unknown = tmp_path / "unknown.json"
    unknown.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(PythonCapabilityError, match="fields_invalid"):
        load_python_capability_manifest(unknown)

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(
        raw[:-2] + ',"schema_version":1}\n',
        encoding="utf-8",
    )
    with pytest.raises(PythonCapabilityError, match="duplicate_key"):
        load_python_capability_manifest(duplicate)

    pretty = tmp_path / "pretty.json"
    pretty.write_text(json.dumps(json.loads(raw), indent=2) + "\n", encoding="utf-8")
    with pytest.raises(PythonCapabilityError, match="not_canonical"):
        load_python_capability_manifest(pretty)


def test_import_preflight_binds_digest_and_rejects_missing_or_dynamic_imports() -> None:
    manifest = load_python_capability_manifest(MANIFEST_PATH)
    accepted = validate_python_source_imports(
        "from __future__ import annotations\nimport csv\nfrom json import dumps\nimport helpers\n",
        manifest,
        expected_manifest_sha256=manifest.sha256,
        local_modules=("helpers",),
    )
    assert accepted.imported_modules == ("csv", "helpers", "json")

    with pytest.raises(PythonCapabilityError, match="import_not_admitted"):
        validate_python_source_imports(
            "import socket\n",
            manifest,
            expected_manifest_sha256=manifest.sha256,
        )
    with pytest.raises(PythonCapabilityError, match="dynamic_code_forbidden"):
        validate_python_source_imports(
            "module = __import__('json')\n",
            manifest,
            expected_manifest_sha256=manifest.sha256,
        )
    with pytest.raises(PythonCapabilityError, match="digest_mismatch"):
        validate_python_source_imports(
            "import json\n",
            manifest,
            expected_manifest_sha256="f" * 64,
        )


def test_runtime_build_receipt_fails_closed_for_absent_declared_module(
    tmp_path: Path,
) -> None:
    manifest = load_python_capability_manifest(MANIFEST_PATH)
    runtime = tmp_path / "localmaxxing-runtime"
    runtime.write_bytes(b"frozen-runtime-test")
    runtime.chmod(0o755)

    receipt = verify_python_runtime_build(
        manifest,
        runtime,
        available_modules=manifest.allowed_modules,
        python_implementation="CPython",
        python_version=(3, 13, 3),
    )
    assert receipt.manifest_sha256 == manifest.sha256
    assert receipt.runtime_core_sha256
    assert receipt.available_modules == manifest.allowed_modules

    with pytest.raises(PythonCapabilityError, match="runtime_module_missing"):
        verify_python_runtime_build(
            manifest,
            runtime,
            available_modules=set(manifest.allowed_modules) - {"csv"},
            python_implementation="CPython",
            python_version=(3, 13, 3),
        )


def test_runtime_build_receipt_rejects_python_abi_drift(tmp_path: Path) -> None:
    manifest = load_python_capability_manifest(MANIFEST_PATH)
    runtime = tmp_path / "localmaxxing-runtime"
    runtime.write_bytes(b"frozen-runtime-test")
    runtime.chmod(0o755)

    with pytest.raises(PythonCapabilityError, match="version_unsupported"):
        verify_python_runtime_build(
            manifest,
            runtime,
            available_modules=manifest.allowed_modules,
            python_implementation="CPython",
            python_version=(3, 14, 0),
        )
