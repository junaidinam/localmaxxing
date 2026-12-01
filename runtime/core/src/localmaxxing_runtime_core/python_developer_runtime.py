"""Local developer execution is separate from public release qualification.

The host-owned gate binds the actual bundled engine. It grants no additional
guest capabilities and is never evidence that the public release passed.
"""
import hashlib
import json
from pathlib import Path


GATE_RELATIVE = "Contents/Resources/python/python-wasi-execution-gate-v1.json"
HELPER = "Contents/Helpers/LocalMaxxingRuntimeWasiPythonService.app/Contents/"
# The outer executable's macOS seal includes this gate, so hashing it here
# would be circular. Bind the engine resources; macOS seals the outer app.
FILES = (
    "Contents/Resources/localmaxxing-runtime-core/localmaxxing-runtime",
    HELPER + "MacOS/LocalMaxxingRuntimeWasiPythonService",
    HELPER + "Resources/python/cpython-3.13.15-wasip1.wasm",
    HELPER + "Resources/python/python-wasi-capabilities-v1.json",
    HELPER + "Resources/python/python-wasi-host-abi-v1.json",
)


def _hashes(bundle):
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("python_developer_bundle_invalid")
    result = {}
    for relative in FILES:
        path = bundle / relative
        if path.resolve(strict=True) != bundle.resolve() / relative or not path.is_file():
            raise ValueError("python_developer_resource_unsafe")
        with path.open("rb") as stream:
            result[relative] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def developer_execution_gate(bundle):
    resources = _hashes(bundle)
    return {"schema_version": 1, "status": "developer", "v2_python_execution": "enabled",
            "helper_composed": True, "public_release": False, "resources": resources,
            "capability_manifest_sha256": resources[FILES[3]]}


def validate_developer_execution_gate(gate_path, capability_manifest_sha256):
    gate_path = Path(gate_path)
    if gate_path.is_symlink() or gate_path.stat().st_size > 16384:
        raise ValueError("python_developer_gate_invalid")
    bundle = gate_path.parents[3]
    if gate_path != bundle / GATE_RELATIVE:
        raise ValueError("python_developer_gate_location_invalid")
    value = json.loads(gate_path.read_text())
    if (value != developer_execution_gate(bundle)
            or value["capability_manifest_sha256"] != capability_manifest_sha256):
        raise ValueError("python_developer_resources_changed")
    return "developer", "enabled"
