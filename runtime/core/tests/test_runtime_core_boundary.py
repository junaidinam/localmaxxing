from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys

from localmaxxing_runtime_core import (
    RuntimePackageEvidence,
    RuntimeUpdateMetadata,
    evaluate_runtime_trust,
    evaluate_runtime_update,
)


PACKAGE = Path(__file__).resolve().parents[1] / "src/localmaxxing_runtime_core"
REPOSITORY = Path(__file__).resolve().parents[4]


def test_runtime_core_has_no_studio_or_atlas_imports() -> None:
    imports: set[str] = set()
    for path in PACKAGE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
    assert not {
        name
        for name in imports
        if "studio" in name or "atlas" in name or name.startswith("localmaxxing.")
    }


def test_runtime_core_public_policy_smoke() -> None:
    trust = evaluate_runtime_trust(
        RuntimePackageEvidence(
            artifact_sha256="a" * 64,
            app_id="local.generated.notes",
            runtime_profile="static-web-v1",
            integrity_valid=True,
        )
    )
    update = evaluate_runtime_update(
        RuntimeUpdateMetadata(
            schema_version=1,
            channel="stable",
            version="2.0.0",
            minimum_runtime="1.0.0",
            maximum_runtime="1.9.9",
            package_format_versions=(1,),
            artifact_sha256="b" * 64,
            signed_metadata_valid=True,
        ),
        installed_runtime="1.5.0",
        current_application_version="1.0.0",
        package_format_version=1,
    )
    assert trust.allowed is True
    assert update.update_available is True


def test_complete_runtime_imports_without_integrated_compatibility_package(
    tmp_path: Path,
) -> None:
    roots = [
        REPOSITORY / "products/runtime/core/src",
        REPOSITORY / "products/shared/src",
        REPOSITORY / "protocols/lmxapp/src",
    ]
    modules = [
        "generated_app_activation",
        "generated_app_backend",
        "generated_app_data",
        "generated_app_dispatch",
        "generated_app_gateway",
        "generated_app_open",
        "generated_app_runtime",
        "outcome_activation",
        "runtime_capabilities",
        "runtime_cli",
        "runtime_diagnostics",
        "runtime_lifecycle",
        "runtime_managed_data",
        "python_wasi_broker",
        "python_wasi_service",
        "runtime_trust",
        "runtime_update_policy",
    ]
    script = (
        "import importlib,json,sys;"
        f"sys.path[:0]={json.dumps([str(path) for path in roots])};"
        f"[importlib.import_module('localmaxxing_runtime_core.'+name) for name in {modules!r}];"
        "print(json.dumps(sorted(name for name in sys.modules "
        "if name == 'localmaxxing' or name.startswith('localmaxxing.'))))"
    )

    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == []
