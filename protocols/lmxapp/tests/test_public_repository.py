from __future__ import annotations

import json
from pathlib import Path

from localmaxxing_lmxapp.lmxapp_conformance import inspect_lmxapp


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
ROOT = (
    PACKAGE_ROOT
    if (PACKAGE_ROOT / "tests/fixtures/lmxapp-v1").is_dir()
    else Path(__file__).resolve().parents[3]
)


def test_golden_static_and_python_documents_have_expected_public_policy() -> None:
    static = inspect_lmxapp(
        ROOT / "tests/fixtures/lmxapp-v1/valid-static.lmxapp"
    )
    python = inspect_lmxapp(
        ROOT / "tests/fixtures/lmxapp-v1/valid-python.lmxapp"
    )
    assert static.valid is True
    assert static.payload["runtime_compatibility"]["public_execution"] == (
        "static-policy-eligible"
    )
    assert python.valid is True
    assert python.payload["runtime_compatibility"]["public_execution"] == "denied"


def test_conformance_recipe_sets_are_closed() -> None:
    base = PACKAGE_ROOT / "conformance/v1"
    for kind in ("valid", "invalid"):
        cases = json.loads((base / kind / "cases.json").read_text())["cases"]
        expected = json.loads(
            (base / kind / "expected-results.json").read_text()
        )["results"]
        assert {row["id"] for row in cases} == set(expected)
