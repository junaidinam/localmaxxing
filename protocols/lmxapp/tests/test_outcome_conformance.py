from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[3]


def test_v2_schemas_and_recipe_catalogs_are_valid_json() -> None:
    schema_root = ROOT / "protocols/lmxapp/schemas/lmxapp/v2"
    for path in sorted(schema_root.glob("*.json")):
        value = json.loads(path.read_text(encoding="utf-8"))
        if path.name.endswith("schema.json"):
            Draft202012Validator.check_schema(value)
    recipe_root = ROOT / "protocols/lmxapp/conformance/v2"
    valid = json.loads((recipe_root / "valid/cases.json").read_text(encoding="utf-8"))
    invalid = json.loads((recipe_root / "invalid/cases.json").read_text(encoding="utf-8"))
    assert valid["schema_version"] == invalid["schema_version"] == 2
    assert len({item["id"] for item in valid["cases"]}) == len(valid["cases"])
    assert len({item["id"] for item in invalid["cases"]}) == len(invalid["cases"])


def test_v1_and_v2_error_registries_have_disjoint_public_codes() -> None:
    v1 = json.loads(
        (ROOT / "protocols/lmxapp/schemas/lmxapp/v1/error-codes.json").read_text(encoding="utf-8")
    )
    v2 = json.loads(
        (ROOT / "protocols/lmxapp/schemas/lmxapp/v2/error-codes.json").read_text(encoding="utf-8")
    )
    assert {item["code"] for item in v1["errors"]}.isdisjoint(
        {item["code"] for item in v2["errors"]}
    )
