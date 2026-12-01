from __future__ import annotations

from pathlib import Path

import pytest

from localmaxxing_lmxflow.document import canonical_json_bytes, read_lmxflow
from localmaxxing_lmxflow.schema import LMXFlowValidationError


ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "conformance/v1"


def test_all_valid_fixtures_round_trip_exact_bytes() -> None:
    fixtures = sorted((CORPUS / "valid").glob("*.lmxflow"))
    assert fixtures
    for fixture in fixtures:
        document = read_lmxflow(fixture)
        assert canonical_json_bytes(document.spec) == fixture.read_bytes()


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("duplicate-keys.lmxflow", "duplicate_json_key"),
        ("traversal-path.lmxflow", "unsafe_relative_path"),
        ("unknown-node.lmxflow", "unknown_node_type"),
    ],
)
def test_invalid_fixtures_fail_with_primary_error(name: str, code: str) -> None:
    with pytest.raises(LMXFlowValidationError) as captured:
        read_lmxflow(CORPUS / "invalid" / name)
    assert captured.value.code == code
