from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from localmaxxing_lmxflow.cli import main
from localmaxxing_lmxflow.document import (
    build_lmxflow_bytes,
    build_lmxflow_file,
    canonical_json_bytes,
    load_lmxflow_bytes,
    read_lmxflow,
)
from localmaxxing_lmxflow.schema import (
    LMXFlowValidationError,
    MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_DEPTH,
)


ROOT = Path(__file__).resolve().parents[1]
VALID = ROOT / "conformance/v1/valid/basic-folder-flow.lmxflow"


def error_code(data: bytes) -> str:
    with pytest.raises(LMXFlowValidationError) as captured:
        load_lmxflow_bytes(data)
    return captured.value.code


def test_golden_document_is_canonical_and_digest_covers_whole_file() -> None:
    data = VALID.read_bytes()
    document = load_lmxflow_bytes(data)
    assert canonical_json_bytes(document.spec) == data
    assert build_lmxflow_bytes(document.spec) == data
    assert document.sha256 == hashlib.sha256(data).hexdigest()
    assert document.size_bytes == len(data)


def test_noncanonical_bytes_are_rejected() -> None:
    value = json.loads(VALID.read_text(encoding="utf-8"))
    compact = json.dumps(value, separators=(",", ":")).encode("utf-8")
    assert error_code(compact) == "non_canonical_document"


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"\xef\xbb\xbf{}", "bom_rejected"),
        (b'{"format":/* comment */"lmxflow"}', "invalid_json"),
        (b'{"x":1,"x":2}', "duplicate_json_key"),
        (b'{"x":NaN}', "non_finite_json_number"),
        (b'{"x":Infinity}', "non_finite_json_number"),
        (b'{"x":1.5}', "floating_point_number_rejected"),
        (b"\xff", "invalid_utf8"),
        (b'{"format":"\\ud800"}', "invalid_unicode_scalar"),
    ],
)
def test_malformed_transport_forms_have_stable_errors(data: bytes, code: str) -> None:
    assert error_code(data) == code


def test_document_size_and_depth_are_bounded() -> None:
    assert error_code(b" " * (MAX_DOCUMENT_BYTES + 1)) == "document_too_large"
    value: object = "end"
    for _ in range(MAX_DOCUMENT_DEPTH + 1):
        value = {"level": value}
    data = json.dumps(value).encode("utf-8")
    assert error_code(data) == "nesting_too_deep"


def test_yaml_build_is_deterministic_and_binds_exact_source_digest(tmp_path: Path) -> None:
    value = json.loads(VALID.read_text(encoding="utf-8"))
    del value["provenance"]["source_sha256"]
    source = tmp_path / "workflow.yaml"
    source.write_text(yaml.safe_dump(value, sort_keys=False), encoding="utf-8")
    first = tmp_path / "first.lmxflow"
    second = tmp_path / "second.lmxflow"

    first_document = build_lmxflow_file(source, first)
    second_document = build_lmxflow_file(source, second)

    assert first.read_bytes() == second.read_bytes()
    assert first_document.sha256 == second_document.sha256
    assert first_document.spec.provenance.source_sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
    assert read_lmxflow(first).sha256 == first_document.sha256


def test_yaml_builder_rejects_duplicate_keys(tmp_path: Path) -> None:
    source = tmp_path / "workflow.yaml"
    source.write_text("format: lmxflow\nformat: lmxflow\n", encoding="utf-8")
    with pytest.raises(LMXFlowValidationError) as captured:
        build_lmxflow_file(source, tmp_path / "bad.lmxflow")
    assert captured.value.code == "duplicate_source_key"
    assert captured.value.field == "format"


def test_builder_requires_known_source_and_output_extensions(tmp_path: Path) -> None:
    source = tmp_path / "workflow.txt"
    source.write_text("{}", encoding="utf-8")
    with pytest.raises(LMXFlowValidationError) as captured:
        build_lmxflow_file(source, tmp_path / "flow.lmxflow")
    assert captured.value.code == "unsupported_source_format"

    source = tmp_path / "workflow.json"
    source.write_text("{}", encoding="utf-8")
    with pytest.raises(LMXFlowValidationError) as captured:
        build_lmxflow_file(source, tmp_path / "flow.json")
    assert captured.value.code == "lmxflow_extension_required"


def test_reader_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.lmxflow"
    target.write_bytes(VALID.read_bytes())
    link = tmp_path / "link.lmxflow"
    link.symlink_to(target)
    with pytest.raises(LMXFlowValidationError) as captured:
        read_lmxflow(link)
    assert captured.value.code == "symlink_document_rejected"


def test_default_inspection_minimizes_content() -> None:
    document = read_lmxflow(VALID)
    inspection = document.inspection()
    encoded = json.dumps(inspection)
    assert inspection["node_count"] == 3
    assert inspection["sha256"] == document.sha256
    assert "content" not in inspection
    assert "$node.source.path" not in encoded
    assert "max_bytes" not in encoded


def test_cli_validate_and_inspect_emit_structured_records(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", str(VALID)]) == 0
    validate_record = json.loads(capsys.readouterr().out)
    assert validate_record["ok"] is True
    assert validate_record["command"] == "validate"

    assert main(["inspect", str(VALID)]) == 0
    inspect_record = json.loads(capsys.readouterr().out)
    assert inspect_record["ok"] is True
    assert "content" not in inspect_record


def test_cli_error_is_structured_and_uses_nonzero_exit(capsys: pytest.CaptureFixture[str]) -> None:
    invalid = ROOT / "conformance/v1/invalid/duplicate-keys.lmxflow"
    assert main(["validate", str(invalid)]) == 2
    record = json.loads(capsys.readouterr().err)
    assert record == {
        "error": {"code": "duplicate_json_key", "field": "format"},
        "ok": False,
    }
