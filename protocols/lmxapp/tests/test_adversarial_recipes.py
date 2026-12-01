from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from localmaxxing_lmxapp.lmxapp_conformance import inspect_lmxapp


PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def test_public_invalid_recipe_catalog_names_required_attack_classes() -> None:
    cases = json.loads(
        (
            PACKAGE_ROOT / "conformance/v1/invalid/cases.json"
        ).read_text()
    )["cases"]
    ids = {row["id"] for row in cases}
    assert {
        "absolute-path",
        "parent-traversal",
        "symlink-member",
        "duplicate-member",
        "case-collision",
        "declared-quota",
        "digest-tamper",
        "forged-data-identity",
        "forged-signer-identity",
    } <= ids


def test_generated_app_v2_conformance_family_is_distinct_and_trust_complete() -> None:
    valid = json.loads(
        (
            PACKAGE_ROOT / "conformance/generated-app-v2/valid/cases.json"
        ).read_text(encoding="utf-8")
    )
    invalid = json.loads(
        (
            PACKAGE_ROOT / "conformance/generated-app-v2/invalid/cases.json"
        ).read_text(encoding="utf-8")
    )
    outcome = json.loads(
        (PACKAGE_ROOT / "conformance/v2/valid/cases.json").read_text(
            encoding="utf-8"
        )
    )

    assert valid["family"] == invalid["family"] == "generated-app-v2"
    assert "family" not in outcome
    valid_ids = {row["id"] for row in valid["cases"]}
    invalid_ids = {row["id"] for row in invalid["cases"]}
    assert {
        "ephemeral-handler-candidate",
        "sqlite-migration-candidate",
        "structural-signature-only",
        "deterministic-rebuild",
    } <= valid_ids
    assert {
        "missing-publisher-envelope",
        "stale-package-identity",
        "stale-signing-request",
        "stale-signing-result",
        "publisher-identity-mismatch",
        "capability-digest-mismatch",
        "undeclared-frontend-asset",
        "undeclared-handler-source",
        "forbidden-interpreter",
        "forbidden-virtualenv-cache",
        "forbidden-mutable-database",
        "forbidden-native-member",
        "embedded-product-ready",
    } <= invalid_ids


def test_invalid_zip_and_traversal_member_fail_without_extraction(
    tmp_path: Path,
) -> None:
    invalid = tmp_path / "invalid.lmxapp"
    invalid.write_bytes(b"not a zip")
    assert inspect_lmxapp(invalid).payload["error"]["code"] == (
        "LMXAPP-E-ZIP-INVALID"
    )

    output = BytesIO()
    with ZipFile(output, "w", compression=ZIP_STORED) as archive:
        item = ZipInfo("../outside.txt", date_time=(1980, 1, 1, 0, 0, 0))
        item.create_system = 3
        item.external_attr = 0o100644 << 16
        archive.writestr(item, b"outside")
        archive.comment = b"LocalMaxxing generated app v1"
    traversal = tmp_path / "traversal.lmxapp"
    traversal.write_bytes(output.getvalue())
    assert inspect_lmxapp(traversal).payload["error"]["code"] == (
        "LMXAPP-E-ZIP-MEMBER-PATH"
    )
    assert not (tmp_path / "outside.txt").exists()
