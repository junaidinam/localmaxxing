from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3

import pytest

from localmaxxing_lmxapp.generated_app_profiles import PythonHandlerWebRuntimePlan
from localmaxxing_runtime_core import generated_app_data as data_module
from localmaxxing_runtime_core.generated_app_data import (
    GeneratedAppDataError,
    prepare_python_handler_data,
    python_handler_data_directory,
)
from localmaxxing_runtime_core.generated_app_runtime import PreparedGeneratedAppRuntime
from localmaxxing_runtime_core.runtime_trust import (
    PYTHON_HANDLER_PROFILE,
    RuntimePackageEvidence,
    derive_v2_effective_app_identity,
    evaluate_runtime_trust,
)


IDENTITY_A = "runtime-app-" + "a" * 64
IDENTITY_B = "runtime-app-" + "b" * 64
APP_ID = "com.localmaxxing.generated.sameid"
PUBLISHER_A = "d" * 64
PUBLISHER_B = "9" * 64
DERIVED_IDENTITY_A = derive_v2_effective_app_identity(PUBLISHER_A, APP_ID)
DERIVED_IDENTITY_B = derive_v2_effective_app_identity(PUBLISHER_B, APP_ID)


class _Plan:
    app_id = APP_ID
    data_schema_version = 1
    data_migrations: tuple[str, ...] = ()

    def __init__(self, publisher_identity_sha256: str = PUBLISHER_A) -> None:
        self.runtime = PythonHandlerWebRuntimePlan(
            kind="python_handler_web",
            launch_mode="runtime_brokered_helper",
            resource_transport="app-resource",
            navigation_policy="packaged-content-only",
            content_root="content/static",
            entry_path="content/static/index.html",
            frontend_asset_paths=(
                "content/static/lmx-client.js",
                "content/static/styles.css",
            ),
            network_policy="none",
            filesystem_policy="runtime-brokered-only",
            file_grants=(),
            handler_entry_path="handler/main.py",
            handler_source_paths=(),
            handler_methods=("notes.put",),
            required_python_modules=("json",),
            required_runtime_services=("handler.invoke.v1",),
            bridge_profile="window-lmx-call-v1",
            bridge_client_path="content/static/lmx-client.js",
            bridge_client_sha256="2" * 64,
            helper_transport="bounded-ipc-v1",
            helper_network_policy="none",
            python_capability_manifest_sha256="c" * 64,
            minimum_runtime_version="2.0.0",
            publisher_identity_sha256=publisher_identity_sha256,
            adoption_policy="per-install-or-explicit-adoption-v1",
            signature_algorithm="ed25519-v1",
            data_mode="runtime-sqlite-v1",
            migration_policy="forward-only-transactional-v1",
        )

    @staticmethod
    def digest() -> str:
        return "e" * 64


def runtime(
    tmp_path: Path, *, publisher_identity_sha256: str = PUBLISHER_A
) -> PreparedGeneratedAppRuntime:
    cache = (tmp_path / "cache").resolve()
    content = cache / "content"
    content.mkdir(parents=True, exist_ok=True)
    entry = content / "content" / "static" / "index.html"
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text("<!doctype html>", encoding="utf-8")
    artifact = (tmp_path / "app.lmxapp").resolve()
    artifact.write_bytes(b"fixture")
    return PreparedGeneratedAppRuntime(
        canonical_artifact_path=artifact,
        artifact_sha256="f" * 64,
        cache_path=cache,
        cache_manifest_sha256="1" * 64,
        content_root_path=content,
        entry_path=entry,
        cache_reused=False,
        plan=_Plan(publisher_identity_sha256),  # type: ignore[arg-type]
        security_report=None,  # type: ignore[arg-type]
    )


def admitted_trust(publisher_identity_sha256: str):
    return evaluate_runtime_trust(
        RuntimePackageEvidence(
            artifact_sha256="f" * 64,
            app_id=APP_ID,
            runtime_profile=PYTHON_HANDLER_PROFILE,
            integrity_valid=True,
            signature_status="recognized",
            signature_valid=True,
            publisher_identity_sha256=publisher_identity_sha256,
        ),
        executable_release_capability=True,
    )


def test_v2_data_directories_are_effective_identity_keyed(tmp_path: Path) -> None:
    root = (tmp_path / "data").resolve()
    first = python_handler_data_directory(IDENTITY_A, data_root=root)
    second = python_handler_data_directory(IDENTITY_B, data_root=root)

    assert first == root / "apps" / IDENTITY_A / "data"
    assert second == root / "apps" / IDENTITY_B / "data"
    assert first != second
    with pytest.raises(GeneratedAppDataError, match="effective_app_identity"):
        python_handler_data_directory(
            "com.localmaxxing.generated.sameid", data_root=root
        )


def test_v2_prepare_binds_sidecar_and_sqlite_to_effective_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared_runtime = runtime(tmp_path)
    monkeypatch.setattr(data_module, "revalidate_generated_app_cache", lambda *_a, **_k: None)
    with pytest.raises(GeneratedAppDataError, match="effective_app_identity_mismatch"):
        prepare_python_handler_data(
            prepared_runtime,
            effective_app_identity=IDENTITY_A,
            trust_decision=admitted_trust(PUBLISHER_A),
            data_root=(tmp_path / "wrong-data").resolve(),
        )
    prepared = prepare_python_handler_data(
        prepared_runtime,
        effective_app_identity=DERIVED_IDENTITY_A,
        trust_decision=admitted_trust(PUBLISHER_A),
        data_root=(tmp_path / "data").resolve(),
    )

    metadata = json.loads(prepared.metadata_path.read_text(encoding="utf-8"))
    with sqlite3.connect(prepared.database_path) as connection:
        binding = dict(
            connection.execute(
                "SELECT key, value FROM _localmaxxing_data_identity"
            ).fetchall()
        )

    assert metadata["schema_version"] == 2
    assert metadata["effective_app_identity"] == DERIVED_IDENTITY_A
    assert metadata["publisher_identity_sha256"] == PUBLISHER_A
    assert metadata["python_capability_manifest_sha256"] == "c" * 64
    assert binding == {
        "effective_app_identity": DERIVED_IDENTITY_A,
        "publisher_identity_sha256": PUBLISHER_A,
    }


def test_v2_migration_cannot_modify_runtime_identity_metadata() -> None:
    with pytest.raises(GeneratedAppDataError, match="reserved_table"):
        data_module._migration_statements(
            "DROP TABLE _localmaxxing_data_identity;",
            field="migrations/002-break-identity.sql",
        )


def test_copied_v2_database_cannot_be_adopted_by_another_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared_runtime = runtime(tmp_path)
    monkeypatch.setattr(data_module, "revalidate_generated_app_cache", lambda *_a, **_k: None)
    root = (tmp_path / "data").resolve()
    first = prepare_python_handler_data(
        prepared_runtime,
        effective_app_identity=DERIVED_IDENTITY_A,
        trust_decision=admitted_trust(PUBLISHER_A),
        data_root=root,
    )
    second_runtime = runtime(
        tmp_path, publisher_identity_sha256=PUBLISHER_B
    )
    second_dir = python_handler_data_directory(DERIVED_IDENTITY_B, data_root=root)
    shutil.copy2(first.database_path, second_dir / first.database_path.name)

    with pytest.raises(GeneratedAppDataError, match="identity_binding_mismatch"):
        prepare_python_handler_data(
            second_runtime,
            effective_app_identity=DERIVED_IDENTITY_B,
            trust_decision=admitted_trust(PUBLISHER_B),
            data_root=root,
        )


def test_v1_data_directory_contract_remains_raw_app_id_compatible(
    tmp_path: Path,
) -> None:
    selected = data_module.generated_app_data_directory(
        "com.localmaxxing.generated.legacy", data_root=(tmp_path / "data").resolve()
    )
    assert selected.name == "com.localmaxxing.generated.legacy"


def test_v2_trust_derives_identity_from_signer_and_stays_release_gated() -> None:
    app_id = "com.localmaxxing.generated.sameid"
    first = derive_v2_effective_app_identity("a" * 64, app_id)
    second = derive_v2_effective_app_identity("b" * 64, app_id)
    evidence = RuntimePackageEvidence(
        artifact_sha256="f" * 64,
        app_id=app_id,
        runtime_profile=PYTHON_HANDLER_PROFILE,
        integrity_valid=True,
        signature_status="recognized",
        signature_valid=True,
        publisher_identity_sha256="a" * 64,
    )

    blocked = evaluate_runtime_trust(evidence)
    admitted = evaluate_runtime_trust(evidence, executable_release_capability=True)

    assert first != second
    assert blocked.allowed is False
    assert blocked.code == "lmxapp_executable_sandbox_unproven"
    assert admitted.allowed is True
    assert admitted.effective_app_identity == first
    assert admitted.effective_publisher == "publisher-sha256:" + "a" * 64
