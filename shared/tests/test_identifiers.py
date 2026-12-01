from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import re

import pytest

from localmaxxing_shared import (
    WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION,
    IdentifierError,
    WorkflowAuthoringIdentity,
    derive_workflow_compiler_request_id,
    parse_client_request_id,
    parse_workflow_compiler_request_id,
)


def _uuid_with_leading_nibble(nibble: str) -> str:
    return f"{nibble}1234567-89ab-4cde-8f01-23456789abcd"


@pytest.mark.parametrize("nibble", tuple("0123456789abcdef"))
def test_every_uuid_leading_nibble_derives_an_atlas_identifier(nibble: str) -> None:
    client_request_id = _uuid_with_leading_nibble(nibble)

    identity = WorkflowAuthoringIdentity.from_client_request_id(client_request_id)

    assert identity.client_request_id == client_request_id
    assert re.fullmatch(r"workflow-[0-9a-f]{64}", identity.compiler_request_id)
    assert parse_workflow_compiler_request_id(identity.compiler_request_id) == (
        identity.compiler_request_id
    )


def test_client_request_id_is_opaque_and_derivation_is_deterministic() -> None:
    mixed_case = "A1234567-MiXeD.Token:Value"

    assert parse_client_request_id(mixed_case) == mixed_case
    first = derive_workflow_compiler_request_id(mixed_case)
    second = derive_workflow_compiler_request_id(mixed_case)

    assert first == second
    assert first != derive_workflow_compiler_request_id(mixed_case.lower())
    assert first != f"workflow-{hashlib.sha256(mixed_case.encode('ascii')).hexdigest()}"


@pytest.mark.parametrize(
    "value",
    (
        None,
        b"abcdefgh",
        "",
        "abcdefg",
        "a" * 129,
        "-abcdefg",
        " abcdefgh",
        "abcdefgh ",
        "abcd/efgh",
        "abcdéfgh",
    ),
)
def test_malformed_client_request_ids_fail_with_exact_field(value: object) -> None:
    with pytest.raises(IdentifierError) as caught:
        parse_client_request_id(value, field="request_id")

    assert caught.value.reason == "client_request_id_invalid"
    assert caught.value.field == "request_id"


@pytest.mark.parametrize(
    "value",
    (
        None,
        b"workflow-abc",
        "",
        "0workflow-abc",
        "Workflow-abc",
        "workflow--abc",
        "workflow-abc-",
        "workflow_é",
        "a" * 129,
    ),
)
def test_compiler_request_id_enforces_atlas_grammar(value: object) -> None:
    with pytest.raises(IdentifierError) as caught:
        parse_workflow_compiler_request_id(value)

    assert caught.value.reason == "compiler_request_id_invalid"
    assert caught.value.field == "compiler_request_id"


def test_identity_is_immutable_and_rejects_identity_drift() -> None:
    identity = WorkflowAuthoringIdentity.from_client_request_id(
        "01234567-89ab-4cde-8f01-23456789abcd"
    )

    with pytest.raises(FrozenInstanceError):
        identity.client_request_id = "different"  # type: ignore[misc]
    with pytest.raises(IdentifierError) as caught:
        WorkflowAuthoringIdentity(
            client_request_id=identity.client_request_id,
            compiler_request_id="workflow-not-the-derived-digest",
        )

    assert caught.value.reason == "compiler_request_id_mismatch"
    assert caught.value.field == "compiler_request_id"


def test_legacy_mapping_preserves_digit_leading_request_id_without_mutation() -> None:
    legacy = {
        "request_id": "01234567-89ab-4cde-8f01-23456789abcd",
        "status": "failed",
    }
    before = dict(legacy)

    identity = WorkflowAuthoringIdentity.from_mapping(legacy)

    assert legacy == before
    assert identity.client_request_id == legacy["request_id"]
    assert identity.compiler_request_id == derive_workflow_compiler_request_id(
        legacy["request_id"]
    )
    assert identity.protocol_version == WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION


def test_current_mapping_round_trips_and_validates_supplied_compiler_id() -> None:
    identity = WorkflowAuthoringIdentity.from_client_request_id(
        "A1234567-89ab-4cde-8f01-23456789abcd"
    )

    assert identity.to_dict()["identity_protocol_version"] == 1
    assert "protocol_version" not in identity.to_dict()
    assert WorkflowAuthoringIdentity.from_mapping(identity.to_dict()) == identity

    drifted = identity.to_dict()
    drifted["compiler_request_id"] = derive_workflow_compiler_request_id(
        "B1234567-89ab-4cde-8f01-23456789abcd"
    )
    with pytest.raises(IdentifierError, match="compiler_request_id_mismatch"):
        WorkflowAuthoringIdentity.from_mapping(drifted)

    missing_value = identity.to_dict()
    missing_value["compiler_request_id"] = None
    with pytest.raises(IdentifierError) as caught:
        WorkflowAuthoringIdentity.from_mapping(missing_value)
    assert caught.value.reason == "compiler_request_id_invalid"
    assert caught.value.field == "compiler_request_id"


def test_legacy_fallback_can_be_disabled() -> None:
    with pytest.raises(IdentifierError) as caught:
        WorkflowAuthoringIdentity.from_mapping(
            {"request_id": "01234567-89ab-4cde-8f01-23456789abcd"},
            allow_legacy_request_id=False,
        )

    assert caught.value.reason == "client_request_id_invalid"
    assert caught.value.field == "client_request_id"


@pytest.mark.parametrize("protocol_version", (0, 2, True, "1"))
def test_identity_rejects_unsupported_protocol_versions(
    protocol_version: object,
) -> None:
    with pytest.raises(IdentifierError) as caught:
        WorkflowAuthoringIdentity.from_mapping(
            {
                "identity_protocol_version": protocol_version,
                "client_request_id": "01234567-89ab-4cde-8f01-23456789abcd",
            }
        )

    assert caught.value.reason == "identity_protocol_version_unsupported"
    assert caught.value.field == "identity_protocol_version"


def test_mapping_reads_protocol_version_alias_but_rejects_conflicts() -> None:
    legacy_alias = {
        "protocol_version": 1,
        "client_request_id": "01234567-89ab-4cde-8f01-23456789abcd",
    }

    assert WorkflowAuthoringIdentity.from_mapping(legacy_alias).protocol_version == 1

    with pytest.raises(IdentifierError) as caught:
        WorkflowAuthoringIdentity.from_mapping(
            {
                **legacy_alias,
                "identity_protocol_version": 1,
                "protocol_version": 2,
            }
        )
    assert caught.value.reason == "identity_protocol_version_conflict"
    assert caught.value.field == "identity_protocol_version"
