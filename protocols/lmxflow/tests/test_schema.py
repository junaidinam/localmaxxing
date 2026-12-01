from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import jsonschema
import pytest

from localmaxxing_lmxflow.schema import (
    LMXFlowValidationError,
    MAX_DOCUMENT_DEPTH,
    MAX_NODES,
    NODE_REGISTRY,
    WorkflowSpec,
    validate_json_tree,
)


ROOT = Path(__file__).resolve().parents[1]


def valid_document() -> dict[str, object]:
    return {
        "format": "lmxflow",
        "schema_version": 1,
        "workflow_id": "basic-folder-flow",
        "version": "1.0.0",
        "name": "Basic Folder Flow",
        "description": "Read one selected text file and publish a receipt.",
        "capabilities": {
            "filesystem": {"read": ["inputs/**"], "write": []},
            "models": ["local"],
            "network": "none",
        },
        "inputs": [
            {
                "id": "source",
                "type": "file",
                "required": True,
                "description": "A text file beneath the selected folder.",
                "options": [],
            }
        ],
        "outputs": [
            {
                "id": "result",
                "type": "receipt",
                "description": "Digest-bound run receipt.",
                "node_id": "publish",
                "port": "receipt",
            }
        ],
        "nodes": [
            {
                "id": "source",
                "type": "input.file",
                "needs": [],
                "capabilities": [],
                "inputs": {},
                "outputs": {"path": "file"},
                "config": {"input_id": "source"},
                "timeout_seconds": 30,
                "max_attempts": 1,
                "idempotency": "pure",
            },
            {
                "id": "read",
                "type": "files.read_text",
                "needs": ["source"],
                "capabilities": ["files.read"],
                "inputs": {"path": "$node.source.path"},
                "outputs": {"text": "text"},
                "config": {"max_bytes": 65536},
                "timeout_seconds": 30,
                "max_attempts": 2,
                "idempotency": "read_only",
            },
            {
                "id": "publish",
                "type": "output.receipt",
                "needs": ["read"],
                "capabilities": [],
                "inputs": {"value": "$node.read.text"},
                "outputs": {"receipt": "receipt"},
                "config": {"output_id": "result"},
                "timeout_seconds": 30,
                "max_attempts": 1,
                "idempotency": "pure",
            },
        ],
        "routing": {
            "default_model_route": "local",
            "max_local_strategies": 2,
            "frontier_after_failures": 1,
        },
        "budget": {
            "max_run_seconds": 300,
            "max_model_calls": 0,
            "max_frontier_calls": 0,
            "max_input_bytes": 1048576,
            "max_output_bytes": 1048576,
            "max_collection_items": 100,
        },
        "acceptance": {"case_ids": ["basic"], "verifier_sha256": "a" * 64},
        "provenance": {
            "compiler": "localmaxxing",
            "compiler_version": "0.1.0",
            "source_sha256": "b" * 64,
        },
    }


def valid_write_document() -> dict[str, object]:
    value = valid_document()
    value["capabilities"]["filesystem"]["write"] = ["outputs/**"]  # type: ignore[index]
    value["nodes"][-1] = {  # type: ignore[index]
        "id": "publish",
        "type": "files.write_text",
        "needs": ["read"],
        "capabilities": ["files.write"],
        "inputs": {"text": "$node.read.text"},
        "outputs": {"file": "file"},
        "config": {"path": "outputs/result.txt", "replace": True},
        "timeout_seconds": 30,
        "max_attempts": 2,
        "idempotency": "replaceable_write",
    }
    value["outputs"] = [
        {
            "id": "result",
            "type": "file",
            "description": "Written result.",
            "node_id": "publish",
            "port": "file",
            "path": "outputs/result.txt",
        }
    ]
    return value


def assert_error(value: object, code: str, field: str) -> None:
    with pytest.raises(LMXFlowValidationError) as captured:
        WorkflowSpec.from_mapping(value)
    assert captured.value.code == code
    assert captured.value.field == field


def test_python_types_and_json_schema_accept_same_valid_document() -> None:
    value = valid_document()
    spec = WorkflowSpec.from_mapping(value)
    schema = json.loads((ROOT / "schemas/v1/lmxflow.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(value)
    assert spec.to_dict() == value


def test_node_registry_is_finite_and_contains_no_executable_surface() -> None:
    assert len(NODE_REGISTRY) == 25
    forbidden = ("shell", "code", "html", "network", "watch", "schedule", "plugin")
    assert not any(term in node_type for term in forbidden for node_type in NODE_REGISTRY)
    assert all(definition.input_ports is not None for definition in NODE_REGISTRY.values())
    assert all(definition.output_ports for definition in NODE_REGISTRY.values())
    assert all(definition.idempotency for definition in NODE_REGISTRY.values())


def test_unknown_top_level_field_fails_closed() -> None:
    value = valid_document()
    value["surprise"] = True
    assert_error(value, "unknown_field", "surprise")


@pytest.mark.parametrize("node_type", ["shell.run", "code.python", "network.fetch", "html.app"])
def test_unknown_or_executable_node_types_fail_closed(node_type: str) -> None:
    value = valid_document()
    value["nodes"][0]["type"] = node_type  # type: ignore[index]
    assert_error(value, "unknown_node_type", "nodes[0].type")


def test_unknown_capability_fails_closed() -> None:
    value = valid_document()
    value["nodes"][0]["capabilities"] = ["filesystem.everything"]  # type: ignore[index]
    assert_error(value, "unknown_capability", "nodes[0].capabilities[0]")


@pytest.mark.parametrize("path", ["/tmp/result.txt", "../result.txt", "outputs/../../secret", "C:/secret"])
def test_absolute_and_traversal_paths_are_rejected(path: str) -> None:
    value = valid_write_document()
    value["nodes"][-1]["config"]["path"] = path  # type: ignore[index]
    assert_error(value, "unsafe_relative_path", "nodes[2].config.path")


def test_sensitive_paths_are_rejected() -> None:
    value = valid_write_document()
    value["nodes"][-1]["config"]["path"] = ".ssh/result.txt"  # type: ignore[index]
    assert_error(value, "sensitive_path_rejected", "nodes[2].config.path")


def test_single_segment_write_pattern_does_not_cover_nested_output() -> None:
    value = valid_write_document()
    value["capabilities"]["filesystem"]["write"] = ["outputs/*"]  # type: ignore[index]
    value["nodes"][-1]["config"]["path"] = "outputs/nested/result.txt"  # type: ignore[index]
    value["outputs"][0]["path"] = "outputs/nested/result.txt"  # type: ignore[index]
    assert_error(value, "write_path_not_declared", "nodes[2].config.path")


def test_node_capabilities_must_match_registry_and_document() -> None:
    value = valid_document()
    value["nodes"][1]["capabilities"] = []  # type: ignore[index]
    assert_error(value, "node_capabilities_mismatch", "nodes[1].capabilities")

    value = valid_document()
    value["capabilities"]["filesystem"]["read"] = []  # type: ignore[index]
    assert_error(value, "capability_not_declared", "nodes[1].capabilities[0]")


def test_typed_port_mismatch_is_rejected() -> None:
    value = valid_document()
    value["nodes"][1]["inputs"]["path"] = "$node.source.missing"  # type: ignore[index]
    assert_error(value, "unknown_node_port", "nodes[1].inputs.path")


def test_implicit_dependency_is_rejected() -> None:
    value = valid_document()
    value["nodes"][1]["needs"] = []  # type: ignore[index]
    assert_error(value, "undeclared_dependency", "nodes[1].inputs.path")


def test_cycles_are_rejected() -> None:
    value = valid_document()
    value["nodes"][0]["needs"] = ["publish"]  # type: ignore[index]
    assert_error(value, "cyclic_graph", "nodes")


def test_unbounded_node_graph_is_rejected_before_semantics() -> None:
    value = valid_document()
    value["nodes"] = [deepcopy(value["nodes"][0]) for _ in range(MAX_NODES + 1)]  # type: ignore[index]
    assert_error(value, "list_too_large", "nodes")


def test_floating_point_values_are_rejected() -> None:
    value = valid_document()
    value["budget"]["max_run_seconds"] = 1.5  # type: ignore[index]
    assert_error(value, "floating_point_number_rejected", "budget.max_run_seconds")


def test_excessive_nesting_is_rejected() -> None:
    value: object = "end"
    for _ in range(MAX_DOCUMENT_DEPTH + 1):
        value = {"level": value}
    with pytest.raises(LMXFlowValidationError) as captured:
        validate_json_tree(value)
    assert captured.value.code == "nesting_too_deep"


def test_frontier_route_requires_declared_capability_and_budget() -> None:
    value = valid_document()
    value["routing"]["default_model_route"] = "local_then_frontier"  # type: ignore[index]
    assert_error(value, "routing_capability_missing", "routing.default_model_route")


def test_model_node_has_explicit_content_ceilings() -> None:
    definition = NODE_REGISTRY["model.local_then_frontier"]
    assert {"max_input_chars", "max_output_chars"} <= set(definition.config)
    assert definition.capabilities == ("model.local", "model.frontier")
    assert definition.idempotency == "external_effect"
