"""Strict data-only LMXFlow v1 schema.

This module validates untrusted workflow descriptions.  It does not resolve a
workspace, read files, invoke a model, or execute a node.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
import re
import unicodedata
from typing import Any


LMXFLOW_FORMAT = "lmxflow"
LMXFLOW_SCHEMA_VERSION = 1
MAX_DOCUMENT_BYTES = 1_048_576
MAX_DOCUMENT_DEPTH = 32
MAX_CONTAINER_ITEMS = 1_024
MAX_STRING_CHARS = 65_536
MAX_NODES = 256
MAX_EDGES = 1_024
MAX_INPUTS = 64
MAX_OUTPUTS = 64

VALUE_TYPES = frozenset(
    {
        "any",
        "boolean",
        "directory",
        "file",
        "files",
        "integer",
        "json",
        "receipt",
        "records",
        "text",
    }
)
INPUT_TYPES = frozenset({"text", "file", "directory", "boolean", "integer", "enum"})
OUTPUT_TYPES = VALUE_TYPES - {"any", "files"}
CAPABILITIES = frozenset({"files.read", "files.write", "model.local", "model.frontier"})
MODEL_ROUTES = frozenset({"local", "frontier", "local_then_frontier"})
IDEMPOTENCY_CLASSES = frozenset(
    {"pure", "read_only", "replaceable_write", "external_effect", "durable_wait"}
)

_IDENTIFIER = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?"
    r"(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PORT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_INPUT_REF = re.compile(r"^\$input\.([a-z][a-z0-9]*(?:[._-][a-z0-9]+)*)$")
_NODE_REF = re.compile(
    r"^\$node\.([a-z][a-z0-9]*(?:[._-][a-z0-9]+)*)\.([a-z][a-z0-9_]{0,63})$"
)
_JSON_POINTER = re.compile(r"^(?:/(?:[^~/]|~[01])*)*$")
_RESERVED_PATH_PARTS = frozenset(
    {".env", ".git", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519"}
)


class LMXFlowValidationError(ValueError):
    """Stable, field-addressed validation failure."""

    def __init__(self, code: str, *, field: str = "", detail: str = "") -> None:
        self.code = code
        self.field = field
        self.detail = detail
        message = code if not field else f"{code}: {field}"
        super().__init__(message)

    def as_dict(self) -> dict[str, str]:
        value = {"code": self.code, "field": self.field}
        if self.detail:
            value["detail"] = self.detail
        return value


@dataclass(frozen=True)
class ConfigRule:
    kind: str
    required: bool = True
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class NodeDefinition:
    input_ports: Mapping[str, tuple[str, ...]]
    output_ports: Mapping[str, str]
    capabilities: tuple[str, ...]
    idempotency: str
    config: Mapping[str, ConfigRule]


def _r(kind: str, **kwargs: Any) -> ConfigRule:
    return ConfigRule(kind, **kwargs)


NODE_REGISTRY: Mapping[str, NodeDefinition] = {
    "input.text": NodeDefinition({}, {"value": "text"}, (), "pure", {"input_id": _r("identifier")}),
    "input.file": NodeDefinition({}, {"path": "file"}, (), "pure", {"input_id": _r("identifier")}),
    "input.directory": NodeDefinition({}, {"path": "directory"}, (), "pure", {"input_id": _r("identifier")}),
    "input.boolean": NodeDefinition({}, {"value": "boolean"}, (), "pure", {"input_id": _r("identifier")}),
    "input.integer": NodeDefinition({}, {"value": "integer"}, (), "pure", {"input_id": _r("identifier")}),
    "input.enum": NodeDefinition({}, {"value": "text"}, (), "pure", {"input_id": _r("identifier")}),
    "files.list": NodeDefinition(
        {"root": ("directory",)},
        {"files": "files"},
        ("files.read",),
        "read_only",
        {
            "include": _r("pattern_list"),
            "max_files": _r("integer", minimum=1, maximum=1_000),
        },
    ),
    "files.read_text": NodeDefinition(
        {"path": ("file",)},
        {"text": "text"},
        ("files.read",),
        "read_only",
        {"max_bytes": _r("integer", minimum=1, maximum=16_777_216)},
    ),
    "files.write_text": NodeDefinition(
        {"text": ("text",)},
        {"file": "file"},
        ("files.write",),
        "replaceable_write",
        {"path": _r("path"), "replace": _r("boolean")},
    ),
    "files.write_structured": NodeDefinition(
        {"value": ("json", "records")},
        {"file": "file"},
        ("files.write",),
        "replaceable_write",
        {
            "path": _r("path"),
            "format": _r("enum", choices=("json", "markdown", "csv")),
            "replace": _r("boolean"),
        },
    ),
    "transform.template": NodeDefinition(
        {"data": ("any",)},
        {"text": "text"},
        (),
        "pure",
        {"template": _r("text", maximum=32_768)},
    ),
    "transform.parse_json": NodeDefinition(
        {"text": ("text",)},
        {"value": "json"},
        (),
        "pure",
        {"max_depth": _r("integer", minimum=1, maximum=16)},
    ),
    "transform.select": NodeDefinition(
        {"value": ("json", "records")},
        {"value": "json"},
        (),
        "pure",
        {"pointer": _r("json_pointer", maximum=1_024)},
    ),
    "model.local": NodeDefinition(
        {"prompt": ("text",)},
        {"result": "text"},
        ("model.local",),
        "external_effect",
        {
            "model": _r("text", required=False, maximum=128),
            "max_input_chars": _r("integer", minimum=1, maximum=262_144),
            "max_output_chars": _r("integer", minimum=1, maximum=262_144),
        },
    ),
    "model.frontier": NodeDefinition(
        {"prompt": ("text",)},
        {"result": "text"},
        ("model.frontier",),
        "external_effect",
        {
            "model": _r("text", required=False, maximum=128),
            "max_input_chars": _r("integer", minimum=1, maximum=262_144),
            "max_output_chars": _r("integer", minimum=1, maximum=262_144),
        },
    ),
    "model.local_then_frontier": NodeDefinition(
        {"prompt": ("text",)},
        {"result": "text"},
        ("model.local", "model.frontier"),
        "external_effect",
        {
            "local_model": _r("text", required=False, maximum=128),
            "frontier_model": _r("text", required=False, maximum=128),
            "max_input_chars": _r("integer", minimum=1, maximum=262_144),
            "max_output_chars": _r("integer", minimum=1, maximum=262_144),
        },
    ),
    "control.branch": NodeDefinition(
        {"condition": ("boolean",)},
        {"true": "boolean", "false": "boolean"},
        (),
        "pure",
        {},
    ),
    "control.map": NodeDefinition(
        {"items": ("records", "files")},
        {"items": "records"},
        (),
        "pure",
        {"max_items": _r("integer", minimum=1, maximum=1_000)},
    ),
    "control.join": NodeDefinition(
        {"items": ("records",)}, {"value": "json"}, (), "pure", {}
    ),
    "control.wait": NodeDefinition(
        {"trigger": ("boolean",)},
        {"resumed": "boolean"},
        (),
        "durable_wait",
        {"seconds": _r("integer", minimum=1, maximum=86_400)},
    ),
    "verify.value": NodeDefinition(
        {"actual": ("any",)},
        {"passed": "boolean", "report": "json"},
        (),
        "pure",
        {
            "operation": _r("enum", choices=("equals", "contains", "non_empty")),
            "expected": _r("json", required=False),
        },
    ),
    "verify.files": NodeDefinition(
        {"files": ("files",)},
        {"passed": "boolean", "report": "json"},
        ("files.read",),
        "read_only",
        {
            "minimum": _r("integer", minimum=0, maximum=1_000),
            "maximum": _r("integer", minimum=0, maximum=1_000),
        },
    ),
    "verify.schema": NodeDefinition(
        {"value": ("json",)},
        {"passed": "boolean", "report": "json"},
        (),
        "pure",
        {"schema": _r("object")},
    ),
    "output.publish": NodeDefinition(
        {"value": ("any",)},
        {"receipt": "receipt"},
        (),
        "replaceable_write",
        {"output_id": _r("identifier")},
    ),
    "output.receipt": NodeDefinition(
        {"value": ("any",)},
        {"receipt": "receipt"},
        (),
        "pure",
        {"output_id": _r("identifier")},
    ),
}

NODE_TYPES = frozenset(NODE_REGISTRY)

_TOP_LEVEL_FIELDS = frozenset(
    {
        "format",
        "schema_version",
        "workflow_id",
        "version",
        "name",
        "description",
        "capabilities",
        "inputs",
        "outputs",
        "nodes",
        "routing",
        "budget",
        "acceptance",
        "provenance",
    }
)


def _field(parent: str, child: str) -> str:
    return child if not parent else f"{parent}.{child}"


def _mapping(value: object, field: str) -> Mapping[object, object]:
    if not isinstance(value, Mapping):
        raise LMXFlowValidationError("mapping_required", field=field)
    return value


def _sequence(value: object, field: str, *, maximum: int, minimum: int = 0) -> Sequence[object]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise LMXFlowValidationError("list_required", field=field)
    if len(value) < minimum:
        raise LMXFlowValidationError("list_too_small", field=field)
    if len(value) > maximum:
        raise LMXFlowValidationError("list_too_large", field=field)
    return value


def _reject_unknown(value: Mapping[object, object], allowed: frozenset[str], field: str) -> None:
    for key in value:
        if not isinstance(key, str) or key not in allowed:
            raise LMXFlowValidationError("unknown_field", field=_field(field, str(key)))


def _require(value: Mapping[object, object], name: str, field: str) -> object:
    if name not in value:
        raise LMXFlowValidationError("required_field", field=_field(field, name))
    return value[name]


def _text(
    value: object,
    field: str,
    *,
    maximum: int = 1_024,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise LMXFlowValidationError("text_required", field=field)
    if len(value) > maximum:
        raise LMXFlowValidationError("text_too_large", field=field)
    if not allow_empty and not value:
        raise LMXFlowValidationError("non_empty_text_required", field=field)
    if unicodedata.normalize("NFC", value) != value:
        raise LMXFlowValidationError("unicode_not_nfc", field=field)
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise LMXFlowValidationError("invalid_unicode_scalar", field=field)
    if any(ord(character) < 32 and character not in "\t\n\r" for character in value):
        raise LMXFlowValidationError("control_character_rejected", field=field)
    return value


def _identifier(value: object, field: str) -> str:
    result = _text(value, field, maximum=128)
    if not _IDENTIFIER.fullmatch(result):
        raise LMXFlowValidationError("invalid_identifier", field=field)
    return result


def _semver(value: object, field: str) -> str:
    result = _text(value, field, maximum=128)
    if not _SEMVER.fullmatch(result):
        raise LMXFlowValidationError("invalid_semver", field=field)
    return result


def _sha256(value: object, field: str) -> str:
    result = _text(value, field, maximum=64)
    if not _SHA256.fullmatch(result):
        raise LMXFlowValidationError("invalid_sha256", field=field)
    return result


def _integer(value: object, field: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise LMXFlowValidationError("integer_required", field=field)
    if value < minimum or value > maximum:
        raise LMXFlowValidationError("integer_out_of_range", field=field)
    return value


def _boolean(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise LMXFlowValidationError("boolean_required", field=field)
    return value


def _relative_path(value: object, field: str, *, pattern: bool) -> str:
    result = _text(value, field, maximum=1_024)
    if "\\" in result or "\x00" in result or result.startswith(("/", "~/", "//")):
        raise LMXFlowValidationError("unsafe_relative_path", field=field)
    path = PurePosixPath(result)
    if path.is_absolute() or not path.parts or len(path.parts) > 64:
        raise LMXFlowValidationError("unsafe_relative_path", field=field)
    for part in path.parts:
        if part in {"", ".", ".."} or ":" in part:
            raise LMXFlowValidationError("unsafe_relative_path", field=field)
        if part.casefold() in _RESERVED_PATH_PARTS:
            raise LMXFlowValidationError("sensitive_path_rejected", field=field)
        if not pattern and any(character in part for character in "*?[]{}"):
            raise LMXFlowValidationError("path_pattern_not_allowed", field=field)
        if pattern and any(character in part for character in "[]{}"):
            raise LMXFlowValidationError("unsupported_path_pattern", field=field)
    return path.as_posix()


def _string_list(
    value: object,
    field: str,
    *,
    maximum: int,
    normalizer,
    minimum: int = 0,
) -> tuple[str, ...]:
    items = _sequence(value, field, minimum=minimum, maximum=maximum)
    result = tuple(normalizer(item, f"{field}[{index}]") for index, item in enumerate(items))
    if len(result) != len(set(result)):
        raise LMXFlowValidationError("duplicate_list_item", field=field)
    return result


def _path_matches(path: str, pattern: str) -> bool:
    path_parts = PurePosixPath(path).parts
    pattern_parts = PurePosixPath(pattern).parts
    memo: dict[tuple[int, int], bool] = {}

    def match(pattern_index: int, path_index: int) -> bool:
        key = (pattern_index, path_index)
        if key in memo:
            return memo[key]
        if pattern_index == len(pattern_parts):
            result = path_index == len(path_parts)
        elif pattern_parts[pattern_index] == "**":
            result = match(pattern_index + 1, path_index) or (
                path_index < len(path_parts) and match(pattern_index, path_index + 1)
            )
        else:
            result = path_index < len(path_parts) and fnmatchcase(
                path_parts[path_index], pattern_parts[pattern_index]
            ) and match(pattern_index + 1, path_index + 1)
        memo[key] = result
        return result

    return match(0, 0)


def validate_json_tree(value: object, field: str = "", depth: int = 0) -> None:
    """Enforce the bounded integer-only JSON profile used by LMXFlow v1."""

    if depth > MAX_DOCUMENT_DEPTH:
        raise LMXFlowValidationError("nesting_too_deep", field=field)
    if value is None or type(value) in {bool, int}:
        return
    if isinstance(value, float):
        raise LMXFlowValidationError("floating_point_number_rejected", field=field)
    if isinstance(value, str):
        _text(value, field, maximum=MAX_STRING_CHARS, allow_empty=True)
        return
    if isinstance(value, Mapping):
        if len(value) > MAX_CONTAINER_ITEMS:
            raise LMXFlowValidationError("container_too_large", field=field)
        for key, child in value.items():
            if not isinstance(key, str):
                raise LMXFlowValidationError("object_key_not_text", field=field)
            _text(key, _field(field, key), maximum=128)
            validate_json_tree(child, _field(field, key), depth + 1)
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if len(value) > MAX_CONTAINER_ITEMS:
            raise LMXFlowValidationError("container_too_large", field=field)
        for index, child in enumerate(value):
            validate_json_tree(child, f"{field}[{index}]", depth + 1)
        return
    raise LMXFlowValidationError("json_value_required", field=field)


def _plain_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain_json(child) for key, child in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_plain_json(child) for child in value]
    return value


def _config_value(value: object, field: str, rule: ConfigRule) -> object:
    if rule.kind == "identifier":
        return _identifier(value, field)
    if rule.kind == "text":
        return _text(value, field, maximum=rule.maximum or 1_024)
    if rule.kind == "integer":
        return _integer(value, field, minimum=rule.minimum or 0, maximum=rule.maximum or 0)
    if rule.kind == "boolean":
        return _boolean(value, field)
    if rule.kind == "path":
        return _relative_path(value, field, pattern=False)
    if rule.kind == "pattern_list":
        return list(
            _string_list(
                value,
                field,
                minimum=1,
                maximum=64,
                normalizer=lambda item, item_field: _relative_path(item, item_field, pattern=True),
            )
        )
    if rule.kind == "enum":
        result = _text(value, field, maximum=128)
        if result not in rule.choices:
            raise LMXFlowValidationError("unsupported_value", field=field)
        return result
    if rule.kind == "json_pointer":
        result = _text(value, field, maximum=rule.maximum or 1_024, allow_empty=True)
        if not _JSON_POINTER.fullmatch(result):
            raise LMXFlowValidationError("invalid_json_pointer", field=field)
        return result
    if rule.kind == "object":
        result = _mapping(value, field)
        validate_json_tree(result, field)
        return _plain_json(result)
    if rule.kind == "json":
        validate_json_tree(value, field)
        return _plain_json(value)
    raise AssertionError(f"unknown config rule {rule.kind}")


def _port_mapping(value: object, field: str, *, references: bool) -> dict[str, str]:
    mapping = _mapping(value, field)
    if len(mapping) > 32:
        raise LMXFlowValidationError("mapping_too_large", field=field)
    result: dict[str, str] = {}
    for raw_name, raw_value in mapping.items():
        if not isinstance(raw_name, str) or not _PORT_NAME.fullmatch(raw_name):
            raise LMXFlowValidationError("invalid_port_name", field=_field(field, str(raw_name)))
        text = _text(raw_value, _field(field, raw_name), maximum=256)
        if references:
            if not (_INPUT_REF.fullmatch(text) or _NODE_REF.fullmatch(text)):
                raise LMXFlowValidationError("invalid_port_reference", field=_field(field, raw_name))
        elif text not in VALUE_TYPES:
            raise LMXFlowValidationError("unsupported_value_type", field=_field(field, raw_name))
        result[raw_name] = text
    return result


@dataclass(frozen=True)
class WorkflowCapabilities:
    read_patterns: tuple[str, ...]
    write_patterns: tuple[str, ...]
    models: tuple[str, ...]
    network: str = "none"

    @classmethod
    def from_mapping(cls, value: object) -> "WorkflowCapabilities":
        mapping = _mapping(value, "capabilities")
        _reject_unknown(mapping, frozenset({"filesystem", "models", "network"}), "capabilities")
        filesystem = _mapping(_require(mapping, "filesystem", "capabilities"), "capabilities.filesystem")
        _reject_unknown(filesystem, frozenset({"read", "write"}), "capabilities.filesystem")
        read_patterns = _string_list(
            _require(filesystem, "read", "capabilities.filesystem"),
            "capabilities.filesystem.read",
            maximum=64,
            normalizer=lambda item, field: _relative_path(item, field, pattern=True),
        )
        write_patterns = _string_list(
            _require(filesystem, "write", "capabilities.filesystem"),
            "capabilities.filesystem.write",
            maximum=64,
            normalizer=lambda item, field: _relative_path(item, field, pattern=True),
        )
        models = _string_list(
            _require(mapping, "models", "capabilities"),
            "capabilities.models",
            maximum=2,
            normalizer=lambda item, field: _text(item, field, maximum=16),
        )
        for index, model in enumerate(models):
            if model not in {"local", "frontier"}:
                raise LMXFlowValidationError("unknown_capability", field=f"capabilities.models[{index}]")
        network = _text(_require(mapping, "network", "capabilities"), "capabilities.network", maximum=16)
        if network != "none":
            raise LMXFlowValidationError("network_forbidden", field="capabilities.network")
        return cls(read_patterns, write_patterns, models, network)

    def to_dict(self) -> dict[str, object]:
        return {
            "filesystem": {"read": list(self.read_patterns), "write": list(self.write_patterns)},
            "models": list(self.models),
            "network": self.network,
        }

    def supports(self, capability: str) -> bool:
        if capability == "files.read":
            return bool(self.read_patterns)
        if capability == "files.write":
            return bool(self.write_patterns)
        if capability == "model.local":
            return "local" in self.models
        if capability == "model.frontier":
            return "frontier" in self.models
        return False


@dataclass(frozen=True)
class WorkflowInput:
    id: str
    type: str
    required: bool
    description: str
    options: tuple[str, ...]

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "WorkflowInput":
        mapping = _mapping(value, field)
        allowed = frozenset({"id", "type", "required", "description", "options"})
        _reject_unknown(mapping, allowed, field)
        input_id = _identifier(_require(mapping, "id", field), _field(field, "id"))
        input_type = _text(_require(mapping, "type", field), _field(field, "type"), maximum=16)
        if input_type not in INPUT_TYPES:
            raise LMXFlowValidationError("unsupported_input_type", field=_field(field, "type"))
        required = _boolean(_require(mapping, "required", field), _field(field, "required"))
        description = _text(
            _require(mapping, "description", field),
            _field(field, "description"),
            maximum=1_024,
            allow_empty=True,
        )
        options = _string_list(
            _require(mapping, "options", field),
            _field(field, "options"),
            maximum=32,
            normalizer=lambda item, item_field: _text(item, item_field, maximum=128),
        )
        if input_type == "enum" and len(options) < 2:
            raise LMXFlowValidationError("enum_options_required", field=_field(field, "options"))
        if input_type != "enum" and options:
            raise LMXFlowValidationError("options_forbidden", field=_field(field, "options"))
        return cls(input_id, input_type, required, description, options)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "type": self.type,
            "required": self.required,
            "description": self.description,
            "options": list(self.options),
        }


@dataclass(frozen=True)
class WorkflowOutput:
    id: str
    type: str
    description: str
    node_id: str
    port: str
    path: str | None = None

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "WorkflowOutput":
        mapping = _mapping(value, field)
        _reject_unknown(mapping, frozenset({"id", "type", "description", "node_id", "port", "path"}), field)
        output_id = _identifier(_require(mapping, "id", field), _field(field, "id"))
        output_type = _text(_require(mapping, "type", field), _field(field, "type"), maximum=16)
        if output_type not in OUTPUT_TYPES:
            raise LMXFlowValidationError("unsupported_output_type", field=_field(field, "type"))
        description = _text(
            _require(mapping, "description", field),
            _field(field, "description"),
            maximum=1_024,
            allow_empty=True,
        )
        node_id = _identifier(_require(mapping, "node_id", field), _field(field, "node_id"))
        port = _text(_require(mapping, "port", field), _field(field, "port"), maximum=64)
        if not _PORT_NAME.fullmatch(port):
            raise LMXFlowValidationError("invalid_port_name", field=_field(field, "port"))
        path = None
        if "path" in mapping:
            path = _relative_path(mapping["path"], _field(field, "path"), pattern=False)
        return cls(output_id, output_type, description, node_id, port, path)

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "id": self.id,
            "type": self.type,
            "description": self.description,
            "node_id": self.node_id,
            "port": self.port,
        }
        if self.path is not None:
            value["path"] = self.path
        return value


@dataclass(frozen=True)
class WorkflowNode:
    id: str
    type: str
    needs: tuple[str, ...]
    capabilities: tuple[str, ...]
    inputs: Mapping[str, str]
    outputs: Mapping[str, str]
    config: Mapping[str, object]
    timeout_seconds: int
    max_attempts: int
    idempotency: str

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "WorkflowNode":
        mapping = _mapping(value, field)
        allowed = frozenset(
            {
                "id",
                "type",
                "needs",
                "capabilities",
                "inputs",
                "outputs",
                "config",
                "timeout_seconds",
                "max_attempts",
                "idempotency",
            }
        )
        _reject_unknown(mapping, allowed, field)
        node_id = _identifier(_require(mapping, "id", field), _field(field, "id"))
        node_type = _text(_require(mapping, "type", field), _field(field, "type"), maximum=64)
        definition = NODE_REGISTRY.get(node_type)
        if definition is None:
            raise LMXFlowValidationError("unknown_node_type", field=_field(field, "type"))
        needs = _string_list(
            _require(mapping, "needs", field),
            _field(field, "needs"),
            maximum=32,
            normalizer=_identifier,
        )
        capabilities = _string_list(
            _require(mapping, "capabilities", field),
            _field(field, "capabilities"),
            maximum=4,
            normalizer=lambda item, item_field: _text(item, item_field, maximum=32),
        )
        for index, capability in enumerate(capabilities):
            if capability not in CAPABILITIES:
                raise LMXFlowValidationError("unknown_capability", field=f"{field}.capabilities[{index}]")
        if capabilities != definition.capabilities:
            raise LMXFlowValidationError("node_capabilities_mismatch", field=_field(field, "capabilities"))
        inputs = _port_mapping(_require(mapping, "inputs", field), _field(field, "inputs"), references=True)
        outputs = _port_mapping(_require(mapping, "outputs", field), _field(field, "outputs"), references=False)
        if set(inputs) != set(definition.input_ports):
            raise LMXFlowValidationError("node_input_ports_mismatch", field=_field(field, "inputs"))
        if outputs != dict(definition.output_ports):
            raise LMXFlowValidationError("node_output_ports_mismatch", field=_field(field, "outputs"))
        raw_config = _mapping(_require(mapping, "config", field), _field(field, "config"))
        _reject_unknown(raw_config, frozenset(definition.config), _field(field, "config"))
        config: dict[str, object] = {}
        for name, rule in definition.config.items():
            if name not in raw_config:
                if rule.required:
                    raise LMXFlowValidationError("required_field", field=f"{field}.config.{name}")
                continue
            config[name] = _config_value(raw_config[name], f"{field}.config.{name}", rule)
        timeout = _integer(
            _require(mapping, "timeout_seconds", field),
            _field(field, "timeout_seconds"),
            minimum=1,
            maximum=3_600,
        )
        max_attempts = _integer(
            _require(mapping, "max_attempts", field),
            _field(field, "max_attempts"),
            minimum=1,
            maximum=5,
        )
        idempotency = _text(
            _require(mapping, "idempotency", field), _field(field, "idempotency"), maximum=32
        )
        if idempotency not in IDEMPOTENCY_CLASSES:
            raise LMXFlowValidationError("unknown_idempotency_class", field=_field(field, "idempotency"))
        if idempotency != definition.idempotency:
            raise LMXFlowValidationError("node_idempotency_mismatch", field=_field(field, "idempotency"))
        return cls(
            node_id,
            node_type,
            needs,
            capabilities,
            inputs,
            outputs,
            config,
            timeout,
            max_attempts,
            idempotency,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "type": self.type,
            "needs": list(self.needs),
            "capabilities": list(self.capabilities),
            "inputs": dict(self.inputs),
            "outputs": dict(self.outputs),
            "config": _plain_json(self.config),
            "timeout_seconds": self.timeout_seconds,
            "max_attempts": self.max_attempts,
            "idempotency": self.idempotency,
        }


@dataclass(frozen=True)
class RoutingPolicy:
    default_model_route: str
    max_local_strategies: int
    frontier_after_failures: int

    @classmethod
    def from_mapping(cls, value: object) -> "RoutingPolicy":
        field = "routing"
        mapping = _mapping(value, field)
        _reject_unknown(
            mapping,
            frozenset({"default_model_route", "max_local_strategies", "frontier_after_failures"}),
            field,
        )
        route = _text(_require(mapping, "default_model_route", field), "routing.default_model_route", maximum=32)
        if route not in MODEL_ROUTES:
            raise LMXFlowValidationError("unknown_model_route", field="routing.default_model_route")
        return cls(
            route,
            _integer(
                _require(mapping, "max_local_strategies", field),
                "routing.max_local_strategies",
                minimum=1,
                maximum=5,
            ),
            _integer(
                _require(mapping, "frontier_after_failures", field),
                "routing.frontier_after_failures",
                minimum=1,
                maximum=5,
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "default_model_route": self.default_model_route,
            "max_local_strategies": self.max_local_strategies,
            "frontier_after_failures": self.frontier_after_failures,
        }


@dataclass(frozen=True)
class WorkflowBudget:
    max_run_seconds: int
    max_model_calls: int
    max_frontier_calls: int
    max_input_bytes: int
    max_output_bytes: int
    max_collection_items: int

    @classmethod
    def from_mapping(cls, value: object) -> "WorkflowBudget":
        field = "budget"
        names = (
            "max_run_seconds",
            "max_model_calls",
            "max_frontier_calls",
            "max_input_bytes",
            "max_output_bytes",
            "max_collection_items",
        )
        mapping = _mapping(value, field)
        _reject_unknown(mapping, frozenset(names), field)
        limits = {
            "max_run_seconds": (1, 86_400),
            "max_model_calls": (0, 1_000),
            "max_frontier_calls": (0, 100),
            "max_input_bytes": (1, 1_073_741_824),
            "max_output_bytes": (1, 1_073_741_824),
            "max_collection_items": (1, 1_000),
        }
        values = [
            _integer(_require(mapping, name, field), f"budget.{name}", minimum=limits[name][0], maximum=limits[name][1])
            for name in names
        ]
        if values[2] > values[1]:
            raise LMXFlowValidationError("frontier_budget_exceeds_model_budget", field="budget.max_frontier_calls")
        return cls(*values)

    def to_dict(self) -> dict[str, int]:
        return {
            "max_run_seconds": self.max_run_seconds,
            "max_model_calls": self.max_model_calls,
            "max_frontier_calls": self.max_frontier_calls,
            "max_input_bytes": self.max_input_bytes,
            "max_output_bytes": self.max_output_bytes,
            "max_collection_items": self.max_collection_items,
        }


@dataclass(frozen=True)
class AcceptanceContract:
    case_ids: tuple[str, ...]
    verifier_sha256: str

    @classmethod
    def from_mapping(cls, value: object) -> "AcceptanceContract":
        field = "acceptance"
        mapping = _mapping(value, field)
        _reject_unknown(mapping, frozenset({"case_ids", "verifier_sha256"}), field)
        return cls(
            _string_list(
                _require(mapping, "case_ids", field),
                "acceptance.case_ids",
                minimum=1,
                maximum=32,
                normalizer=_identifier,
            ),
            _sha256(_require(mapping, "verifier_sha256", field), "acceptance.verifier_sha256"),
        )

    def to_dict(self) -> dict[str, object]:
        return {"case_ids": list(self.case_ids), "verifier_sha256": self.verifier_sha256}


@dataclass(frozen=True)
class WorkflowProvenance:
    compiler: str
    compiler_version: str
    source_sha256: str

    @classmethod
    def from_mapping(cls, value: object) -> "WorkflowProvenance":
        field = "provenance"
        mapping = _mapping(value, field)
        _reject_unknown(mapping, frozenset({"compiler", "compiler_version", "source_sha256"}), field)
        return cls(
            _identifier(_require(mapping, "compiler", field), "provenance.compiler"),
            _semver(_require(mapping, "compiler_version", field), "provenance.compiler_version"),
            _sha256(_require(mapping, "source_sha256", field), "provenance.source_sha256"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "compiler": self.compiler,
            "compiler_version": self.compiler_version,
            "source_sha256": self.source_sha256,
        }


_INPUT_VALUE_TYPES = {
    "text": "text",
    "file": "file",
    "directory": "directory",
    "boolean": "boolean",
    "integer": "integer",
    "enum": "text",
}
_INPUT_NODE_TYPES = {
    "input.text": "text",
    "input.file": "file",
    "input.directory": "directory",
    "input.boolean": "boolean",
    "input.integer": "integer",
    "input.enum": "enum",
}


@dataclass(frozen=True)
class WorkflowSpec:
    workflow_id: str
    version: str
    name: str
    description: str
    capabilities: WorkflowCapabilities
    inputs: tuple[WorkflowInput, ...]
    outputs: tuple[WorkflowOutput, ...]
    nodes: tuple[WorkflowNode, ...]
    routing: RoutingPolicy
    budget: WorkflowBudget
    acceptance: AcceptanceContract
    provenance: WorkflowProvenance
    format: str = LMXFLOW_FORMAT
    schema_version: int = LMXFLOW_SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, value: object) -> "WorkflowSpec":
        validate_json_tree(value)
        mapping = _mapping(value, "")
        _reject_unknown(mapping, _TOP_LEVEL_FIELDS, "")
        document_format = _text(_require(mapping, "format", ""), "format", maximum=16)
        if document_format != LMXFLOW_FORMAT:
            raise LMXFlowValidationError("unknown_format", field="format")
        schema_version = _integer(
            _require(mapping, "schema_version", ""), "schema_version", minimum=1, maximum=1
        )
        inputs_raw = _sequence(_require(mapping, "inputs", ""), "inputs", maximum=MAX_INPUTS)
        outputs_raw = _sequence(
            _require(mapping, "outputs", ""), "outputs", minimum=1, maximum=MAX_OUTPUTS
        )
        nodes_raw = _sequence(
            _require(mapping, "nodes", ""), "nodes", minimum=1, maximum=MAX_NODES
        )
        spec = cls(
            workflow_id=_identifier(_require(mapping, "workflow_id", ""), "workflow_id"),
            version=_semver(_require(mapping, "version", ""), "version"),
            name=_text(_require(mapping, "name", ""), "name", maximum=256),
            description=_text(
                _require(mapping, "description", ""), "description", maximum=4_096, allow_empty=True
            ),
            capabilities=WorkflowCapabilities.from_mapping(_require(mapping, "capabilities", "")),
            inputs=tuple(
                WorkflowInput.from_mapping(item, f"inputs[{index}]")
                for index, item in enumerate(inputs_raw)
            ),
            outputs=tuple(
                WorkflowOutput.from_mapping(item, f"outputs[{index}]")
                for index, item in enumerate(outputs_raw)
            ),
            nodes=tuple(
                WorkflowNode.from_mapping(item, f"nodes[{index}]")
                for index, item in enumerate(nodes_raw)
            ),
            routing=RoutingPolicy.from_mapping(_require(mapping, "routing", "")),
            budget=WorkflowBudget.from_mapping(_require(mapping, "budget", "")),
            acceptance=AcceptanceContract.from_mapping(_require(mapping, "acceptance", "")),
            provenance=WorkflowProvenance.from_mapping(_require(mapping, "provenance", "")),
            format=document_format,
            schema_version=schema_version,
        )
        spec._validate_semantics()
        return spec

    def _validate_semantics(self) -> None:
        input_by_id = {item.id: item for item in self.inputs}
        if len(input_by_id) != len(self.inputs):
            raise LMXFlowValidationError("duplicate_input_id", field="inputs")
        output_by_id = {item.id: item for item in self.outputs}
        if len(output_by_id) != len(self.outputs):
            raise LMXFlowValidationError("duplicate_output_id", field="outputs")
        node_by_id = {node.id: node for node in self.nodes}
        if len(node_by_id) != len(self.nodes):
            raise LMXFlowValidationError("duplicate_node_id", field="nodes")
        if sum(len(node.needs) for node in self.nodes) > MAX_EDGES:
            raise LMXFlowValidationError("graph_too_large", field="nodes")

        required_models = {
            self.routing.default_model_route
            if self.routing.default_model_route != "local_then_frontier"
            else "local",
        }
        if self.routing.default_model_route == "local_then_frontier":
            required_models.add("frontier")
        if not required_models <= set(self.capabilities.models):
            raise LMXFlowValidationError("routing_capability_missing", field="routing.default_model_route")

        for index, node in enumerate(self.nodes):
            node_field = f"nodes[{index}]"
            if node.id in node.needs:
                raise LMXFlowValidationError("self_dependency", field=f"{node_field}.needs")
            for need_index, need in enumerate(node.needs):
                if need not in node_by_id:
                    raise LMXFlowValidationError(
                        "unknown_dependency", field=f"{node_field}.needs[{need_index}]"
                    )
            for capability_index, capability in enumerate(node.capabilities):
                if not self.capabilities.supports(capability):
                    raise LMXFlowValidationError(
                        "capability_not_declared",
                        field=f"{node_field}.capabilities[{capability_index}]",
                    )
            if node.type in _INPUT_NODE_TYPES:
                input_id = str(node.config["input_id"])
                workflow_input = input_by_id.get(input_id)
                if workflow_input is None:
                    raise LMXFlowValidationError("unknown_input", field=f"{node_field}.config.input_id")
                if workflow_input.type != _INPUT_NODE_TYPES[node.type]:
                    raise LMXFlowValidationError("input_type_mismatch", field=f"{node_field}.config.input_id")
            if node.type in {"files.write_text", "files.write_structured"}:
                path = str(node.config["path"])
                if not any(_path_matches(path, pattern) for pattern in self.capabilities.write_patterns):
                    raise LMXFlowValidationError("write_path_not_declared", field=f"{node_field}.config.path")
            if node.type in {"output.publish", "output.receipt"}:
                if node.config["output_id"] not in output_by_id:
                    raise LMXFlowValidationError("unknown_output", field=f"{node_field}.config.output_id")
            if node.type in {"files.list", "control.map"}:
                limit_name = "max_files" if node.type == "files.list" else "max_items"
                if int(node.config[limit_name]) > self.budget.max_collection_items:
                    raise LMXFlowValidationError(
                        "collection_budget_exceeded", field=f"{node_field}.config.{limit_name}"
                    )
            self._validate_node_references(node, node_field, input_by_id, node_by_id)

        self._validate_acyclic(node_by_id)
        for index, output in enumerate(self.outputs):
            node = node_by_id.get(output.node_id)
            if node is None:
                raise LMXFlowValidationError("unknown_output_node", field=f"outputs[{index}].node_id")
            actual_type = node.outputs.get(output.port)
            if actual_type is None:
                raise LMXFlowValidationError("unknown_output_port", field=f"outputs[{index}].port")
            if actual_type != output.type:
                raise LMXFlowValidationError("output_type_mismatch", field=f"outputs[{index}].type")
            if output.path is not None and not any(
                _path_matches(output.path, pattern) for pattern in self.capabilities.write_patterns
            ):
                raise LMXFlowValidationError("write_path_not_declared", field=f"outputs[{index}].path")

        model_nodes = [node for node in self.nodes if node.type.startswith("model.")]
        frontier_nodes = [
            node for node in model_nodes if node.type in {"model.frontier", "model.local_then_frontier"}
        ]
        if len(model_nodes) > self.budget.max_model_calls:
            raise LMXFlowValidationError("model_budget_too_small", field="budget.max_model_calls")
        if len(frontier_nodes) > self.budget.max_frontier_calls:
            raise LMXFlowValidationError("frontier_budget_too_small", field="budget.max_frontier_calls")

    @staticmethod
    def _validate_node_references(
        node: WorkflowNode,
        node_field: str,
        input_by_id: Mapping[str, WorkflowInput],
        node_by_id: Mapping[str, WorkflowNode],
    ) -> None:
        definition = NODE_REGISTRY[node.type]
        for port, reference in node.inputs.items():
            input_match = _INPUT_REF.fullmatch(reference)
            if input_match:
                workflow_input = input_by_id.get(input_match.group(1))
                if workflow_input is None:
                    raise LMXFlowValidationError("unknown_input", field=f"{node_field}.inputs.{port}")
                actual_type = _INPUT_VALUE_TYPES[workflow_input.type]
            else:
                node_match = _NODE_REF.fullmatch(reference)
                assert node_match is not None
                source_id, source_port = node_match.groups()
                source = node_by_id.get(source_id)
                if source is None:
                    raise LMXFlowValidationError("unknown_node_reference", field=f"{node_field}.inputs.{port}")
                if source_id not in node.needs:
                    raise LMXFlowValidationError("undeclared_dependency", field=f"{node_field}.inputs.{port}")
                actual_type = source.outputs.get(source_port)
                if actual_type is None:
                    raise LMXFlowValidationError("unknown_node_port", field=f"{node_field}.inputs.{port}")
            accepted = definition.input_ports[port]
            if "any" not in accepted and actual_type not in accepted:
                raise LMXFlowValidationError("port_type_mismatch", field=f"{node_field}.inputs.{port}")

    @staticmethod
    def _validate_acyclic(node_by_id: Mapping[str, WorkflowNode]) -> None:
        remaining = {node_id: set(node.needs) for node_id, node in node_by_id.items()}
        ready = [node_id for node_id, needs in remaining.items() if not needs]
        visited = 0
        while ready:
            current = ready.pop()
            visited += 1
            for node_id, needs in remaining.items():
                if current in needs:
                    needs.remove(current)
                    if not needs:
                        ready.append(node_id)
        if visited != len(remaining):
            raise LMXFlowValidationError("cyclic_graph", field="nodes")

    def to_dict(self) -> dict[str, object]:
        return {
            "format": self.format,
            "schema_version": self.schema_version,
            "workflow_id": self.workflow_id,
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "capabilities": self.capabilities.to_dict(),
            "inputs": [item.to_dict() for item in self.inputs],
            "outputs": [item.to_dict() for item in self.outputs],
            "nodes": [node.to_dict() for node in self.nodes],
            "routing": self.routing.to_dict(),
            "budget": self.budget.to_dict(),
            "acceptance": self.acceptance.to_dict(),
            "provenance": self.provenance.to_dict(),
        }


def parse_workflow_spec(value: object) -> WorkflowSpec:
    if isinstance(value, WorkflowSpec):
        return value
    return WorkflowSpec.from_mapping(value)


__all__ = [
    "AcceptanceContract",
    "CAPABILITIES",
    "IDEMPOTENCY_CLASSES",
    "INPUT_TYPES",
    "LMXFLOW_FORMAT",
    "LMXFLOW_SCHEMA_VERSION",
    "LMXFlowValidationError",
    "MAX_CONTAINER_ITEMS",
    "MAX_DOCUMENT_BYTES",
    "MAX_DOCUMENT_DEPTH",
    "MAX_EDGES",
    "MAX_INPUTS",
    "MAX_NODES",
    "MAX_OUTPUTS",
    "MAX_STRING_CHARS",
    "MODEL_ROUTES",
    "NODE_REGISTRY",
    "NODE_TYPES",
    "OUTPUT_TYPES",
    "RoutingPolicy",
    "VALUE_TYPES",
    "WorkflowBudget",
    "WorkflowCapabilities",
    "WorkflowInput",
    "WorkflowNode",
    "WorkflowOutput",
    "WorkflowProvenance",
    "WorkflowSpec",
    "parse_workflow_spec",
    "validate_json_tree",
]
