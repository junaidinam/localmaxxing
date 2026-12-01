"""Canonical LMXFlow bytes, safe file loading, building, and inspection."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Any

import yaml

from .schema import (
    MAX_DOCUMENT_BYTES,
    LMXFlowValidationError,
    WorkflowSpec,
    parse_workflow_spec,
)


LMXFLOW_EXTENSION = ".lmxflow"


@dataclass(frozen=True)
class LMXFlowDocument:
    spec: WorkflowSpec
    sha256: str
    size_bytes: int

    def inspection(self, *, include_content: bool = False) -> dict[str, object]:
        value: dict[str, object] = {
            "format": self.spec.format,
            "schema_version": self.spec.schema_version,
            "workflow_id": self.spec.workflow_id,
            "version": self.spec.version,
            "name": self.spec.name,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "input_count": len(self.spec.inputs),
            "output_count": len(self.spec.outputs),
            "node_count": len(self.spec.nodes),
            "capabilities": {
                "filesystem_read_patterns": len(self.spec.capabilities.read_patterns),
                "filesystem_write_patterns": len(self.spec.capabilities.write_patterns),
                "models": list(self.spec.capabilities.models),
                "network": self.spec.capabilities.network,
            },
        }
        if include_content:
            value["content"] = self.spec.to_dict()
        return value


def canonical_json_bytes(value: WorkflowSpec | object) -> bytes:
    spec = parse_workflow_spec(value)
    try:
        text = json.dumps(
            spec.to_dict(),
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        return (text + "\n").encode("utf-8")
    except (UnicodeError, ValueError) as exc:
        raise LMXFlowValidationError("canonical_encoding_failed") from exc


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, child in pairs:
        if key in value:
            raise LMXFlowValidationError("duplicate_json_key", field=key)
        value[key] = child
    return value


def _reject_constant(value: str) -> None:
    raise LMXFlowValidationError("non_finite_json_number", field=value)


def _reject_float(value: str) -> None:
    raise LMXFlowValidationError("floating_point_number_rejected", field=value)


def _decode_json(data: bytes) -> object:
    if data.startswith(b"\xef\xbb\xbf"):
        raise LMXFlowValidationError("bom_rejected")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise LMXFlowValidationError("invalid_utf8", detail=str(exc)) from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except LMXFlowValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise LMXFlowValidationError(
            "invalid_json", field=f"line:{exc.lineno}:column:{exc.colno}"
        ) from exc


def load_lmxflow_bytes(data: bytes, *, require_canonical: bool = True) -> LMXFlowDocument:
    if not isinstance(data, bytes):
        raise LMXFlowValidationError("document_bytes_required")
    if not data:
        raise LMXFlowValidationError("invalid_json")
    if len(data) > MAX_DOCUMENT_BYTES:
        raise LMXFlowValidationError("document_too_large")
    value = _decode_json(data)
    spec = WorkflowSpec.from_mapping(value)
    canonical = canonical_json_bytes(spec)
    if len(canonical) > MAX_DOCUMENT_BYTES:
        raise LMXFlowValidationError("document_too_large")
    if require_canonical and canonical != data:
        raise LMXFlowValidationError("non_canonical_document")
    return LMXFlowDocument(
        spec=spec,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
    )


def _read_regular_file(path: Path, *, field: str, maximum: int) -> bytes:
    if path.is_symlink():
        raise LMXFlowValidationError("symlink_document_rejected", field=field)
    try:
        details = path.stat()
    except FileNotFoundError as exc:
        raise LMXFlowValidationError("document_missing", field=field) from exc
    except OSError as exc:
        raise LMXFlowValidationError("document_unreadable", field=field, detail=str(exc)) from exc
    if not stat.S_ISREG(details.st_mode):
        raise LMXFlowValidationError("regular_file_required", field=field)
    if details.st_size < 0 or details.st_size > maximum:
        raise LMXFlowValidationError("document_too_large", field=field)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise LMXFlowValidationError("document_unreadable", field=field, detail=str(exc)) from exc
    if len(data) > maximum:
        raise LMXFlowValidationError("document_too_large", field=field)
    return data


def read_lmxflow(path: str | Path) -> LMXFlowDocument:
    candidate = Path(path)
    data = _read_regular_file(candidate, field=str(candidate), maximum=MAX_DOCUMENT_BYTES)
    return load_lmxflow_bytes(data)


class _StrictSafeLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(
    loader: _StrictSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[object, object]:
    loader.flatten_mapping(node)
    result: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            present = key in result
        except TypeError as exc:
            raise LMXFlowValidationError("source_invalid_mapping_key") from exc
        if present:
            raise LMXFlowValidationError("duplicate_source_key", field=str(key))
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _load_source_bytes(data: bytes, suffix: str) -> Mapping[object, object]:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise LMXFlowValidationError("document_too_large", field="source")
    if data.startswith(b"\xef\xbb\xbf"):
        raise LMXFlowValidationError("bom_rejected", field="source")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise LMXFlowValidationError("invalid_utf8", field="source", detail=str(exc)) from exc
    if suffix in {".yaml", ".yml"}:
        try:
            value = yaml.load(text, Loader=_StrictSafeLoader)
        except LMXFlowValidationError:
            raise
        except yaml.YAMLError as exc:
            raise LMXFlowValidationError("source_invalid_yaml", field="source") from exc
    elif suffix == ".json":
        value = _decode_json(data)
    else:
        raise LMXFlowValidationError("unsupported_source_format", field="source")
    if not isinstance(value, Mapping):
        raise LMXFlowValidationError("mapping_required", field="source")
    return value


def build_lmxflow_bytes(value: WorkflowSpec | object) -> bytes:
    data = canonical_json_bytes(value)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise LMXFlowValidationError("document_too_large")
    return data


def _source_document(value: Mapping[object, object], source_sha256: str) -> dict[str, object]:
    result = {str(key): child for key, child in value.items()}
    provenance = result.get("provenance")
    if not isinstance(provenance, Mapping):
        raise LMXFlowValidationError("mapping_required", field="provenance")
    result["provenance"] = {
        **{str(key): child for key, child in provenance.items()},
        "source_sha256": source_sha256,
    }
    return result


def _atomic_write(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise LMXFlowValidationError("symlink_document_rejected", field=str(path))
    if path.exists() and not path.is_file():
        raise LMXFlowValidationError("regular_file_required", field=str(path))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise LMXFlowValidationError("document_unwritable", field=str(path), detail=str(exc)) from exc
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            temporary_name = handle.name
            os.chmod(temporary_name, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        temporary_name = None
    except OSError as exc:
        raise LMXFlowValidationError("document_unwritable", field=str(path), detail=str(exc)) from exc
    finally:
        if temporary_name is not None:
            try:
                Path(temporary_name).unlink(missing_ok=True)
            except OSError:
                pass


def build_lmxflow_file(source_path: str | Path, output_path: str | Path) -> LMXFlowDocument:
    source = Path(source_path)
    output = Path(output_path)
    if output.suffix.lower() != LMXFLOW_EXTENSION:
        raise LMXFlowValidationError("lmxflow_extension_required", field=str(output))
    source_bytes = _read_regular_file(source, field=str(source), maximum=MAX_DOCUMENT_BYTES)
    source_value = _load_source_bytes(source_bytes, source.suffix.lower())
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    data = build_lmxflow_bytes(_source_document(source_value, source_sha256))
    _atomic_write(output, data)
    return load_lmxflow_bytes(data)


__all__ = [
    "LMXFLOW_EXTENSION",
    "LMXFlowDocument",
    "build_lmxflow_bytes",
    "build_lmxflow_file",
    "canonical_json_bytes",
    "load_lmxflow_bytes",
    "read_lmxflow",
]
