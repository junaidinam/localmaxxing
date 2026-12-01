"""Strict, non-executing schema for generated LocalMaxxing applications.

The source manifest is model-authored content and therefore untrusted.  This
module validates data only.  It never resolves runtime commands, launches a
process, reads declared application files, or decides Product Ready.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
from types import MappingProxyType
from typing import Any


GENERATED_APP_MANIFEST_PATH = Path("work/localmaxxing-app.json")
GENERATED_APP_SCHEMA_VERSION = 1
GENERATED_APP_V2_SCHEMA_VERSION = 2
MAX_GENERATED_APP_MANIFEST_BYTES = 1_000_000
MAX_GENERATED_APP_WORKFLOWS = 100
MAX_GENERATED_APP_MIGRATIONS = 1_000
MAX_STATIC_WORKFLOW_STEPS = 100
STATIC_WORKFLOW_PROTOCOL_VERSION = 1
STATIC_WORKFLOW_EVIDENCE_SCHEMA_VERSION = 1

STATIC_WEB_PROFILE = "static-web-v1"
PYTHON_STDLIB_WEB_PROFILE = "python-stdlib-web-v1"
PYTHON_HANDLER_WEB_PROFILE = "python-handler-web-v2"
SUPPORTED_RUNTIME_PROFILES = frozenset(
    {STATIC_WEB_PROFILE, PYTHON_STDLIB_WEB_PROFILE, PYTHON_HANDLER_WEB_PROFILE, "static-records-web-v1"}
)
NETWORK_CAPABILITIES = frozenset({"none", "loopback-only"})
FILESYSTEM_CAPABILITIES = frozenset({"app-data-only"})
V2_UI_PROFILE = "html-css-esmodules-csr-v1"
V2_BRIDGE_PROFILE = "window-lmx-call-v1"
V2_BRIDGE_NAVIGATION_POLICY = "packaged-content-only"
V2_BRIDGE_FRAME_POLICY = "top-frame-only"
V2_TRUST_ADOPTION_POLICY = "per-install-or-explicit-adoption-v1"
V2_TRUST_SIGNATURE_ALGORITHM = "ed25519-v1"
V2_UNRESOLVED_BINDING_SHA256 = "0" * 64
V2_DATA_MODES = frozenset({"ephemeral", "runtime-sqlite-v1"})
V2_MIGRATION_POLICIES = frozenset({"none", "forward-only-transactional-v1"})
V2_FILESYSTEM_POLICY = "runtime-brokered-only"
V2_FILE_OPERATIONS = frozenset({"selected-file-read-v1"})
V2_PYTHON_MODULES = frozenset(
    {
        "base64",
        "collections",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "html",
        "io",
        "itertools",
        "json",
        "math",
        "operator",
        "re",
        "statistics",
        "string",
        "typing",
        "unicodedata",
    }
)
V2_RUNTIME_SERVICES = frozenset(
    {
        "clock.v1",
        "errors.v1",
        "files.selected_csv_read.v1",
        "files.selected_read.v1",
        "handler.invoke.v1",
        "identifiers.v1",
        "logs.v1",
        "migrations.v1",
        "records.v1",
        "records.kernel.v1",
        "serialization.v1",
    }
)
STATIC_WORKFLOW_ACTIONS = frozenset(
    {
        "assert_checked",
        "assert_text",
        "assert_value",
        "assert_visible",
        "click",
        "fill",
        "resize",
    }
)
STATIC_WORKFLOW_PERSISTENCE_MODES = frozenset(
    {"not_applicable", "relaunch_reset_required"}
)
STATIC_WORKFLOW_NAVIGATION_POLICY = "artifact-origin-only"

_APP_ID = re.compile(
    r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$"
)
_SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?"
    r"(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$"
)
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEALTH_PATH = re.compile(r"^/[A-Za-z0-9/_-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MEDIA_TYPE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")
_FILE_EXTENSION = re.compile(r"^\.[a-z0-9][a-z0-9._-]{0,31}$")
_SAFE_STATIC_SELECTOR = re.compile(
    r'^(?:#[A-Za-z][A-Za-z0-9_-]{0,127}|\[data-omx="[A-Za-z][A-Za-z0-9_-]{0,127}"\])$'
)

_V1_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "app_id",
        "name",
        "version",
        "runtime_profile",
        "frontend",
        "backend",
        "window",
        "data",
        "capabilities",
        "acceptance_workflows",
        "static_workflow_protocol",
        "native_acceptance_workflows",
    }
)
_V2_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "app_id",
        "name",
        "version",
        "runtime_profile",
        "frontend",
        "handler",
        "window",
        "data",
        "capabilities",
        "python_capability_manifest",
        "trust",
        "bridge",
        "acceptance_workflows",
    }
)
_FRONTEND_FIELDS = frozenset({"root", "entry"})
_V2_FRONTEND_FIELDS = frozenset(
    {
        "profile",
        "root",
        "entry",
        "style_paths",
        "script_paths",
        "asset_paths",
    }
)
_BACKEND_FIELDS = frozenset(
    {"entry", "sources", "health_path", "ready_timeout_seconds"}
)
_V2_HANDLER_FIELDS = frozenset(
    {
        "entry",
        "sources",
        "methods",
        "required_python_modules",
        "required_runtime_services",
    }
)
_WINDOW_FIELDS = frozenset(
    {"width", "height", "minimum_width", "minimum_height"}
)
_DATA_FIELDS = frozenset({"schema_version", "migrations"})
_CAPABILITY_FIELDS = frozenset({"network", "filesystem"})
_V2_DATA_FIELDS = frozenset(
    {"mode", "schema_version", "migration_policy", "migrations"}
)
_V2_CAPABILITY_FIELDS = frozenset({"network", "filesystem", "file_grants"})
_V2_FILE_GRANT_FIELDS = frozenset(
    {"grant_id", "operation", "media_types", "extensions", "max_size_bytes"}
)
_V2_CAPABILITY_MANIFEST_FIELDS = frozenset(
    {"sha256", "minimum_runtime_version"}
)
_V2_TRUST_FIELDS = frozenset(
    {"publisher_identity_sha256", "adoption_policy", "signature_algorithm"}
)
_V2_BRIDGE_FIELDS = frozenset(
    {
        "profile",
        "navigation_policy",
        "frame_policy",
        "methods",
        "client_path",
        "client_sha256",
    }
)
_STATIC_PROTOCOL_FIELDS = frozenset(
    {"protocol_version", "navigation_policy", "persistence_mode", "workflows"}
)
_STATIC_WORKFLOW_FIELDS = frozenset(
    {"id", "timeout_seconds", "assertions", "relaunch_assertions"}
)
_STATIC_ASSERTION_FIELDS = frozenset({"action", "selector", "value", "expected"})
_STATIC_EVIDENCE_IDENTITY_FIELDS = frozenset(
    {
        "evidence_schema_version",
        "protocol_version",
        "artifact_sha256",
        "source_sha256",
        "workflow_protocol_sha256",
        "host_platform",
        "host_architecture",
        "started_at",
        "completed_at",
    }
)


class GeneratedAppManifestError(ValueError):
    """A stable, field-addressed generated-app manifest validation failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


def _mapping(value: object, field: str) -> Mapping[object, object]:
    if not isinstance(value, Mapping):
        raise GeneratedAppManifestError("mapping_required", field=field)
    return value


def _reject_unknown_fields(
    value: Mapping[object, object], allowed: frozenset[str], field: str
) -> None:
    unknown = sorted(
        str(key) for key in value if not isinstance(key, str) or key not in allowed
    )
    if unknown:
        raise GeneratedAppManifestError(
            "unknown_field", field=f"{field}.{unknown[0]}"
        )


def _text(value: object, field: str, *, max_chars: int = 500) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GeneratedAppManifestError("non_empty_text_required", field=field)
    normalized = value.strip()
    if len(normalized) > max_chars:
        raise GeneratedAppManifestError("text_too_large", field=field)
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        raise GeneratedAppManifestError("control_character_rejected", field=field)
    return normalized


def _bounded_int(
    value: object, field: str, *, minimum: int, maximum: int
) -> int:
    if type(value) is not int:
        raise GeneratedAppManifestError("integer_required", field=field)
    if value < minimum or value > maximum:
        raise GeneratedAppManifestError("integer_out_of_range", field=field)
    return value


def _identifier(value: object, field: str) -> str:
    normalized = _text(value, field, max_chars=128)
    if not _IDENTIFIER.fullmatch(normalized):
        raise GeneratedAppManifestError("invalid_identifier", field=field)
    return normalized


def _relative_path(value: object, field: str) -> str:
    normalized = _text(value, field, max_chars=1_024)
    if "\\" in normalized or "\x00" in normalized:
        raise GeneratedAppManifestError("unsafe_relative_path", field=field)
    path = PurePosixPath(normalized)
    if path.is_absolute() or normalized.startswith(("~/", "//")):
        raise GeneratedAppManifestError("unsafe_relative_path", field=field)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise GeneratedAppManifestError("unsafe_relative_path", field=field)
    if any(":" in part for part in path.parts):
        raise GeneratedAppManifestError("unsafe_relative_path", field=field)
    return path.as_posix()


def _string_sequence(
    value: object,
    field: str,
    *,
    maximum: int,
    normalizer,
) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise GeneratedAppManifestError("list_required", field=field)
    if len(value) > maximum:
        raise GeneratedAppManifestError("list_too_large", field=field)
    normalized = tuple(
        normalizer(item, f"{field}[{index}]") for index, item in enumerate(value)
    )
    if len(normalized) != len(set(normalized)):
        raise GeneratedAppManifestError("duplicate_list_item", field=field)
    return normalized


@dataclass(frozen=True)
class FrontendContract:
    root: str
    entry: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", _relative_path(self.root, "frontend.root"))
        object.__setattr__(self, "entry", _relative_path(self.entry, "frontend.entry"))

    def to_dict(self) -> dict[str, object]:
        return {"root": self.root, "entry": self.entry}

    @classmethod
    def from_mapping(cls, value: object) -> FrontendContract:
        mapping = _mapping(value, "frontend")
        _reject_unknown_fields(mapping, _FRONTEND_FIELDS, "frontend")
        return cls(
            root=mapping.get("root"),  # type: ignore[arg-type]
            entry=mapping.get("entry"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class BackendContract:
    entry: str
    health_path: str
    ready_timeout_seconds: int
    sources: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        entry = _relative_path(self.entry, "backend.entry")
        if PurePosixPath(entry).suffix.lower() != ".py":
            raise GeneratedAppManifestError(
                "python_backend_entry_required", field="backend.entry"
            )
        object.__setattr__(self, "entry", entry)
        health_path = _text(self.health_path, "backend.health_path", max_chars=256)
        if (
            not _HEALTH_PATH.fullmatch(health_path)
            or "//" in health_path
            or any(part == ".." for part in health_path.split("/"))
        ):
            raise GeneratedAppManifestError(
                "invalid_health_path", field="backend.health_path"
            )
        object.__setattr__(self, "health_path", health_path)
        object.__setattr__(
            self,
            "ready_timeout_seconds",
            _bounded_int(
                self.ready_timeout_seconds,
                "backend.ready_timeout_seconds",
                minimum=1,
                maximum=300,
            ),
        )
        sources = _string_sequence(
            self.sources,
            "backend.sources",
            maximum=256,
            normalizer=_relative_path,
        )
        for index, source in enumerate(sources):
            if PurePosixPath(source).suffix.lower() != ".py":
                raise GeneratedAppManifestError(
                    "python_backend_source_required",
                    field=f"backend.sources[{index}]",
                )
        if entry in sources:
            raise GeneratedAppManifestError(
                "backend_entry_duplicated_in_sources", field="backend.sources"
            )
        object.__setattr__(self, "sources", sources)

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "entry": self.entry,
            "health_path": self.health_path,
            "ready_timeout_seconds": self.ready_timeout_seconds,
        }
        if self.sources:
            payload["sources"] = list(self.sources)
        return payload

    @classmethod
    def from_mapping(cls, value: object) -> BackendContract:
        mapping = _mapping(value, "backend")
        _reject_unknown_fields(mapping, _BACKEND_FIELDS, "backend")
        return cls(
            entry=mapping.get("entry"),  # type: ignore[arg-type]
            health_path=mapping.get("health_path"),  # type: ignore[arg-type]
            ready_timeout_seconds=mapping.get("ready_timeout_seconds"),  # type: ignore[arg-type]
            sources=mapping.get("sources", ()),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class FrontendContractV2:
    profile: str
    root: str
    entry: str
    style_paths: tuple[str, ...]
    script_paths: tuple[str, ...]
    asset_paths: tuple[str, ...]

    def __post_init__(self) -> None:
        profile = _text(self.profile, "frontend.profile", max_chars=64).lower()
        if profile != V2_UI_PROFILE:
            raise GeneratedAppManifestError(
                "unsupported_v2_ui_profile", field="frontend.profile"
            )
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "root", _relative_path(self.root, "frontend.root"))
        entry = _relative_path(self.entry, "frontend.entry")
        if PurePosixPath(entry).suffix.lower() not in {".html", ".htm"}:
            raise GeneratedAppManifestError(
                "html_entry_required", field="frontend.entry"
            )
        object.__setattr__(self, "entry", entry)
        styles = _string_sequence(
            self.style_paths,
            "frontend.style_paths",
            maximum=256,
            normalizer=_relative_path,
        )
        scripts = _string_sequence(
            self.script_paths,
            "frontend.script_paths",
            maximum=256,
            normalizer=_relative_path,
        )
        assets = _string_sequence(
            self.asset_paths,
            "frontend.asset_paths",
            maximum=256,
            normalizer=_relative_path,
        )
        if not styles or not scripts:
            raise GeneratedAppManifestError(
                "csr_assets_required", field="frontend"
            )
        for index, path in enumerate(styles):
            if PurePosixPath(path).suffix.lower() != ".css":
                raise GeneratedAppManifestError(
                    "css_asset_required", field=f"frontend.style_paths[{index}]"
                )
        for index, path in enumerate(scripts):
            if PurePosixPath(path).suffix.lower() not in {".js", ".mjs"}:
                raise GeneratedAppManifestError(
                    "javascript_asset_required",
                    field=f"frontend.script_paths[{index}]",
                )
        all_paths = (entry, *styles, *scripts, *assets)
        if len(all_paths) != len(set(all_paths)):
            raise GeneratedAppManifestError(
                "frontend_path_duplicate", field="frontend"
            )
        object.__setattr__(self, "style_paths", styles)
        object.__setattr__(self, "script_paths", scripts)
        object.__setattr__(self, "asset_paths", assets)

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "root": self.root,
            "entry": self.entry,
            "style_paths": list(self.style_paths),
            "script_paths": list(self.script_paths),
            "asset_paths": list(self.asset_paths),
        }

    @classmethod
    def from_mapping(cls, value: object) -> FrontendContractV2:
        mapping = _mapping(value, "frontend")
        _reject_unknown_fields(mapping, _V2_FRONTEND_FIELDS, "frontend")
        return cls(
            profile=mapping.get("profile"),  # type: ignore[arg-type]
            root=mapping.get("root"),  # type: ignore[arg-type]
            entry=mapping.get("entry"),  # type: ignore[arg-type]
            style_paths=mapping.get("style_paths"),  # type: ignore[arg-type]
            script_paths=mapping.get("script_paths"),  # type: ignore[arg-type]
            asset_paths=mapping.get("asset_paths"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class PythonHandlerContractV2:
    entry: str
    sources: tuple[str, ...]
    methods: tuple[str, ...]
    required_python_modules: tuple[str, ...]
    required_runtime_services: tuple[str, ...]

    def __post_init__(self) -> None:
        entry = _relative_path(self.entry, "handler.entry")
        if PurePosixPath(entry).suffix.lower() != ".py":
            raise GeneratedAppManifestError(
                "python_handler_entry_required", field="handler.entry"
            )
        object.__setattr__(self, "entry", entry)
        sources = _string_sequence(
            self.sources,
            "handler.sources",
            maximum=256,
            normalizer=_relative_path,
        )
        for index, source in enumerate(sources):
            if PurePosixPath(source).suffix.lower() != ".py":
                raise GeneratedAppManifestError(
                    "python_handler_source_required",
                    field=f"handler.sources[{index}]",
                )
        if entry in sources:
            raise GeneratedAppManifestError(
                "handler_entry_duplicated_in_sources", field="handler.sources"
            )
        object.__setattr__(self, "sources", sources)
        methods = _string_sequence(
            self.methods,
            "handler.methods",
            maximum=256,
            normalizer=_identifier,
        )
        if not methods:
            raise GeneratedAppManifestError(
                "handler_method_required", field="handler.methods"
            )
        object.__setattr__(self, "methods", tuple(sorted(methods)))
        modules = _string_sequence(
            self.required_python_modules,
            "handler.required_python_modules",
            maximum=256,
            normalizer=lambda value, field: _identifier(value, field).lower(),
        )
        if not modules:
            raise GeneratedAppManifestError(
                "python_module_required", field="handler.required_python_modules"
            )
        unknown_modules = sorted(set(modules) - V2_PYTHON_MODULES)
        if unknown_modules:
            raise GeneratedAppManifestError(
                "unsupported_python_module",
                field=f"handler.required_python_modules:{unknown_modules[0]}",
            )
        object.__setattr__(self, "required_python_modules", tuple(sorted(modules)))
        services = _string_sequence(
            self.required_runtime_services,
            "handler.required_runtime_services",
            maximum=256,
            normalizer=lambda value, field: _identifier(value, field).lower(),
        )
        if "handler.invoke.v1" not in services:
            raise GeneratedAppManifestError(
                "handler_service_required", field="handler.required_runtime_services"
            )
        unknown_services = sorted(set(services) - V2_RUNTIME_SERVICES)
        if unknown_services:
            raise GeneratedAppManifestError(
                "unsupported_runtime_service",
                field=f"handler.required_runtime_services:{unknown_services[0]}",
            )
        object.__setattr__(self, "required_runtime_services", tuple(sorted(services)))

    def to_dict(self) -> dict[str, object]:
        return {
            "entry": self.entry,
            "sources": list(self.sources),
            "methods": list(self.methods),
            "required_python_modules": list(self.required_python_modules),
            "required_runtime_services": list(self.required_runtime_services),
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonHandlerContractV2:
        mapping = _mapping(value, "handler")
        _reject_unknown_fields(mapping, _V2_HANDLER_FIELDS, "handler")
        return cls(
            entry=mapping.get("entry"),  # type: ignore[arg-type]
            sources=mapping.get("sources"),  # type: ignore[arg-type]
            methods=mapping.get("methods"),  # type: ignore[arg-type]
            required_python_modules=mapping.get(  # type: ignore[arg-type]
                "required_python_modules"
            ),
            required_runtime_services=mapping.get(  # type: ignore[arg-type]
                "required_runtime_services"
            ),
        )


@dataclass(frozen=True)
class WindowContract:
    width: int
    height: int
    minimum_width: int
    minimum_height: int

    def __post_init__(self) -> None:
        width = _bounded_int(self.width, "window.width", minimum=320, maximum=7_680)
        height = _bounded_int(self.height, "window.height", minimum=240, maximum=4_320)
        minimum_width = _bounded_int(
            self.minimum_width, "window.minimum_width", minimum=320, maximum=7_680
        )
        minimum_height = _bounded_int(
            self.minimum_height, "window.minimum_height", minimum=240, maximum=4_320
        )
        if minimum_width > width:
            raise GeneratedAppManifestError(
                "minimum_exceeds_initial_size", field="window.minimum_width"
            )
        if minimum_height > height:
            raise GeneratedAppManifestError(
                "minimum_exceeds_initial_size", field="window.minimum_height"
            )
        object.__setattr__(self, "width", width)
        object.__setattr__(self, "height", height)
        object.__setattr__(self, "minimum_width", minimum_width)
        object.__setattr__(self, "minimum_height", minimum_height)

    def to_dict(self) -> dict[str, object]:
        return {
            "width": self.width,
            "height": self.height,
            "minimum_width": self.minimum_width,
            "minimum_height": self.minimum_height,
        }

    @classmethod
    def from_mapping(cls, value: object) -> WindowContract:
        mapping = _mapping(value, "window")
        _reject_unknown_fields(mapping, _WINDOW_FIELDS, "window")
        return cls(
            width=mapping.get("width"),  # type: ignore[arg-type]
            height=mapping.get("height"),  # type: ignore[arg-type]
            minimum_width=mapping.get("minimum_width"),  # type: ignore[arg-type]
            minimum_height=mapping.get("minimum_height"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class DataContract:
    schema_version: int
    migrations: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "schema_version",
            _bounded_int(
                self.schema_version, "data.schema_version", minimum=1, maximum=1_000_000
            ),
        )
        migrations = _string_sequence(
            self.migrations,
            "data.migrations",
            maximum=MAX_GENERATED_APP_MIGRATIONS,
            normalizer=_relative_path,
        )
        for index, migration in enumerate(migrations):
            if PurePosixPath(migration).suffix.lower() != ".sql":
                raise GeneratedAppManifestError(
                    "sql_migration_required", field=f"data.migrations[{index}]"
                )
        object.__setattr__(self, "migrations", migrations)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "migrations": list(self.migrations),
        }

    @classmethod
    def from_mapping(cls, value: object) -> DataContract:
        mapping = _mapping(value, "data")
        _reject_unknown_fields(mapping, _DATA_FIELDS, "data")
        return cls(
            schema_version=mapping.get("schema_version"),  # type: ignore[arg-type]
            migrations=mapping.get("migrations"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class CapabilityContract:
    network: str
    filesystem: str

    def __post_init__(self) -> None:
        network = _text(self.network, "capabilities.network", max_chars=64).lower()
        filesystem = _text(
            self.filesystem, "capabilities.filesystem", max_chars=64
        ).lower()
        if network not in NETWORK_CAPABILITIES:
            raise GeneratedAppManifestError(
                "unsupported_network_capability", field="capabilities.network"
            )
        if filesystem not in FILESYSTEM_CAPABILITIES:
            raise GeneratedAppManifestError(
                "unsupported_filesystem_capability", field="capabilities.filesystem"
            )
        object.__setattr__(self, "network", network)
        object.__setattr__(self, "filesystem", filesystem)

    def to_dict(self) -> dict[str, object]:
        return {"network": self.network, "filesystem": self.filesystem}

    @classmethod
    def from_mapping(cls, value: object) -> CapabilityContract:
        mapping = _mapping(value, "capabilities")
        _reject_unknown_fields(mapping, _CAPABILITY_FIELDS, "capabilities")
        return cls(
            network=mapping.get("network"),  # type: ignore[arg-type]
            filesystem=mapping.get("filesystem"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class DataContractV2:
    mode: str
    schema_version: int
    migration_policy: str
    migrations: tuple[str, ...]

    def __post_init__(self) -> None:
        mode = _text(self.mode, "data.mode", max_chars=64).lower()
        if mode not in V2_DATA_MODES:
            raise GeneratedAppManifestError(
                "unsupported_v2_data_mode", field="data.mode"
            )
        object.__setattr__(self, "mode", mode)
        object.__setattr__(
            self,
            "schema_version",
            _bounded_int(
                self.schema_version,
                "data.schema_version",
                minimum=1,
                maximum=1_000_000,
            ),
        )
        policy = _text(
            self.migration_policy, "data.migration_policy", max_chars=64
        ).lower()
        if policy not in V2_MIGRATION_POLICIES:
            raise GeneratedAppManifestError(
                "unsupported_v2_migration_policy", field="data.migration_policy"
            )
        object.__setattr__(self, "migration_policy", policy)
        migrations = _string_sequence(
            self.migrations,
            "data.migrations",
            maximum=MAX_GENERATED_APP_MIGRATIONS,
            normalizer=_relative_path,
        )
        for index, migration in enumerate(migrations):
            if PurePosixPath(migration).suffix.lower() != ".sql":
                raise GeneratedAppManifestError(
                    "sql_migration_required", field=f"data.migrations[{index}]"
                )
        if mode == "ephemeral" and (policy != "none" or migrations):
            raise GeneratedAppManifestError(
                "ephemeral_migrations_forbidden", field="data"
            )
        if mode == "runtime-sqlite-v1" and (
            policy != "forward-only-transactional-v1" or not migrations
        ):
            raise GeneratedAppManifestError(
                "runtime_sqlite_migration_required", field="data.migrations"
            )
        object.__setattr__(self, "migrations", migrations)

    def to_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "schema_version": self.schema_version,
            "migration_policy": self.migration_policy,
            "migrations": list(self.migrations),
        }

    @classmethod
    def from_mapping(cls, value: object) -> DataContractV2:
        mapping = _mapping(value, "data")
        _reject_unknown_fields(mapping, _V2_DATA_FIELDS, "data")
        return cls(
            mode=mapping.get("mode"),  # type: ignore[arg-type]
            schema_version=mapping.get("schema_version"),  # type: ignore[arg-type]
            migration_policy=mapping.get("migration_policy"),  # type: ignore[arg-type]
            migrations=mapping.get("migrations"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class FileGrantContractV2:
    grant_id: str
    operation: str
    media_types: tuple[str, ...]
    extensions: tuple[str, ...]
    max_size_bytes: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "grant_id", _identifier(self.grant_id, "capabilities.file_grants.id")
        )
        operation = _text(
            self.operation, "capabilities.file_grants.operation", max_chars=64
        ).lower()
        if operation not in V2_FILE_OPERATIONS:
            raise GeneratedAppManifestError(
                "unsupported_file_operation",
                field="capabilities.file_grants.operation",
            )
        object.__setattr__(self, "operation", operation)
        media_types = _string_sequence(
            self.media_types,
            "capabilities.file_grants.media_types",
            maximum=32,
            normalizer=lambda value, field: _text(value, field, max_chars=160).lower(),
        )
        if not media_types or any(not _MEDIA_TYPE.fullmatch(item) for item in media_types):
            raise GeneratedAppManifestError(
                "invalid_file_media_type", field="capabilities.file_grants.media_types"
            )
        extensions = _string_sequence(
            self.extensions,
            "capabilities.file_grants.extensions",
            maximum=32,
            normalizer=lambda value, field: _text(value, field, max_chars=32).lower(),
        )
        if not extensions or any(
            not _FILE_EXTENSION.fullmatch(item) for item in extensions
        ):
            raise GeneratedAppManifestError(
                "invalid_file_extension", field="capabilities.file_grants.extensions"
            )
        object.__setattr__(self, "media_types", tuple(sorted(media_types)))
        object.__setattr__(self, "extensions", tuple(sorted(extensions)))
        object.__setattr__(
            self,
            "max_size_bytes",
            _bounded_int(
                self.max_size_bytes,
                "capabilities.file_grants.max_size_bytes",
                minimum=1,
                maximum=128 * 1024 * 1024,
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "grant_id": self.grant_id,
            "operation": self.operation,
            "media_types": list(self.media_types),
            "extensions": list(self.extensions),
            "max_size_bytes": self.max_size_bytes,
        }

    @classmethod
    def from_mapping(cls, value: object) -> FileGrantContractV2:
        mapping = _mapping(value, "capabilities.file_grants")
        _reject_unknown_fields(
            mapping, _V2_FILE_GRANT_FIELDS, "capabilities.file_grants"
        )
        return cls(
            grant_id=mapping.get("grant_id"),  # type: ignore[arg-type]
            operation=mapping.get("operation"),  # type: ignore[arg-type]
            media_types=mapping.get("media_types"),  # type: ignore[arg-type]
            extensions=mapping.get("extensions"),  # type: ignore[arg-type]
            max_size_bytes=mapping.get("max_size_bytes"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class CapabilityContractV2:
    network: str
    filesystem: str
    file_grants: tuple[FileGrantContractV2, ...]

    def __post_init__(self) -> None:
        network = _text(self.network, "capabilities.network", max_chars=64).lower()
        filesystem = _text(
            self.filesystem, "capabilities.filesystem", max_chars=64
        ).lower()
        if network != "none":
            raise GeneratedAppManifestError(
                "v2_network_must_be_none", field="capabilities.network"
            )
        if filesystem != V2_FILESYSTEM_POLICY:
            raise GeneratedAppManifestError(
                "unsupported_v2_filesystem", field="capabilities.filesystem"
            )
        if len(self.file_grants) > 256 or any(
            not isinstance(item, FileGrantContractV2) for item in self.file_grants
        ):
            raise GeneratedAppManifestError(
                "invalid_file_grants", field="capabilities.file_grants"
            )
        ids = tuple(item.grant_id for item in self.file_grants)
        if len(ids) != len(set(ids)):
            raise GeneratedAppManifestError(
                "duplicate_list_item", field="capabilities.file_grants"
            )
        object.__setattr__(self, "network", network)
        object.__setattr__(self, "filesystem", filesystem)

    def to_dict(self) -> dict[str, object]:
        return {
            "network": self.network,
            "filesystem": self.filesystem,
            "file_grants": [item.to_dict() for item in self.file_grants],
        }

    @classmethod
    def from_mapping(cls, value: object) -> CapabilityContractV2:
        mapping = _mapping(value, "capabilities")
        _reject_unknown_fields(mapping, _V2_CAPABILITY_FIELDS, "capabilities")
        grants = mapping.get("file_grants")
        if isinstance(grants, (str, bytes)) or not isinstance(grants, Sequence):
            raise GeneratedAppManifestError(
                "list_required", field="capabilities.file_grants"
            )
        return cls(
            network=mapping.get("network"),  # type: ignore[arg-type]
            filesystem=mapping.get("filesystem"),  # type: ignore[arg-type]
            file_grants=tuple(FileGrantContractV2.from_mapping(item) for item in grants),
        )


@dataclass(frozen=True)
class PythonCapabilityManifestContractV2:
    sha256: str
    minimum_runtime_version: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "sha256", _digest(self.sha256, "python_capability_manifest.sha256"))
        version = _text(
            self.minimum_runtime_version,
            "python_capability_manifest.minimum_runtime_version",
            max_chars=128,
        )
        if not _SEMVER.fullmatch(version):
            raise GeneratedAppManifestError(
                "invalid_semver",
                field="python_capability_manifest.minimum_runtime_version",
            )
        object.__setattr__(self, "minimum_runtime_version", version)

    def to_dict(self) -> dict[str, str]:
        return {
            "sha256": self.sha256,
            "minimum_runtime_version": self.minimum_runtime_version,
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonCapabilityManifestContractV2:
        mapping = _mapping(value, "python_capability_manifest")
        _reject_unknown_fields(
            mapping,
            _V2_CAPABILITY_MANIFEST_FIELDS,
            "python_capability_manifest",
        )
        return cls(
            sha256=mapping.get("sha256"),  # type: ignore[arg-type]
            minimum_runtime_version=mapping.get("minimum_runtime_version"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class TrustContractV2:
    publisher_identity_sha256: str
    adoption_policy: str
    signature_algorithm: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "publisher_identity_sha256",
            _digest(self.publisher_identity_sha256, "trust.publisher_identity_sha256"),
        )
        adoption = _text(self.adoption_policy, "trust.adoption_policy", max_chars=64).lower()
        if adoption != V2_TRUST_ADOPTION_POLICY:
            raise GeneratedAppManifestError(
                "unsupported_trust_adoption_policy", field="trust.adoption_policy"
            )
        signature = _text(
            self.signature_algorithm, "trust.signature_algorithm", max_chars=64
        ).lower()
        if signature != V2_TRUST_SIGNATURE_ALGORITHM:
            raise GeneratedAppManifestError(
                "unsupported_signature_algorithm", field="trust.signature_algorithm"
            )
        object.__setattr__(self, "adoption_policy", adoption)
        object.__setattr__(self, "signature_algorithm", signature)

    def to_dict(self) -> dict[str, str]:
        return {
            "publisher_identity_sha256": self.publisher_identity_sha256,
            "adoption_policy": self.adoption_policy,
            "signature_algorithm": self.signature_algorithm,
        }

    @classmethod
    def from_mapping(cls, value: object) -> TrustContractV2:
        mapping = _mapping(value, "trust")
        _reject_unknown_fields(mapping, _V2_TRUST_FIELDS, "trust")
        return cls(
            publisher_identity_sha256=mapping.get("publisher_identity_sha256"),  # type: ignore[arg-type]
            adoption_policy=mapping.get("adoption_policy"),  # type: ignore[arg-type]
            signature_algorithm=mapping.get("signature_algorithm"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class BridgeContractV2:
    profile: str
    navigation_policy: str
    frame_policy: str
    methods: tuple[str, ...]
    client_path: str
    client_sha256: str

    def __post_init__(self) -> None:
        profile = _text(self.profile, "bridge.profile", max_chars=64).lower()
        navigation = _text(
            self.navigation_policy, "bridge.navigation_policy", max_chars=64
        ).lower()
        frame = _text(self.frame_policy, "bridge.frame_policy", max_chars=64).lower()
        if profile != V2_BRIDGE_PROFILE:
            raise GeneratedAppManifestError(
                "unsupported_bridge_profile", field="bridge.profile"
            )
        if navigation != V2_BRIDGE_NAVIGATION_POLICY:
            raise GeneratedAppManifestError(
                "unsupported_bridge_navigation", field="bridge.navigation_policy"
            )
        if frame != V2_BRIDGE_FRAME_POLICY:
            raise GeneratedAppManifestError(
                "unsupported_bridge_frame_policy", field="bridge.frame_policy"
            )
        methods = _string_sequence(
            self.methods,
            "bridge.methods",
            maximum=256,
            normalizer=lambda value, field: _identifier(value, field).lower(),
        )
        if "handler.invoke.v1" not in methods:
            raise GeneratedAppManifestError(
                "handler_bridge_method_required", field="bridge.methods"
            )
        unknown = sorted(set(methods) - V2_RUNTIME_SERVICES)
        if unknown:
            raise GeneratedAppManifestError(
                "unsupported_bridge_method", field=f"bridge.methods:{unknown[0]}"
            )
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "navigation_policy", navigation)
        object.__setattr__(self, "frame_policy", frame)
        object.__setattr__(self, "methods", tuple(sorted(methods)))
        client_path = _relative_path(self.client_path, "bridge.client_path")
        if PurePosixPath(client_path).suffix.lower() not in {".js", ".mjs"}:
            raise GeneratedAppManifestError(
                "javascript_bridge_client_required", field="bridge.client_path"
            )
        object.__setattr__(self, "client_path", client_path)
        object.__setattr__(
            self,
            "client_sha256",
            _digest(self.client_sha256, "bridge.client_sha256"),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "navigation_policy": self.navigation_policy,
            "frame_policy": self.frame_policy,
            "methods": list(self.methods),
            "client_path": self.client_path,
            "client_sha256": self.client_sha256,
        }

    @classmethod
    def from_mapping(cls, value: object) -> BridgeContractV2:
        mapping = _mapping(value, "bridge")
        _reject_unknown_fields(mapping, _V2_BRIDGE_FIELDS, "bridge")
        return cls(
            profile=mapping.get("profile"),  # type: ignore[arg-type]
            navigation_policy=mapping.get("navigation_policy"),  # type: ignore[arg-type]
            frame_policy=mapping.get("frame_policy"),  # type: ignore[arg-type]
            methods=mapping.get("methods"),  # type: ignore[arg-type]
            client_path=mapping.get("client_path"),  # type: ignore[arg-type]
            client_sha256=mapping.get("client_sha256"),  # type: ignore[arg-type]
        )


def _static_scalar(value: object, field: str) -> str:
    if not isinstance(value, str) or len(value) > 2_000:
        raise GeneratedAppManifestError("bounded_string_required", field=field)
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise GeneratedAppManifestError("control_character_rejected", field=field)
    return value


def _static_selector(value: object, field: str) -> str:
    selector = _text(value, field, max_chars=160)
    if not _SAFE_STATIC_SELECTOR.fullmatch(selector):
        raise GeneratedAppManifestError("unsafe_static_selector", field=field)
    return selector


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value.lower()):
        raise GeneratedAppManifestError("invalid_sha256", field=field)
    return value.lower()


def _timestamp(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GeneratedAppManifestError("timestamp_required", field=field)
    normalized = float(value)
    if not math.isfinite(normalized) or normalized <= 0:
        raise GeneratedAppManifestError("invalid_timestamp", field=field)
    return normalized


@dataclass(frozen=True)
class StaticWorkflowAssertion:
    action: str
    selector: str
    value: str | None = None
    expected: str | bool | None = None

    @classmethod
    def json_schema(cls) -> dict[str, object]:
        """Advertise the same bounded action forms consumed by this contract.

        Separate object alternatives prevent a generation schema from accepting
        fields that the corresponding action cannot execute. Semantic validation
        (including resize dimensions) still runs before admission.
        """
        alternatives = []
        for action in sorted(STATIC_WORKFLOW_ACTIONS):
            properties: dict[str, object] = {
                "action": {"type": "string", "enum": [action]},
                "selector": {"type": "string", "maxLength": 160,
                             "pattern": _SAFE_STATIC_SELECTOR.pattern},
            }
            required = ["action", "selector"]
            if action in {"fill", "resize"}:
                properties["value"] = {"type": "string", "maxLength": 2_000,
                                       "pattern": r"^[^\x00-\x1f\x7f]*$"}
                required.append("value")
                if action == "resize":
                    properties["value"]["pattern"] = (  # type: ignore[index]
                        r"^(?:[3-9][0-9]{2}|[1-7][0-9]{3})x(?:2[4-9][0-9]|[3-9][0-9]{2}|[1-4][0-9]{3})$")
            elif action in {"assert_text", "assert_value", "assert_checked"}:
                properties["expected"] = ({"type": "boolean"} if action == "assert_checked"
                    else {"type": "string", "maxLength": 2_000,
                          "pattern": r"^[^\x00-\x1f\x7f]*$"})
                required.append("expected")
            alternatives.append({"type": "object", "additionalProperties": False,
                                 "required": required, "properties": properties})
        return {"anyOf": alternatives}

    def __post_init__(self) -> None:
        action = _text(self.action, "static_workflow.action", max_chars=64).lower()
        if action not in STATIC_WORKFLOW_ACTIONS:
            raise GeneratedAppManifestError(
                "unsupported_static_workflow_action", field="static_workflow.action"
            )
        object.__setattr__(self, "action", action)
        object.__setattr__(
            self,
            "selector",
            _static_selector(self.selector, "static_workflow.selector"),
        )
        if action in {"fill", "resize"}:
            if self.expected is not None or self.value is None:
                raise GeneratedAppManifestError(
                    "static_assertion_shape_invalid", field=action
                )
            object.__setattr__(
                self,
                "value",
                _static_scalar(self.value, "static_workflow.value"),
            )
            if action == "resize" and not re.fullmatch(
                r"(?:[3-9][0-9]{2}|[1-7][0-9]{3})x(?:2[4-9][0-9]|[3-9][0-9]{2}|[1-4][0-9]{3})",
                str(self.value),
            ):
                raise GeneratedAppManifestError(
                    "static_resize_value_invalid", field=action
                )
        elif action in {"assert_text", "assert_value"}:
            if self.value is not None or not isinstance(self.expected, str):
                raise GeneratedAppManifestError(
                    "static_assertion_shape_invalid", field=action
                )
            object.__setattr__(
                self,
                "expected",
                _static_scalar(self.expected, "static_workflow.expected"),
            )
        elif action == "assert_checked":
            if self.value is not None or type(self.expected) is not bool:
                raise GeneratedAppManifestError(
                    "static_assertion_shape_invalid", field=action
                )
        elif self.value is not None or self.expected is not None:
            raise GeneratedAppManifestError(
                "static_assertion_shape_invalid", field=action
            )

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "action": self.action,
            "selector": self.selector,
        }
        if self.value is not None:
            payload["value"] = self.value
        if self.expected is not None:
            payload["expected"] = self.expected
        return payload

    @classmethod
    def from_mapping(cls, value: object) -> StaticWorkflowAssertion:
        mapping = _mapping(value, "static_workflow.assertion")
        _reject_unknown_fields(
            mapping,
            _STATIC_ASSERTION_FIELDS,
            "static_workflow.assertion",
        )
        return cls(
            action=mapping.get("action"),  # type: ignore[arg-type]
            selector=mapping.get("selector"),  # type: ignore[arg-type]
            value=mapping.get("value"),  # type: ignore[arg-type]
            expected=mapping.get("expected"),  # type: ignore[arg-type]
        )


def _static_assertions(value: object, field: str) -> tuple[StaticWorkflowAssertion, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise GeneratedAppManifestError("list_required", field=field)
    if not value:
        raise GeneratedAppManifestError("static_assertion_required", field=field)
    if len(value) > MAX_STATIC_WORKFLOW_STEPS:
        raise GeneratedAppManifestError("list_too_large", field=field)
    return tuple(
        item
        if isinstance(item, StaticWorkflowAssertion)
        else StaticWorkflowAssertion.from_mapping(item)
        for item in value
    )


@dataclass(frozen=True)
class StaticWorkflowContract:
    id: str
    timeout_seconds: int
    assertions: tuple[StaticWorkflowAssertion, ...]
    relaunch_assertions: tuple[StaticWorkflowAssertion, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "static_workflow.id"))
        object.__setattr__(
            self,
            "timeout_seconds",
            _bounded_int(
                self.timeout_seconds,
                "static_workflow.timeout_seconds",
                minimum=1,
                maximum=120,
            ),
        )
        object.__setattr__(
            self,
            "assertions",
            _static_assertions(self.assertions, "static_workflow.assertions"),
        )
        relaunch = self.relaunch_assertions
        if isinstance(relaunch, (str, bytes)) or not isinstance(relaunch, Sequence):
            raise GeneratedAppManifestError(
                "list_required", field="static_workflow.relaunch_assertions"
            )
        if len(relaunch) > MAX_STATIC_WORKFLOW_STEPS:
            raise GeneratedAppManifestError(
                "list_too_large", field="static_workflow.relaunch_assertions"
            )
        object.__setattr__(
            self,
            "relaunch_assertions",
            tuple(
                item
                if isinstance(item, StaticWorkflowAssertion)
                else StaticWorkflowAssertion.from_mapping(item)
                for item in relaunch
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "timeout_seconds": self.timeout_seconds,
            "assertions": [item.to_dict() for item in self.assertions],
            "relaunch_assertions": [
                item.to_dict() for item in self.relaunch_assertions
            ],
        }

    @classmethod
    def from_mapping(cls, value: object) -> StaticWorkflowContract:
        mapping = _mapping(value, "static_workflow")
        _reject_unknown_fields(mapping, _STATIC_WORKFLOW_FIELDS, "static_workflow")
        return cls(
            id=mapping.get("id"),  # type: ignore[arg-type]
            timeout_seconds=mapping.get("timeout_seconds"),  # type: ignore[arg-type]
            assertions=mapping.get("assertions"),  # type: ignore[arg-type]
            relaunch_assertions=mapping.get("relaunch_assertions", ()),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class StaticWorkflowProtocol:
    protocol_version: int
    navigation_policy: str
    persistence_mode: str
    workflows: tuple[StaticWorkflowContract, ...]

    def __post_init__(self) -> None:
        if self.protocol_version != STATIC_WORKFLOW_PROTOCOL_VERSION:
            raise GeneratedAppManifestError(
                "unsupported_static_workflow_protocol",
                field="static_workflow_protocol.protocol_version",
            )
        navigation = _text(
            self.navigation_policy,
            "static_workflow_protocol.navigation_policy",
            max_chars=64,
        ).lower()
        if navigation != STATIC_WORKFLOW_NAVIGATION_POLICY:
            raise GeneratedAppManifestError(
                "unsupported_static_navigation_policy",
                field="static_workflow_protocol.navigation_policy",
            )
        object.__setattr__(self, "navigation_policy", navigation)
        persistence = _text(
            self.persistence_mode,
            "static_workflow_protocol.persistence_mode",
            max_chars=64,
        ).lower()
        if persistence == "relaunch_required":
            raise GeneratedAppManifestError(
                "static_durable_persistence_unsupported",
                field="static_workflow_protocol.persistence_mode",
            )
        if persistence not in STATIC_WORKFLOW_PERSISTENCE_MODES:
            raise GeneratedAppManifestError(
                "unsupported_static_persistence_mode",
                field="static_workflow_protocol.persistence_mode",
            )
        object.__setattr__(self, "persistence_mode", persistence)
        if isinstance(self.workflows, (str, bytes)) or not isinstance(
            self.workflows, Sequence
        ):
            raise GeneratedAppManifestError(
                "list_required", field="static_workflow_protocol.workflows"
            )
        workflows = tuple(
            item
            if isinstance(item, StaticWorkflowContract)
            else StaticWorkflowContract.from_mapping(item)
            for item in self.workflows
        )
        if not workflows:
            raise GeneratedAppManifestError(
                "static_workflow_required", field="static_workflow_protocol.workflows"
            )
        if len(workflows) > MAX_GENERATED_APP_WORKFLOWS:
            raise GeneratedAppManifestError(
                "list_too_large", field="static_workflow_protocol.workflows"
            )
        if len({item.id for item in workflows}) != len(workflows):
            raise GeneratedAppManifestError(
                "duplicate_static_workflow", field="static_workflow_protocol.workflows"
            )
        has_relaunch = any(item.relaunch_assertions for item in workflows)
        if persistence == "relaunch_reset_required" and not has_relaunch:
            raise GeneratedAppManifestError(
                "relaunch_assertion_required",
                field="static_workflow_protocol.persistence_mode",
            )
        if persistence == "not_applicable" and has_relaunch:
            raise GeneratedAppManifestError(
                "relaunch_assertion_not_applicable",
                field="static_workflow_protocol.workflows",
            )
        object.__setattr__(self, "workflows", workflows)

    def to_dict(self) -> dict[str, object]:
        return {
            "protocol_version": self.protocol_version,
            "navigation_policy": self.navigation_policy,
            "persistence_mode": self.persistence_mode,
            "workflows": [item.to_dict() for item in self.workflows],
        }

    def digest(self) -> str:
        return hashlib.sha256(
            json.dumps(
                self.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        ).hexdigest()

    @classmethod
    def from_mapping(cls, value: object) -> StaticWorkflowProtocol:
        mapping = _mapping(value, "static_workflow_protocol")
        _reject_unknown_fields(
            mapping,
            _STATIC_PROTOCOL_FIELDS,
            "static_workflow_protocol",
        )
        return cls(
            protocol_version=mapping.get("protocol_version"),  # type: ignore[arg-type]
            navigation_policy=mapping.get("navigation_policy"),  # type: ignore[arg-type]
            persistence_mode=mapping.get("persistence_mode"),  # type: ignore[arg-type]
            workflows=mapping.get("workflows"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class StaticWorkflowEvidenceIdentity:
    evidence_schema_version: int
    protocol_version: int
    artifact_sha256: str
    source_sha256: str
    workflow_protocol_sha256: str
    host_platform: str
    host_architecture: str
    started_at: float
    completed_at: float

    def __post_init__(self) -> None:
        if self.evidence_schema_version != STATIC_WORKFLOW_EVIDENCE_SCHEMA_VERSION:
            raise GeneratedAppManifestError(
                "unsupported_static_workflow_evidence_schema",
                field="evidence_schema_version",
            )
        if self.protocol_version != STATIC_WORKFLOW_PROTOCOL_VERSION:
            raise GeneratedAppManifestError(
                "unsupported_static_workflow_protocol", field="protocol_version"
            )
        for field in ("artifact_sha256", "source_sha256", "workflow_protocol_sha256"):
            object.__setattr__(self, field, _digest(getattr(self, field), field))
        object.__setattr__(
            self, "host_platform", _identifier(self.host_platform, "host_platform").lower()
        )
        object.__setattr__(
            self,
            "host_architecture",
            _identifier(self.host_architecture, "host_architecture").lower(),
        )
        started = _timestamp(self.started_at, "started_at")
        completed = _timestamp(self.completed_at, "completed_at")
        if completed < started:
            raise GeneratedAppManifestError(
                "timestamp_order_invalid", field="completed_at"
            )
        object.__setattr__(self, "started_at", started)
        object.__setattr__(self, "completed_at", completed)

    def to_dict(self) -> dict[str, object]:
        return {
            "evidence_schema_version": self.evidence_schema_version,
            "protocol_version": self.protocol_version,
            "artifact_sha256": self.artifact_sha256,
            "source_sha256": self.source_sha256,
            "workflow_protocol_sha256": self.workflow_protocol_sha256,
            "host_platform": self.host_platform,
            "host_architecture": self.host_architecture,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }

    def require_current(
        self,
        *,
        artifact_sha256: str,
        source_sha256: str,
        workflow_protocol_sha256: str,
        host_platform: str,
        host_architecture: str,
    ) -> None:
        expected = {
            "artifact_sha256": _digest(artifact_sha256, "artifact_sha256"),
            "source_sha256": _digest(source_sha256, "source_sha256"),
            "workflow_protocol_sha256": _digest(
                workflow_protocol_sha256, "workflow_protocol_sha256"
            ),
            "host_platform": _identifier(host_platform, "host_platform").lower(),
            "host_architecture": _identifier(
                host_architecture, "host_architecture"
            ).lower(),
        }
        for field, value in expected.items():
            if getattr(self, field) != value:
                raise GeneratedAppManifestError(
                    "static_workflow_evidence_stale", field=field
                )

    @classmethod
    def from_mapping(cls, value: object) -> StaticWorkflowEvidenceIdentity:
        mapping = _mapping(value, "static_workflow_evidence_identity")
        _reject_unknown_fields(
            mapping,
            _STATIC_EVIDENCE_IDENTITY_FIELDS,
            "static_workflow_evidence_identity",
        )
        return cls(**dict(mapping))  # type: ignore[arg-type]


@dataclass(frozen=True)
class GeneratedAppManifest:
    schema_version: int
    app_id: str
    name: str
    version: str
    runtime_profile: str
    frontend: FrontendContract | FrontendContractV2
    backend: BackendContract | None
    window: WindowContract
    data: DataContract | DataContractV2
    capabilities: CapabilityContract | CapabilityContractV2
    acceptance_workflows: tuple[str, ...]
    static_workflow_protocol: StaticWorkflowProtocol | None = None
    handler: PythonHandlerContractV2 | None = None
    python_capability_manifest: PythonCapabilityManifestContractV2 | None = None
    trust: TrustContractV2 | None = None
    bridge: BridgeContractV2 | None = None
    capability_manifest: object | None = None
    native_acceptance_workflows: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version not in {
            GENERATED_APP_SCHEMA_VERSION,
            GENERATED_APP_V2_SCHEMA_VERSION,
            3,
        }:
            raise GeneratedAppManifestError(
                "unsupported_schema_version", field="schema_version"
            )
        app_id = _text(self.app_id, "app_id", max_chars=200).lower()
        if not _APP_ID.fullmatch(app_id):
            raise GeneratedAppManifestError("invalid_app_id", field="app_id")
        object.__setattr__(self, "app_id", app_id)
        object.__setattr__(self, "name", _text(self.name, "name", max_chars=120))
        version = _text(self.version, "version", max_chars=128)
        if not _SEMVER.fullmatch(version):
            raise GeneratedAppManifestError("invalid_semver", field="version")
        object.__setattr__(self, "version", version)
        profile = _text(self.runtime_profile, "runtime_profile", max_chars=64).lower()
        if profile not in SUPPORTED_RUNTIME_PROFILES:
            raise GeneratedAppManifestError(
                "unsupported_runtime_profile", field="runtime_profile"
            )
        object.__setattr__(self, "runtime_profile", profile)
        if not isinstance(self.window, WindowContract):
            raise GeneratedAppManifestError("window_contract_required", field="window")
        if self.schema_version != 3 and self.capability_manifest is not None:
            raise GeneratedAppManifestError("static_capability_forbidden_in_legacy")
        if self.schema_version == 3:
            from .static_records_contract import validate_static_manifest
            validate_static_manifest(self)
        elif self.schema_version == GENERATED_APP_SCHEMA_VERSION:
            if profile in {PYTHON_HANDLER_WEB_PROFILE, "static-records-web-v1"}:
                raise GeneratedAppManifestError(
                    "v2_profile_requires_schema_v2", field="runtime_profile"
                )
            if not isinstance(self.frontend, FrontendContract):
                raise GeneratedAppManifestError(
                    "frontend_contract_required", field="frontend"
                )
            if self.backend is not None and not isinstance(self.backend, BackendContract):
                raise GeneratedAppManifestError(
                    "backend_contract_required", field="backend"
                )
            if not isinstance(self.data, DataContract):
                raise GeneratedAppManifestError("data_contract_required", field="data")
            if not isinstance(self.capabilities, CapabilityContract):
                raise GeneratedAppManifestError(
                    "capability_contract_required", field="capabilities"
                )
            if any(
                value is not None
                for value in (
                    self.handler,
                    self.python_capability_manifest,
                    self.trust,
                    self.bridge,
                )
            ):
                raise GeneratedAppManifestError(
                    "v2_declaration_forbidden_in_v1", field="manifest"
                )
        else:
            if profile != PYTHON_HANDLER_WEB_PROFILE:
                raise GeneratedAppManifestError(
                    "unsupported_schema_version",
                    field="schema_version",
                )
            if not isinstance(self.frontend, FrontendContractV2):
                raise GeneratedAppManifestError(
                    "v2_frontend_contract_required", field="frontend"
                )
            if self.backend is not None:
                raise GeneratedAppManifestError(
                    "v2_legacy_backend_forbidden", field="backend"
                )
            if not isinstance(self.handler, PythonHandlerContractV2):
                raise GeneratedAppManifestError(
                    "python_handler_required", field="handler"
                )
            if not isinstance(self.data, DataContractV2):
                raise GeneratedAppManifestError(
                    "v2_data_contract_required", field="data"
                )
            if not isinstance(self.capabilities, CapabilityContractV2):
                raise GeneratedAppManifestError(
                    "v2_capability_contract_required", field="capabilities"
                )
            if not isinstance(
                self.python_capability_manifest,
                PythonCapabilityManifestContractV2,
            ):
                raise GeneratedAppManifestError(
                    "python_capability_manifest_required",
                    field="python_capability_manifest",
                )
            if not isinstance(self.trust, TrustContractV2):
                raise GeneratedAppManifestError(
                    "trust_contract_required", field="trust"
                )
            if not isinstance(self.bridge, BridgeContractV2):
                raise GeneratedAppManifestError(
                    "bridge_contract_required", field="bridge"
                )
            if PurePosixPath(self.frontend.root).parts[:1] != ("content",):
                raise GeneratedAppManifestError(
                    "v2_frontend_root_invalid", field="frontend.root"
                )
            handler_paths = (self.handler.entry, *self.handler.sources)
            if any(
                PurePosixPath(path).parts[:1] != ("handler",)
                for path in handler_paths
            ):
                raise GeneratedAppManifestError(
                    "v2_handler_root_invalid", field="handler"
                )
            if any(
                PurePosixPath(path).parts[:1] != ("migrations",)
                for path in self.data.migrations
            ):
                raise GeneratedAppManifestError(
                    "v2_migration_root_invalid", field="data.migrations"
                )
            if self.bridge.client_path not in self.frontend.script_paths:
                raise GeneratedAppManifestError(
                    "bridge_client_script_required",
                    field="bridge.client_path",
                )
            if self.static_workflow_protocol is not None:
                raise GeneratedAppManifestError(
                    "v2_static_workflow_protocol_forbidden",
                    field="static_workflow_protocol",
                )
            missing_bridge = set(self.handler.required_runtime_services) - set(
                self.bridge.methods
            )
            if missing_bridge:
                raise GeneratedAppManifestError(
                    "handler_service_missing_from_bridge",
                    field=f"bridge.methods:{sorted(missing_bridge)[0]}",
                )
            if self.data.mode == "runtime-sqlite-v1" and not {
                "records.v1",
                "migrations.v1",
            } <= set(self.handler.required_runtime_services):
                raise GeneratedAppManifestError(
                    "sqlite_services_required",
                    field="handler.required_runtime_services",
                )
            if self.capabilities.file_grants and not any(
                service in self.handler.required_runtime_services
                for service in {"files.selected_read.v1", "files.selected_csv_read.v1"}
            ):
                raise GeneratedAppManifestError(
                    "file_service_required",
                    field="handler.required_runtime_services",
                )

        workflows = _string_sequence(
            self.acceptance_workflows,
            "acceptance_workflows",
            maximum=MAX_GENERATED_APP_WORKFLOWS,
            normalizer=_identifier,
        )
        if not workflows:
            raise GeneratedAppManifestError(
                "acceptance_workflow_required", field="acceptance_workflows"
            )
        object.__setattr__(self, "acceptance_workflows", workflows)
        native_workflows = _string_sequence(self.native_acceptance_workflows,
            "native_acceptance_workflows", maximum=MAX_GENERATED_APP_WORKFLOWS, normalizer=_identifier)
        if native_workflows and (profile != STATIC_WEB_PROFILE or self.schema_version != 1
                or not set(native_workflows) <= set(workflows)):
            raise GeneratedAppManifestError('native_workflow_coverage_invalid', field='native_acceptance_workflows')
        object.__setattr__(self, 'native_acceptance_workflows', native_workflows)

        protocol = self.static_workflow_protocol
        if protocol is not None and not isinstance(protocol, StaticWorkflowProtocol):
            protocol = StaticWorkflowProtocol.from_mapping(protocol)
            object.__setattr__(self, "static_workflow_protocol", protocol)

        if profile == STATIC_WEB_PROFILE:
            if self.backend is not None:
                raise GeneratedAppManifestError(
                    "static_profile_forbids_backend", field="backend"
                )
            if self.capabilities.network != "none":
                raise GeneratedAppManifestError(
                    "static_profile_requires_no_network",
                    field="capabilities.network",
                )
            if protocol is not None and {
                workflow.id for workflow in protocol.workflows
            } != set(workflows) - set(native_workflows):
                raise GeneratedAppManifestError(
                    "static_workflow_coverage_mismatch",
                    field="static_workflow_protocol.workflows",
                )
        elif profile == PYTHON_STDLIB_WEB_PROFILE:
            if self.backend is None:
                raise GeneratedAppManifestError(
                    "python_profile_requires_backend", field="backend"
                )
            if self.capabilities.network != "loopback-only":
                raise GeneratedAppManifestError(
                    "python_profile_requires_loopback_only",
                    field="capabilities.network",
                )
            if protocol is not None:
                raise GeneratedAppManifestError(
                    "python_profile_forbids_static_workflow_protocol",
                    field="static_workflow_protocol",
                )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "app_id": self.app_id,
            "name": self.name,
            "version": self.version,
            "runtime_profile": self.runtime_profile,
            "frontend": self.frontend.to_dict(),
            "window": self.window.to_dict(),
            "data": self.data.to_dict(),
            "capabilities": self.capabilities.to_dict(),
            "acceptance_workflows": list(self.acceptance_workflows),
        }
        if self.schema_version == 3:
            payload.update(trust=self.trust.to_dict(), bridge=self.bridge.to_dict(),
                           capability_manifest=self.capability_manifest.to_dict())
        elif self.schema_version == GENERATED_APP_SCHEMA_VERSION:
            payload["backend"] = (
                self.backend.to_dict() if self.backend is not None else None
            )
            if self.static_workflow_protocol is not None:
                payload["static_workflow_protocol"] = (
                    self.static_workflow_protocol.to_dict()
                )
            if self.native_acceptance_workflows:
                payload['native_acceptance_workflows'] = list(self.native_acceptance_workflows)
        else:
            assert self.handler is not None
            assert self.python_capability_manifest is not None
            assert self.trust is not None
            assert self.bridge is not None
            payload.update(
                {
                    "handler": self.handler.to_dict(),
                    "python_capability_manifest": (
                        self.python_capability_manifest.to_dict()
                    ),
                    "trust": self.trust.to_dict(),
                    "bridge": self.bridge.to_dict(),
                }
            )
        return payload

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppManifest:
        mapping = _mapping(value, "manifest")
        schema_version = mapping.get("schema_version")
        if type(schema_version) is int and schema_version == 3:
            from .static_records_contract import StaticRecordsDataContract, StaticRecordsBridgeContract, StaticCapabilityContract
            fields = (_V2_TOP_LEVEL_FIELDS - {"handler", "python_capability_manifest"}) | {"capability_manifest"}
            _reject_unknown_fields(mapping, fields, "manifest")
            return cls(schema_version=3, app_id=mapping.get("app_id"), name=mapping.get("name"),
                version=mapping.get("version"), runtime_profile=mapping.get("runtime_profile"),
                frontend=FrontendContractV2.from_mapping(mapping.get("frontend")), backend=None,
                window=WindowContract.from_mapping(mapping.get("window")),
                data=StaticRecordsDataContract.from_mapping(mapping.get("data")),
                capabilities=CapabilityContractV2.from_mapping(mapping.get("capabilities")),
                acceptance_workflows=mapping.get("acceptance_workflows"),
                trust=TrustContractV2.from_mapping(mapping.get("trust")),
                bridge=StaticRecordsBridgeContract.from_mapping(mapping.get("bridge")),
                capability_manifest=StaticCapabilityContract.from_mapping(mapping.get("capability_manifest")))
        if schema_version == GENERATED_APP_SCHEMA_VERSION:
            _reject_unknown_fields(mapping, _V1_TOP_LEVEL_FIELDS, "manifest")
        elif schema_version == GENERATED_APP_V2_SCHEMA_VERSION:
            _reject_unknown_fields(mapping, _V2_TOP_LEVEL_FIELDS, "manifest")
        else:
            raise GeneratedAppManifestError(
                "unsupported_schema_version", field="schema_version"
            )
        backend_value = mapping.get("backend")
        if schema_version == GENERATED_APP_V2_SCHEMA_VERSION:
            return cls(
                schema_version=schema_version,
                app_id=mapping.get("app_id"),  # type: ignore[arg-type]
                name=mapping.get("name"),  # type: ignore[arg-type]
                version=mapping.get("version"),  # type: ignore[arg-type]
                runtime_profile=mapping.get("runtime_profile"),  # type: ignore[arg-type]
                frontend=FrontendContractV2.from_mapping(mapping.get("frontend")),
                backend=None,
                window=WindowContract.from_mapping(mapping.get("window")),
                data=DataContractV2.from_mapping(mapping.get("data")),
                capabilities=CapabilityContractV2.from_mapping(
                    mapping.get("capabilities")
                ),
                acceptance_workflows=mapping.get("acceptance_workflows"),  # type: ignore[arg-type]
                handler=PythonHandlerContractV2.from_mapping(mapping.get("handler")),
                python_capability_manifest=(
                    PythonCapabilityManifestContractV2.from_mapping(
                        mapping.get("python_capability_manifest")
                    )
                ),
                trust=TrustContractV2.from_mapping(mapping.get("trust")),
                bridge=BridgeContractV2.from_mapping(mapping.get("bridge")),
            )
        return cls(
            schema_version=schema_version,  # type: ignore[arg-type]
            app_id=mapping.get("app_id"),  # type: ignore[arg-type]
            name=mapping.get("name"),  # type: ignore[arg-type]
            version=mapping.get("version"),  # type: ignore[arg-type]
            runtime_profile=mapping.get("runtime_profile"),  # type: ignore[arg-type]
            frontend=FrontendContract.from_mapping(mapping.get("frontend")),
            backend=(
                BackendContract.from_mapping(backend_value)
                if backend_value is not None
                else None
            ),
            window=WindowContract.from_mapping(mapping.get("window")),
            data=DataContract.from_mapping(mapping.get("data")),
            capabilities=CapabilityContract.from_mapping(mapping.get("capabilities")),
            acceptance_workflows=mapping.get("acceptance_workflows"),  # type: ignore[arg-type]
            static_workflow_protocol=(
                StaticWorkflowProtocol.from_mapping(mapping.get("static_workflow_protocol"))
                if mapping.get("static_workflow_protocol") is not None
                else None
            ),
            native_acceptance_workflows=mapping.get('native_acceptance_workflows', ()),
        )


def render_generated_app_manifest(manifest: GeneratedAppManifest) -> str:
    if not isinstance(manifest, GeneratedAppManifest):
        raise GeneratedAppManifestError("manifest_instance_required", field="manifest")
    return json.dumps(
        manifest.to_dict(), sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False
    ) + "\n"


def generated_app_manifest_path(project_root: Path) -> Path:
    root = project_root.resolve()
    work = root / GENERATED_APP_MANIFEST_PATH.parent
    if work.is_symlink():
        raise GeneratedAppManifestError("symlink_directory_rejected", field="work")
    if work.exists() and not work.is_dir():
        raise GeneratedAppManifestError("directory_required", field="work")
    candidate = root / GENERATED_APP_MANIFEST_PATH
    if candidate.is_symlink():
        raise GeneratedAppManifestError(
            "symlink_manifest_rejected", field=str(GENERATED_APP_MANIFEST_PATH)
        )
    try:
        candidate.resolve(strict=False).relative_to(root)
    except (OSError, ValueError) as exc:
        raise GeneratedAppManifestError(
            "manifest_path_escapes_project", field=str(GENERATED_APP_MANIFEST_PATH)
        ) from exc
    return candidate


def parse_generated_app_manifest(path: Path) -> GeneratedAppManifest:
    manifest_path = Path(path)
    try:
        details = manifest_path.lstat()
    except FileNotFoundError as exc:
        raise GeneratedAppManifestError(
            "manifest_missing", field=manifest_path.name
        ) from exc
    except OSError as exc:
        raise GeneratedAppManifestError(
            "manifest_unreadable", field=manifest_path.name
        ) from exc
    if stat.S_ISLNK(details.st_mode):
        raise GeneratedAppManifestError(
            "symlink_manifest_rejected", field=manifest_path.name
        )
    if not stat.S_ISREG(details.st_mode):
        raise GeneratedAppManifestError(
            "regular_file_required", field=manifest_path.name
        )
    descriptor = -1
    try:
        descriptor = os.open(
            manifest_path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        data = _read_manifest_descriptor(
            descriptor,
            expected=details,
            field=manifest_path.name,
        )
    except GeneratedAppManifestError:
        raise
    except OSError as exc:
        raise GeneratedAppManifestError(
            "manifest_unreadable", field=manifest_path.name
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return _parse_generated_app_manifest_bytes(data, field=manifest_path.name)


def _parse_generated_app_manifest_bytes(
    data: bytes, *, field: str
) -> GeneratedAppManifest:
    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
        )
    except GeneratedAppManifestError:
        raise
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise GeneratedAppManifestError("invalid_json", field=field) from exc
    return GeneratedAppManifest.from_mapping(value)


def _manifest_dir_fd_supported() -> bool:
    """Return whether POSIX directory-fd opens work on this interpreter."""

    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return False
    supported = getattr(os, "supports_dir_fd", None)
    return bool(supported and os.open in supported)


def _reparse_point_attributes(metadata: os.stat_result) -> bool:
    attrs = int(getattr(metadata, "st_file_attributes", 0) or 0)
    marker = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return bool(attrs & marker)


def load_generated_app_manifest(project_root: Path) -> GeneratedAppManifest:
    """Read the canonical manifest through one no-follow descriptor chain."""

    root = Path(os.path.abspath(Path(project_root).expanduser()))
    field = GENERATED_APP_MANIFEST_PATH.name
    try:
        root_details = root.lstat()
    except FileNotFoundError as exc:
        raise GeneratedAppManifestError("manifest_missing", field=field) from exc
    except OSError as exc:
        raise GeneratedAppManifestError("manifest_unreadable", field=field) from exc
    if stat.S_ISLNK(root_details.st_mode) or _reparse_point_attributes(root_details):
        raise GeneratedAppManifestError(
            "symlink_directory_rejected", field="project_root"
        )
    if not stat.S_ISDIR(root_details.st_mode):
        raise GeneratedAppManifestError("directory_required", field="project_root")

    if not _manifest_dir_fd_supported():
        return _load_generated_app_manifest_absolute(root, root_details=root_details)

    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    root_fd = work_fd = manifest_fd = -1
    try:
        root_fd = os.open(root, directory_flags)
        if _directory_identity(root_details) != _directory_identity(os.fstat(root_fd)):
            raise GeneratedAppManifestError(
                "manifest_changed_during_read", field="project_root"
            )
        try:
            work_details = os.stat("work", dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise GeneratedAppManifestError("manifest_missing", field=field) from exc
        if stat.S_ISLNK(work_details.st_mode):
            raise GeneratedAppManifestError(
                "symlink_directory_rejected", field="work"
            )
        if not stat.S_ISDIR(work_details.st_mode):
            raise GeneratedAppManifestError("directory_required", field="work")
        work_fd = os.open("work", directory_flags, dir_fd=root_fd)
        if _directory_identity(work_details) != _directory_identity(os.fstat(work_fd)):
            raise GeneratedAppManifestError(
                "manifest_changed_during_read", field="work"
            )
        try:
            manifest_details = os.stat(
                field, dir_fd=work_fd, follow_symlinks=False
            )
        except FileNotFoundError as exc:
            raise GeneratedAppManifestError("manifest_missing", field=field) from exc
        if stat.S_ISLNK(manifest_details.st_mode):
            raise GeneratedAppManifestError(
                "symlink_manifest_rejected", field=field
            )
        if not stat.S_ISREG(manifest_details.st_mode):
            raise GeneratedAppManifestError("regular_file_required", field=field)
        manifest_fd = os.open(field, file_flags, dir_fd=work_fd)
        data = _read_manifest_descriptor(
            manifest_fd,
            expected=manifest_details,
            field=field,
        )
    except GeneratedAppManifestError:
        raise
    except OSError as exc:
        raise GeneratedAppManifestError("manifest_unreadable", field=field) from exc
    finally:
        for descriptor in (manifest_fd, work_fd, root_fd):
            if descriptor >= 0:
                os.close(descriptor)
    return _parse_generated_app_manifest_bytes(data, field=field)


def _load_generated_app_manifest_absolute(
    root: Path,
    *,
    root_details: os.stat_result,
) -> GeneratedAppManifest:
    """Windows / no-dir_fd manifest read with symlink and reparse rejection."""

    field = GENERATED_APP_MANIFEST_PATH.name
    after_root = root.lstat()
    if _directory_identity(root_details) != _directory_identity(after_root):
        raise GeneratedAppManifestError(
            "manifest_changed_during_read", field="project_root"
        )
    work = root / "work"
    try:
        work_details = work.lstat()
    except FileNotFoundError as exc:
        raise GeneratedAppManifestError("manifest_missing", field=field) from exc
    except OSError as exc:
        raise GeneratedAppManifestError("manifest_unreadable", field=field) from exc
    if (
        stat.S_ISLNK(work_details.st_mode)
        or _reparse_point_attributes(work_details)
        or not stat.S_ISDIR(work_details.st_mode)
    ):
        raise GeneratedAppManifestError(
            "symlink_directory_rejected"
            if (
                stat.S_ISLNK(work_details.st_mode)
                or _reparse_point_attributes(work_details)
            )
            else "directory_required",
            field="work",
        )
    manifest_path = work / field
    try:
        manifest_details = manifest_path.lstat()
    except FileNotFoundError as exc:
        raise GeneratedAppManifestError("manifest_missing", field=field) from exc
    except OSError as exc:
        raise GeneratedAppManifestError("manifest_unreadable", field=field) from exc
    if (
        stat.S_ISLNK(manifest_details.st_mode)
        or _reparse_point_attributes(manifest_details)
    ):
        raise GeneratedAppManifestError("symlink_manifest_rejected", field=field)
    if not stat.S_ISREG(manifest_details.st_mode):
        raise GeneratedAppManifestError("regular_file_required", field=field)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    manifest_fd = -1
    try:
        manifest_fd = os.open(manifest_path, file_flags)
        data = _read_manifest_descriptor(
            manifest_fd,
            expected=manifest_details,
            field=field,
        )
    except GeneratedAppManifestError:
        raise
    except OSError as exc:
        raise GeneratedAppManifestError("manifest_unreadable", field=field) from exc
    finally:
        if manifest_fd >= 0:
            os.close(manifest_fd)
    return _parse_generated_app_manifest_bytes(data, field=field)


def _read_manifest_descriptor(
    descriptor: int,
    *,
    expected: os.stat_result,
    field: str,
) -> bytes:
    before = os.fstat(descriptor)
    if _file_identity(expected) != _file_identity(before):
        raise GeneratedAppManifestError("manifest_changed_during_read", field=field)
    if not stat.S_ISREG(before.st_mode):
        raise GeneratedAppManifestError("regular_file_required", field=field)
    if before.st_size < 0 or before.st_size > MAX_GENERATED_APP_MANIFEST_BYTES:
        raise GeneratedAppManifestError("manifest_too_large", field=field)
    chunks: list[bytes] = []
    remaining = MAX_GENERATED_APP_MANIFEST_BYTES + 1
    while remaining:
        chunk = os.read(descriptor, min(1024 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    after = os.fstat(descriptor)
    if len(data) > MAX_GENERATED_APP_MANIFEST_BYTES:
        raise GeneratedAppManifestError("manifest_too_large", field=field)
    if _file_identity(before) != _file_identity(after) or len(data) != before.st_size:
        raise GeneratedAppManifestError("manifest_changed_during_read", field=field)
    return data


def _directory_identity(details: os.stat_result) -> tuple[int, int, int]:
    return (details.st_dev, details.st_ino, details.st_mode)


def _file_identity(
    details: os.stat_result,
) -> tuple[int, ...]:
    """Return a durable file identity for change detection.

    On Windows, ``Path.lstat`` and ``os.fstat`` can disagree on ``st_ctime_ns``
    for the same unmodified file (creation-time vs change-time semantics across
    APIs). Comparing ctime there false-triggers ``manifest_changed_during_read``
    during project creation. POSIX keeps ctime in the identity tuple.
    """

    identity = (
        details.st_dev,
        details.st_ino,
        details.st_mode,
        details.st_size,
        details.st_mtime_ns,
    )
    if os.name == "nt":
        return identity
    return identity + (details.st_ctime_ns,)


def _strict_json_object(pairs: list[tuple[str, object]]) -> Mapping[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise GeneratedAppManifestError("duplicate_json_key", field=key)
        result[key] = value
    return MappingProxyType(result)


def _reject_json_constant(value: str) -> None:
    raise GeneratedAppManifestError("non_finite_json_number", field=value)


__all__ = [
    "BackendContract",
    "BridgeContractV2",
    "CapabilityContract",
    "CapabilityContractV2",
    "DataContract",
    "DataContractV2",
    "FileGrantContractV2",
    "FrontendContract",
    "FrontendContractV2",
    "GENERATED_APP_MANIFEST_PATH",
    "GENERATED_APP_SCHEMA_VERSION",
    "GENERATED_APP_V2_SCHEMA_VERSION",
    "GeneratedAppManifest",
    "GeneratedAppManifestError",
    "PYTHON_HANDLER_WEB_PROFILE",
    "PYTHON_STDLIB_WEB_PROFILE",
    "PythonCapabilityManifestContractV2",
    "PythonHandlerContractV2",
    "STATIC_WORKFLOW_ACTIONS",
    "STATIC_WORKFLOW_EVIDENCE_SCHEMA_VERSION",
    "STATIC_WORKFLOW_NAVIGATION_POLICY",
    "STATIC_WORKFLOW_PROTOCOL_VERSION",
    "STATIC_WEB_PROFILE",
    "StaticWorkflowAssertion",
    "StaticWorkflowContract",
    "StaticWorkflowEvidenceIdentity",
    "StaticWorkflowProtocol",
    "SUPPORTED_RUNTIME_PROFILES",
    "TrustContractV2",
    "V2_BRIDGE_FRAME_POLICY",
    "V2_BRIDGE_NAVIGATION_POLICY",
    "V2_BRIDGE_PROFILE",
    "V2_FILESYSTEM_POLICY",
    "V2_RUNTIME_SERVICES",
    "V2_TRUST_ADOPTION_POLICY",
    "V2_TRUST_SIGNATURE_ALGORITHM",
    "V2_UNRESOLVED_BINDING_SHA256",
    "V2_UI_PROFILE",
    "WindowContract",
    "generated_app_manifest_path",
    "load_generated_app_manifest",
    "parse_generated_app_manifest",
    "render_generated_app_manifest",
]
