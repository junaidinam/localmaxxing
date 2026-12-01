"""Closed runtime-profile compilers for generated application manifests.

Profile compilation is deterministic and non-launching.  It converts an
already validated source manifest into immutable data that a later trusted
builder and runtime host can consume.  Launch plans deliberately contain no
commands, argv, executables, environments, or arbitrary native API requests.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from pathlib import PurePosixPath
import re
from typing import Any

from .generated_app_schema import (
    GENERATED_APP_MANIFEST_PATH,
    PYTHON_HANDLER_WEB_PROFILE,
    PYTHON_STDLIB_WEB_PROFILE,
    STATIC_WEB_PROFILE,
    V2_BRIDGE_PROFILE,
    V2_FILESYSTEM_POLICY,
    V2_TRUST_ADOPTION_POLICY,
    V2_TRUST_SIGNATURE_ALGORITHM,
    FileGrantContractV2,
    GeneratedAppManifest,
    WindowContract,
    load_generated_app_manifest,
    render_generated_app_manifest,
)


GENERATED_APP_LAUNCH_PLAN_SCHEMA_VERSION = 1
STATIC_WEB_PROFILE_COMPILER_VERSION = 1
LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION = 2
LEGACY_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION = 1
LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION = 3
LEGACY_MIGRATING_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION = 2
LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION = 4
LEGACY_SEALED_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION = 3
PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION = 5
PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION = 4
PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION = 8
PYTHON_HANDLER_WEB_PROFILE_COMPILER_VERSION = 3

STATIC_RUNTIME_KIND = "static_web"
STATIC_LAUNCH_MODE = "embedded_webview"
STATIC_RESOURCE_TRANSPORT = "app-resource"
STATIC_NAVIGATION_POLICY = "packaged-content-only"
STATIC_NETWORK_POLICY = "none"
STATIC_FILESYSTEM_POLICY = "app-data-only"

PYTHON_RUNTIME_KIND = "python_stdlib_web"
PYTHON_LAUNCH_MODE = "supervised_loopback"
PYTHON_RESOURCE_TRANSPORT = "authenticated_loopback_http"
PYTHON_NAVIGATION_POLICY = "same_origin_loopback_only"
PYTHON_NETWORK_POLICY = "loopback-only"
PYTHON_FILESYSTEM_POLICY = "app-data-only"
PYTHON_BACKEND_PROTOCOL = "localmaxxing-python-stdlib-web-v1"
PYTHON_INTERPRETER_POLICY = "host-bundled-python"
PYTHON_BIND_HOST = "127.0.0.1"
PYTHON_HOST_VARIABLE = "LOCALMAXXING_BIND_HOST"
PYTHON_PORT_VARIABLE = "LOCALMAXXING_PORT"
PYTHON_TOKEN_VARIABLE = "LOCALMAXXING_AUTH_TOKEN"
PYTHON_DATA_DIRECTORY_VARIABLE = "LOCALMAXXING_APP_DATA_DIR"
PYTHON_PARENT_PID_VARIABLE = "LOCALMAXXING_PARENT_PID"
LEGACY_PYTHON_PORT_POLICY = "controller_reserved_ephemeral"
LEGACY_PYTHON_TOKEN_POLICY = "controller_generated_opaque"
PYTHON_PORT_POLICY = "controller_reserved_gateway_and_backend_ephemeral"
PYTHON_TOKEN_POLICY = "host_gateway_only"
PYTHON_DATA_DIRECTORY_POLICY = "app_private_writable"
PYTHON_PARENT_POLICY = "required_live_parent"
PYTHON_HEALTH_METHOD = "GET"
PYTHON_HEALTH_AUTHORIZATION = "bearer"
PYTHON_HEALTH_EXPECTED_STATUS = 200
PYTHON_HEALTH_CONTENT_TYPE = "application/json"
PYTHON_HEALTH_READY_FIELD = "status"
PYTHON_HEALTH_READY_VALUE = "ready"
PYTHON_SHUTDOWN_TRIGGER = "supervisor_terminate_or_parent_exit"
PYTHON_SHUTDOWN_GRACE_SECONDS = 5
PYTHON_SHUTDOWN_FORCE_POLICY = "kill_process_tree"

PYTHON_HANDLER_RUNTIME_KIND = "python_handler_web"
PYTHON_HANDLER_LAUNCH_MODE = "runtime_brokered_helper"
PYTHON_HANDLER_RESOURCE_TRANSPORT = "app-resource"
PYTHON_HANDLER_NAVIGATION_POLICY = "packaged-content-only"
PYTHON_HANDLER_NETWORK_POLICY = "none"
PYTHON_HANDLER_FILESYSTEM_POLICY = V2_FILESYSTEM_POLICY
PYTHON_HANDLER_HELPER_TRANSPORT = "bounded-ipc-v1"
PYTHON_HANDLER_HELPER_NETWORK_POLICY = "none"

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_APP_ID = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+){2,}$")
_SEMVER = re.compile(
    r"^(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_IDENTIFIER = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$")
_DOTTED_IDENTIFIER = re.compile(
    r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$"
)
_HEALTH_PATH = re.compile(r"^/[A-Za-z0-9/_-]*$")

_RUNTIME_PLAN_FIELDS = {
    "kind",
    "launch_mode",
    "resource_transport",
    "navigation_policy",
    "content_root",
    "entry_path",
    "network_policy",
    "filesystem_policy",
}
_PYTHON_RUNTIME_PLAN_FIELDS = _RUNTIME_PLAN_FIELDS | {
    "backend_entry_path",
    "backend_source_paths",
    "start",
    "health",
    "shutdown",
}
_PYTHON_HANDLER_RUNTIME_PLAN_FIELDS = _RUNTIME_PLAN_FIELDS | {
    "frontend_asset_paths",
    "file_grants",
    "handler_entry_path",
    "handler_source_paths",
    "handler_methods",
    "required_python_modules",
    "required_runtime_services",
    "bridge_profile",
    "bridge_client_path",
    "bridge_client_sha256",
    "helper_transport",
    "helper_network_policy",
    "python_capability_manifest_sha256",
    "minimum_runtime_version",
    "publisher_identity_sha256",
    "adoption_policy",
    "signature_algorithm",
    "data_mode",
    "migration_policy",
}
_PYTHON_START_FIELDS = {
    "protocol",
    "interpreter_policy",
    "bind_host",
    "host_variable",
    "port_variable",
    "token_variable",
    "data_directory_variable",
    "parent_pid_variable",
    "port_policy",
    "token_policy",
    "data_directory_policy",
    "parent_policy",
}
_PYTHON_HEALTH_FIELDS = {
    "method",
    "path",
    "authorization",
    "expected_status",
    "expected_content_type",
    "ready_field",
    "ready_value",
    "timeout_seconds",
}
_PYTHON_SHUTDOWN_FIELDS = {"trigger", "grace_seconds", "force_policy"}
_LAUNCH_PLAN_FIELDS = {
    "schema_version",
    "profile_compiler_version",
    "source_manifest_path",
    "source_manifest_sha256",
    "app_id",
    "name",
    "version",
    "runtime_profile",
    "runtime",
    "window",
    "data_schema_version",
    "acceptance_workflows",
}
_PYTHON_MIGRATION_LAUNCH_PLAN_FIELDS = _LAUNCH_PLAN_FIELDS | {"data_migrations"}
_WINDOW_FIELDS = {"width", "height", "minimum_width", "minimum_height"}


class GeneratedAppProfileError(ValueError):
    """A stable profile-compilation failure with an optional field address."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class StaticWebRuntimePlan:
    """The only runtime behavior admitted by ``static-web-v1``."""

    kind: str
    launch_mode: str
    resource_transport: str
    navigation_policy: str
    content_root: str
    entry_path: str
    network_policy: str
    filesystem_policy: str

    def __post_init__(self) -> None:
        expected = {
            "kind": STATIC_RUNTIME_KIND,
            "launch_mode": STATIC_LAUNCH_MODE,
            "resource_transport": STATIC_RESOURCE_TRANSPORT,
            "navigation_policy": STATIC_NAVIGATION_POLICY,
            "network_policy": STATIC_NETWORK_POLICY,
            "filesystem_policy": STATIC_FILESYSTEM_POLICY,
        }
        for field, required in expected.items():
            if getattr(self, field) != required:
                raise GeneratedAppProfileError(
                    "closed_runtime_policy_mismatch", field=f"runtime.{field}"
                )
        root = PurePosixPath(self.content_root)
        entry = PurePosixPath(self.entry_path)
        if root.is_absolute() or entry.is_absolute():
            raise GeneratedAppProfileError(
                "unsafe_compiled_path", field="runtime.entry_path"
            )
        if not root.parts or any(part in {"", ".", ".."} for part in root.parts):
            raise GeneratedAppProfileError(
                "unsafe_compiled_path", field="runtime.content_root"
            )
        if not entry.parts or any(part in {"", ".", ".."} for part in entry.parts):
            raise GeneratedAppProfileError(
                "unsafe_compiled_path", field="runtime.entry_path"
            )
        try:
            entry.relative_to(root)
        except ValueError as exc:
            raise GeneratedAppProfileError(
                "entry_outside_content_root", field="runtime.entry_path"
            ) from exc
        if entry.suffix.lower() not in {".html", ".htm"}:
            raise GeneratedAppProfileError(
                "static_html_entry_required", field="runtime.entry_path"
            )

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "launch_mode": self.launch_mode,
            "resource_transport": self.resource_transport,
            "navigation_policy": self.navigation_policy,
            "content_root": self.content_root,
            "entry_path": self.entry_path,
            "network_policy": self.network_policy,
            "filesystem_policy": self.filesystem_policy,
        }

    @classmethod
    def from_mapping(cls, value: object) -> StaticWebRuntimePlan:
        mapping = _closed_mapping(value, _RUNTIME_PLAN_FIELDS, "runtime")
        return cls(
            **{
                field: _required_string(mapping, field, "runtime")
                for field in _RUNTIME_PLAN_FIELDS
            }
        )


@dataclass(frozen=True)
class PythonBackendStartContract:
    """Fixed host-to-backend injection names; contains no injected values."""

    protocol: str
    interpreter_policy: str
    bind_host: str
    host_variable: str
    port_variable: str
    token_variable: str
    data_directory_variable: str
    parent_pid_variable: str
    port_policy: str
    token_policy: str
    data_directory_policy: str
    parent_policy: str

    def __post_init__(self) -> None:
        expected = {
            "protocol": PYTHON_BACKEND_PROTOCOL,
            "interpreter_policy": PYTHON_INTERPRETER_POLICY,
            "bind_host": PYTHON_BIND_HOST,
            "host_variable": PYTHON_HOST_VARIABLE,
            "port_variable": PYTHON_PORT_VARIABLE,
            "token_variable": PYTHON_TOKEN_VARIABLE,
            "data_directory_variable": PYTHON_DATA_DIRECTORY_VARIABLE,
            "parent_pid_variable": PYTHON_PARENT_PID_VARIABLE,
            "port_policy": self.port_policy,
            "token_policy": self.token_policy,
            "data_directory_policy": PYTHON_DATA_DIRECTORY_POLICY,
            "parent_policy": PYTHON_PARENT_POLICY,
        }
        _require_closed_values(self, expected, "runtime.start")
        if self.port_policy not in {LEGACY_PYTHON_PORT_POLICY, PYTHON_PORT_POLICY}:
            raise GeneratedAppProfileError(
                "closed_runtime_policy_mismatch", field="runtime.start.port_policy"
            )
        if self.token_policy not in {LEGACY_PYTHON_TOKEN_POLICY, PYTHON_TOKEN_POLICY}:
            raise GeneratedAppProfileError(
                "closed_runtime_policy_mismatch", field="runtime.start.token_policy"
            )

    def to_dict(self) -> dict[str, str]:
        return {
            field: getattr(self, field)
            for field in sorted(_PYTHON_START_FIELDS)
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonBackendStartContract:
        mapping = _closed_mapping(value, _PYTHON_START_FIELDS, "runtime.start")
        return cls(
            **{
                field: _required_string(mapping, field, "runtime.start")
                for field in _PYTHON_START_FIELDS
            }
        )


@dataclass(frozen=True)
class PythonBackendHealthContract:
    """Exact readiness probe contract for a supervised Python backend."""

    method: str
    path: str
    authorization: str
    expected_status: int
    expected_content_type: str
    ready_field: str
    ready_value: str
    timeout_seconds: int

    def __post_init__(self) -> None:
        expected = {
            "method": PYTHON_HEALTH_METHOD,
            "authorization": PYTHON_HEALTH_AUTHORIZATION,
            "expected_status": PYTHON_HEALTH_EXPECTED_STATUS,
            "expected_content_type": PYTHON_HEALTH_CONTENT_TYPE,
            "ready_field": PYTHON_HEALTH_READY_FIELD,
            "ready_value": PYTHON_HEALTH_READY_VALUE,
        }
        _require_closed_values(self, expected, "runtime.health")
        if (
            not isinstance(self.path, str)
            or not _HEALTH_PATH.fullmatch(self.path)
            or "//" in self.path
            or any(part == ".." for part in self.path.split("/"))
        ):
            raise GeneratedAppProfileError(
                "invalid_health_path", field="runtime.health.path"
            )
        if (
            type(self.timeout_seconds) is not int
            or self.timeout_seconds < 1
            or self.timeout_seconds > 300
        ):
            raise GeneratedAppProfileError(
                "invalid_health_timeout", field="runtime.health.timeout_seconds"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            field: getattr(self, field)
            for field in sorted(_PYTHON_HEALTH_FIELDS)
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonBackendHealthContract:
        mapping = _closed_mapping(value, _PYTHON_HEALTH_FIELDS, "runtime.health")
        return cls(
            method=_required_string(mapping, "method", "runtime.health"),
            path=_required_string(mapping, "path", "runtime.health"),
            authorization=_required_string(mapping, "authorization", "runtime.health"),
            expected_status=mapping.get("expected_status"),  # type: ignore[arg-type]
            expected_content_type=_required_string(
                mapping, "expected_content_type", "runtime.health"
            ),
            ready_field=_required_string(mapping, "ready_field", "runtime.health"),
            ready_value=_required_string(mapping, "ready_value", "runtime.health"),
            timeout_seconds=mapping.get("timeout_seconds"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class PythonBackendShutdownContract:
    """Bounded supervisor-owned shutdown behavior; never a model command."""

    trigger: str
    grace_seconds: int
    force_policy: str

    def __post_init__(self) -> None:
        _require_closed_values(
            self,
            {
                "trigger": PYTHON_SHUTDOWN_TRIGGER,
                "grace_seconds": PYTHON_SHUTDOWN_GRACE_SECONDS,
                "force_policy": PYTHON_SHUTDOWN_FORCE_POLICY,
            },
            "runtime.shutdown",
        )

    def to_dict(self) -> dict[str, object]:
        return {
            field: getattr(self, field)
            for field in sorted(_PYTHON_SHUTDOWN_FIELDS)
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonBackendShutdownContract:
        mapping = _closed_mapping(value, _PYTHON_SHUTDOWN_FIELDS, "runtime.shutdown")
        return cls(
            trigger=_required_string(mapping, "trigger", "runtime.shutdown"),
            grace_seconds=mapping.get("grace_seconds"),  # type: ignore[arg-type]
            force_policy=_required_string(mapping, "force_policy", "runtime.shutdown"),
        )


@dataclass(frozen=True)
class PythonStdlibWebRuntimePlan:
    """Closed runtime behavior admitted by ``python-stdlib-web-v1``."""

    kind: str
    launch_mode: str
    resource_transport: str
    navigation_policy: str
    content_root: str
    entry_path: str
    network_policy: str
    filesystem_policy: str
    backend_entry_path: str
    start: PythonBackendStartContract
    health: PythonBackendHealthContract
    shutdown: PythonBackendShutdownContract
    backend_source_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_closed_values(
            self,
            {
                "kind": PYTHON_RUNTIME_KIND,
                "launch_mode": PYTHON_LAUNCH_MODE,
                "resource_transport": PYTHON_RESOURCE_TRANSPORT,
                "navigation_policy": PYTHON_NAVIGATION_POLICY,
                "network_policy": PYTHON_NETWORK_POLICY,
                "filesystem_policy": PYTHON_FILESYSTEM_POLICY,
            },
            "runtime",
        )
        _validate_content_entry_paths(self.content_root, self.entry_path)
        backend = _validate_relative_compiled_path(
            self.backend_entry_path, "runtime.backend_entry_path"
        )
        if backend.suffix.lower() != ".py":
            raise GeneratedAppProfileError(
                "python_backend_entry_required", field="runtime.backend_entry_path"
            )
        if (
            not isinstance(self.backend_source_paths, tuple)
            or len(self.backend_source_paths) > 256
            or len(set(self.backend_source_paths)) != len(self.backend_source_paths)
        ):
            raise GeneratedAppProfileError(
                "invalid_backend_source_paths",
                field="runtime.backend_source_paths",
            )
        for index, source in enumerate(self.backend_source_paths):
            path = _validate_relative_compiled_path(
                source, f"runtime.backend_source_paths[{index}]"
            )
            if path.suffix.lower() != ".py":
                raise GeneratedAppProfileError(
                    "python_backend_source_required",
                    field=f"runtime.backend_source_paths[{index}]",
                )
            if path == backend:
                raise GeneratedAppProfileError(
                    "backend_entry_duplicated_in_sources",
                    field="runtime.backend_source_paths",
                )
            try:
                path.relative_to(backend.parent)
            except ValueError as exc:
                raise GeneratedAppProfileError(
                    "backend_source_outside_import_root",
                    field=f"runtime.backend_source_paths[{index}]",
                ) from exc
        if not isinstance(self.start, PythonBackendStartContract):
            raise GeneratedAppProfileError(
                "python_start_contract_required", field="runtime.start"
            )
        if not isinstance(self.health, PythonBackendHealthContract):
            raise GeneratedAppProfileError(
                "python_health_contract_required", field="runtime.health"
            )
        if not isinstance(self.shutdown, PythonBackendShutdownContract):
            raise GeneratedAppProfileError(
                "python_shutdown_contract_required", field="runtime.shutdown"
            )

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "kind": self.kind,
            "launch_mode": self.launch_mode,
            "resource_transport": self.resource_transport,
            "navigation_policy": self.navigation_policy,
            "content_root": self.content_root,
            "entry_path": self.entry_path,
            "network_policy": self.network_policy,
            "filesystem_policy": self.filesystem_policy,
            "backend_entry_path": self.backend_entry_path,
            "start": self.start.to_dict(),
            "health": self.health.to_dict(),
            "shutdown": self.shutdown.to_dict(),
        }
        if self.backend_source_paths:
            payload["backend_source_paths"] = list(self.backend_source_paths)
        return payload

    @classmethod
    def from_mapping(cls, value: object) -> PythonStdlibWebRuntimePlan:
        if isinstance(value, dict) and "backend_source_paths" not in value:
            value = {**value, "backend_source_paths": []}
        mapping = _closed_mapping(value, _PYTHON_RUNTIME_PLAN_FIELDS, "runtime")
        backend_source_paths = mapping.get("backend_source_paths")
        if not isinstance(backend_source_paths, list):
            raise GeneratedAppProfileError(
                "backend_source_path_list_required",
                field="runtime.backend_source_paths",
            )
        return cls(
            kind=_required_string(mapping, "kind", "runtime"),
            launch_mode=_required_string(mapping, "launch_mode", "runtime"),
            resource_transport=_required_string(mapping, "resource_transport", "runtime"),
            navigation_policy=_required_string(mapping, "navigation_policy", "runtime"),
            content_root=_required_string(mapping, "content_root", "runtime"),
            entry_path=_required_string(mapping, "entry_path", "runtime"),
            network_policy=_required_string(mapping, "network_policy", "runtime"),
            filesystem_policy=_required_string(mapping, "filesystem_policy", "runtime"),
            backend_entry_path=_required_string(mapping, "backend_entry_path", "runtime"),
            start=PythonBackendStartContract.from_mapping(mapping.get("start")),
            health=PythonBackendHealthContract.from_mapping(mapping.get("health")),
            shutdown=PythonBackendShutdownContract.from_mapping(mapping.get("shutdown")),
            backend_source_paths=tuple(backend_source_paths),
        )


@dataclass(frozen=True)
class PythonHandlerWebRuntimePlan:
    """Closed, non-launching plan for ``python-handler-web-v2`` admission."""

    kind: str
    launch_mode: str
    resource_transport: str
    navigation_policy: str
    content_root: str
    entry_path: str
    frontend_asset_paths: tuple[str, ...]
    network_policy: str
    filesystem_policy: str
    file_grants: tuple[FileGrantContractV2, ...]
    handler_entry_path: str
    handler_source_paths: tuple[str, ...]
    handler_methods: tuple[str, ...]
    required_python_modules: tuple[str, ...]
    required_runtime_services: tuple[str, ...]
    bridge_profile: str
    bridge_client_path: str
    bridge_client_sha256: str
    helper_transport: str
    helper_network_policy: str
    python_capability_manifest_sha256: str
    minimum_runtime_version: str
    publisher_identity_sha256: str
    adoption_policy: str
    signature_algorithm: str
    data_mode: str
    migration_policy: str

    def __post_init__(self) -> None:
        _require_closed_values(
            self,
            {
                "kind": PYTHON_HANDLER_RUNTIME_KIND,
                "launch_mode": PYTHON_HANDLER_LAUNCH_MODE,
                "resource_transport": PYTHON_HANDLER_RESOURCE_TRANSPORT,
                "navigation_policy": PYTHON_HANDLER_NAVIGATION_POLICY,
                "network_policy": PYTHON_HANDLER_NETWORK_POLICY,
                "filesystem_policy": PYTHON_HANDLER_FILESYSTEM_POLICY,
                "bridge_profile": V2_BRIDGE_PROFILE,
                "helper_transport": PYTHON_HANDLER_HELPER_TRANSPORT,
                "helper_network_policy": PYTHON_HANDLER_HELPER_NETWORK_POLICY,
                "adoption_policy": V2_TRUST_ADOPTION_POLICY,
                "signature_algorithm": V2_TRUST_SIGNATURE_ALGORITHM,
            },
            "runtime",
        )
        _validate_content_entry_paths(self.content_root, self.entry_path)
        content_root = _validate_relative_compiled_path(
            self.content_root, "runtime.content_root"
        )
        entry_path = _validate_relative_compiled_path(
            self.entry_path, "runtime.entry_path"
        )
        if (
            not isinstance(self.frontend_asset_paths, tuple)
            or not self.frontend_asset_paths
            or len(self.frontend_asset_paths) > 768
            or len(set(self.frontend_asset_paths))
            != len(self.frontend_asset_paths)
        ):
            raise GeneratedAppProfileError(
                "invalid_v2_runtime_list",
                field="runtime.frontend_asset_paths",
            )
        for index, asset in enumerate(self.frontend_asset_paths):
            path = _validate_relative_compiled_path(
                asset, f"runtime.frontend_asset_paths[{index}]"
            )
            if path == entry_path or not path.is_relative_to(content_root):
                raise GeneratedAppProfileError(
                    "v2_frontend_asset_outside_root",
                    field=f"runtime.frontend_asset_paths[{index}]",
                )
        bridge_client = _validate_relative_compiled_path(
            self.bridge_client_path, "runtime.bridge_client_path"
        )
        if bridge_client.as_posix() not in self.frontend_asset_paths:
            raise GeneratedAppProfileError(
                "bridge_client_asset_required",
                field="runtime.bridge_client_path",
            )
        if (
            not isinstance(self.file_grants, tuple)
            or len(self.file_grants) > 256
            or any(
                not isinstance(grant, FileGrantContractV2)
                for grant in self.file_grants
            )
        ):
            raise GeneratedAppProfileError(
                "invalid_v2_file_grants", field="runtime.file_grants"
            )
        grants = tuple(sorted(self.file_grants, key=lambda grant: grant.grant_id))
        if len({grant.grant_id for grant in grants}) != len(grants):
            raise GeneratedAppProfileError(
                "invalid_v2_file_grants", field="runtime.file_grants"
            )
        object.__setattr__(self, "file_grants", grants)
        handler = _validate_relative_compiled_path(
            self.handler_entry_path, "runtime.handler_entry_path"
        )
        if handler.suffix.lower() != ".py":
            raise GeneratedAppProfileError(
                "python_handler_entry_required", field="runtime.handler_entry_path"
            )
        for field, values in (
            ("handler_source_paths", self.handler_source_paths),
            ("handler_methods", self.handler_methods),
            ("required_python_modules", self.required_python_modules),
            ("required_runtime_services", self.required_runtime_services),
        ):
            if (
                not isinstance(values, tuple)
                or len(values) > 256
                or len(set(values)) != len(values)
            ):
                raise GeneratedAppProfileError(
                    "invalid_v2_runtime_list", field=f"runtime.{field}"
                )
            if field != "handler_source_paths" and not values:
                raise GeneratedAppProfileError(
                    "invalid_v2_runtime_list", field=f"runtime.{field}"
                )
        for index, source in enumerate(self.handler_source_paths):
            path = _validate_relative_compiled_path(
                source, f"runtime.handler_source_paths[{index}]"
            )
            if path.suffix.lower() != ".py":
                raise GeneratedAppProfileError(
                    "python_handler_source_required",
                    field=f"runtime.handler_source_paths[{index}]",
                )
            if path == handler:
                raise GeneratedAppProfileError(
                    "handler_entry_duplicated_in_sources",
                    field="runtime.handler_source_paths",
                )
        for field in (
            "handler_methods",
            "required_python_modules",
            "required_runtime_services",
        ):
            values = getattr(self, field)
            if any(
                not isinstance(item, str) or not _DOTTED_IDENTIFIER.fullmatch(item)
                for item in values
            ):
                raise GeneratedAppProfileError(
                    "invalid_v2_runtime_identifier", field=f"runtime.{field}"
                )
        if "handler.invoke.v1" not in self.required_runtime_services:
            raise GeneratedAppProfileError(
                "handler_service_required",
                field="runtime.required_runtime_services",
            )
        for field in (
            "python_capability_manifest_sha256",
            "publisher_identity_sha256",
            "bridge_client_sha256",
        ):
            if not isinstance(getattr(self, field), str) or not _SHA256.fullmatch(
                getattr(self, field)
            ):
                raise GeneratedAppProfileError(
                    "invalid_runtime_digest", field=f"runtime.{field}"
                )
        if not isinstance(self.minimum_runtime_version, str) or not _SEMVER.fullmatch(
            self.minimum_runtime_version
        ):
            raise GeneratedAppProfileError(
                "invalid_semver", field="runtime.minimum_runtime_version"
            )
        if self.data_mode not in {"ephemeral", "runtime-sqlite-v1"}:
            raise GeneratedAppProfileError(
                "unsupported_v2_data_mode", field="runtime.data_mode"
            )
        expected_migration = (
            "none"
            if self.data_mode == "ephemeral"
            else "forward-only-transactional-v1"
        )
        if self.migration_policy != expected_migration:
            raise GeneratedAppProfileError(
                "v2_migration_policy_mismatch", field="runtime.migration_policy"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "launch_mode": self.launch_mode,
            "resource_transport": self.resource_transport,
            "navigation_policy": self.navigation_policy,
            "content_root": self.content_root,
            "entry_path": self.entry_path,
            "frontend_asset_paths": list(self.frontend_asset_paths),
            "network_policy": self.network_policy,
            "filesystem_policy": self.filesystem_policy,
            "file_grants": [grant.to_dict() for grant in self.file_grants],
            "handler_entry_path": self.handler_entry_path,
            "handler_source_paths": list(self.handler_source_paths),
            "handler_methods": list(self.handler_methods),
            "required_python_modules": list(self.required_python_modules),
            "required_runtime_services": list(self.required_runtime_services),
            "bridge_profile": self.bridge_profile,
            "bridge_client_path": self.bridge_client_path,
            "bridge_client_sha256": self.bridge_client_sha256,
            "helper_transport": self.helper_transport,
            "helper_network_policy": self.helper_network_policy,
            "python_capability_manifest_sha256": (
                self.python_capability_manifest_sha256
            ),
            "minimum_runtime_version": self.minimum_runtime_version,
            "publisher_identity_sha256": self.publisher_identity_sha256,
            "adoption_policy": self.adoption_policy,
            "signature_algorithm": self.signature_algorithm,
            "data_mode": self.data_mode,
            "migration_policy": self.migration_policy,
        }

    @classmethod
    def from_mapping(cls, value: object) -> PythonHandlerWebRuntimePlan:
        mapping = _closed_mapping(
            value, _PYTHON_HANDLER_RUNTIME_PLAN_FIELDS, "runtime"
        )
        sequence_fields = {
            "frontend_asset_paths",
            "handler_source_paths",
            "handler_methods",
            "required_python_modules",
            "required_runtime_services",
        }
        values: dict[str, object] = {}
        for field in _PYTHON_HANDLER_RUNTIME_PLAN_FIELDS:
            if field == "file_grants":
                raw = mapping.get(field)
                if not isinstance(raw, list):
                    raise GeneratedAppProfileError(
                        "list_required", field="runtime.file_grants"
                    )
                values[field] = tuple(
                    FileGrantContractV2.from_mapping(item) for item in raw
                )
            elif field in sequence_fields:
                raw = mapping.get(field)
                if not isinstance(raw, list):
                    raise GeneratedAppProfileError(
                        "list_required", field=f"runtime.{field}"
                    )
                values[field] = tuple(raw)
            else:
                values[field] = _required_string(mapping, field, "runtime")
        return cls(**values)  # type: ignore[arg-type]


@dataclass(frozen=True)
class GeneratedAppLaunchPlan:
    """Immutable handoff from a profile compiler to later trusted phases."""

    schema_version: int
    profile_compiler_version: int
    source_manifest_path: str
    source_manifest_sha256: str
    app_id: str
    name: str
    version: str
    runtime_profile: str
    runtime: (
        StaticWebRuntimePlan
        | PythonStdlibWebRuntimePlan
        | PythonHandlerWebRuntimePlan
    )
    window: WindowContract
    data_schema_version: int
    data_migrations: tuple[str, ...]
    acceptance_workflows: tuple[str, ...]

    def __post_init__(self) -> None:
        expected_schemas = {
            "static-records-web-v1": {9},
            STATIC_WEB_PROFILE: {GENERATED_APP_LAUNCH_PLAN_SCHEMA_VERSION},
            PYTHON_STDLIB_WEB_PROFILE: {
                LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
            },
            PYTHON_HANDLER_WEB_PROFILE: {
                PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION
            },
        }.get(self.runtime_profile)
        if expected_schemas is None:
            raise GeneratedAppProfileError(
                "profile_compiler_mismatch", field="runtime_profile"
            )
        from .static_records_contract import StaticRecordsRuntimePlan
        expected_runtime_type = {
            "static-records-web-v1": StaticRecordsRuntimePlan,
            STATIC_WEB_PROFILE: StaticWebRuntimePlan,
            PYTHON_STDLIB_WEB_PROFILE: PythonStdlibWebRuntimePlan,
            PYTHON_HANDLER_WEB_PROFILE: PythonHandlerWebRuntimePlan,
        }[self.runtime_profile]
        if not isinstance(self.runtime, expected_runtime_type):
            raise GeneratedAppProfileError(
                "profile_compiler_mismatch", field="runtime_profile"
            )
        if type(self.schema_version) is not int or self.schema_version not in expected_schemas:
            raise GeneratedAppProfileError(
                "unsupported_launch_plan_schema", field="schema_version"
            )
        expected_compiler = {
            ("static-records-web-v1", 9): 1,
            (STATIC_WEB_PROFILE, GENERATED_APP_LAUNCH_PLAN_SCHEMA_VERSION):
                STATIC_WEB_PROFILE_COMPILER_VERSION,
            (PYTHON_STDLIB_WEB_PROFILE, LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION):
                LEGACY_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION,
            (PYTHON_STDLIB_WEB_PROFILE, LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION):
                LEGACY_MIGRATING_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION,
            (PYTHON_STDLIB_WEB_PROFILE, LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION):
                LEGACY_SEALED_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION,
            (PYTHON_STDLIB_WEB_PROFILE, PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION):
                PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION,
            (PYTHON_HANDLER_WEB_PROFILE, PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION):
                PYTHON_HANDLER_WEB_PROFILE_COMPILER_VERSION,
        }[(self.runtime_profile, self.schema_version)]
        if (
            type(self.profile_compiler_version) is not int
            or self.profile_compiler_version != expected_compiler
        ):
            raise GeneratedAppProfileError(
                "unsupported_profile_compiler_version",
                field="profile_compiler_version",
            )
        if self.source_manifest_path != GENERATED_APP_MANIFEST_PATH.as_posix():
            raise GeneratedAppProfileError(
                "unexpected_source_manifest_path", field="source_manifest_path"
            )
        if not _SHA256.fullmatch(self.source_manifest_sha256):
            raise GeneratedAppProfileError(
                "invalid_source_manifest_digest", field="source_manifest_sha256"
            )
        if not isinstance(self.app_id, str) or not _APP_ID.fullmatch(self.app_id):
            raise GeneratedAppProfileError("invalid_app_id", field="app_id")
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or self.name != self.name.strip()
            or len(self.name) > 120
            or any(ord(character) < 32 for character in self.name)
        ):
            raise GeneratedAppProfileError("invalid_app_name", field="name")
        if not isinstance(self.version, str) or not _SEMVER.fullmatch(self.version):
            raise GeneratedAppProfileError("invalid_semver", field="version")
        if not isinstance(self.window, WindowContract):
            raise GeneratedAppProfileError("window_contract_required", field="window")
        if type(self.data_schema_version) is not int or self.data_schema_version < 1:
            raise GeneratedAppProfileError(
                "invalid_data_schema_version", field="data_schema_version"
            )
        if (
            not isinstance(self.data_migrations, tuple)
            or len(self.data_migrations) > 256
            or len(set(self.data_migrations)) != len(self.data_migrations)
        ):
            raise GeneratedAppProfileError(
                "invalid_data_migrations", field="data_migrations"
            )
        for index, migration in enumerate(self.data_migrations):
            path = _validate_relative_compiled_path(
                migration, f"data_migrations[{index}]"
            )
            if path.suffix.lower() != (".json" if self.runtime_profile == "static-records-web-v1" else ".sql"):
                raise GeneratedAppProfileError(
                    "sql_migration_required", field=f"data_migrations[{index}]"
                )
        if self.runtime_profile == STATIC_WEB_PROFILE and self.data_migrations:
            raise GeneratedAppProfileError(
                "static_profile_forbids_migrations", field="data_migrations"
            )
        if self.runtime_profile == "static-records-web-v1":
            from .static_records_contract import StaticRecordsDataContract
            StaticRecordsDataContract(self.runtime.data_mode, self.data_schema_version, self.runtime.migration_policy, self.data_migrations)
        if (
            self.runtime_profile == PYTHON_STDLIB_WEB_PROFILE
            and self.schema_version == LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION
            and self.data_migrations
        ):
            raise GeneratedAppProfileError(
                "legacy_profile_forbids_migrations", field="data_migrations"
            )
        if self.runtime_profile == PYTHON_HANDLER_WEB_PROFILE:
            assert isinstance(self.runtime, PythonHandlerWebRuntimePlan)
            if self.runtime.data_mode == "ephemeral" and self.data_migrations:
                raise GeneratedAppProfileError(
                    "ephemeral_profile_forbids_migrations",
                    field="data_migrations",
                )
            if (
                self.runtime.data_mode == "runtime-sqlite-v1"
                and not self.data_migrations
            ):
                raise GeneratedAppProfileError(
                    "sqlite_profile_requires_migrations",
                    field="data_migrations",
                )
        if self.runtime_profile == PYTHON_STDLIB_WEB_PROFILE:
            assert isinstance(self.runtime, PythonStdlibWebRuntimePlan)
            if (
                self.schema_version
                != PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION
                and self.runtime.backend_source_paths
            ):
                raise GeneratedAppProfileError(
                    "legacy_profile_forbids_backend_sources",
                    field="runtime.backend_source_paths",
                )
            legacy = self.schema_version in {
                LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
            }
            expected_port_policy = (
                LEGACY_PYTHON_PORT_POLICY if legacy else PYTHON_PORT_POLICY
            )
            expected_token_policy = (
                LEGACY_PYTHON_TOKEN_POLICY if legacy else PYTHON_TOKEN_POLICY
            )
            if self.runtime.start.port_policy != expected_port_policy:
                raise GeneratedAppProfileError(
                    "profile_port_policy_mismatch", field="runtime.start.port_policy"
                )
            if self.runtime.start.token_policy != expected_token_policy:
                raise GeneratedAppProfileError(
                    "profile_token_policy_mismatch", field="runtime.start.token_policy"
                )
        if not self.acceptance_workflows:
            raise GeneratedAppProfileError(
                "acceptance_workflow_required", field="acceptance_workflows"
            )
        if (
            not isinstance(self.acceptance_workflows, tuple)
            or len(self.acceptance_workflows) > 64
            or any(
                not isinstance(item, str) or not _DOTTED_IDENTIFIER.fullmatch(item)
                for item in self.acceptance_workflows
            )
            or len(set(self.acceptance_workflows)) != len(self.acceptance_workflows)
        ):
            raise GeneratedAppProfileError(
                "invalid_acceptance_workflows", field="acceptance_workflows"
            )

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "profile_compiler_version": self.profile_compiler_version,
            "source_manifest_path": self.source_manifest_path,
            "source_manifest_sha256": self.source_manifest_sha256,
            "app_id": self.app_id,
            "name": self.name,
            "version": self.version,
            "runtime_profile": self.runtime_profile,
            "runtime": self.runtime.to_dict(),
            "window": self.window.to_dict(),
            "data_schema_version": self.data_schema_version,
            "acceptance_workflows": list(self.acceptance_workflows),
        }
        if (
            (
                self.runtime_profile == PYTHON_STDLIB_WEB_PROFILE
                and self.schema_version
                in {
                    LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                    LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                    PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                }
            )
            or self.runtime_profile in {PYTHON_HANDLER_WEB_PROFILE, "static-records-web-v1"}
        ):
            payload["data_migrations"] = list(self.data_migrations)
        return payload

    def digest(self) -> str:
        encoded = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def from_mapping(cls, value: object) -> GeneratedAppLaunchPlan:
        fields = (
            _PYTHON_MIGRATION_LAUNCH_PLAN_FIELDS
            if isinstance(value, dict)
            and (
                (
                    value.get("runtime_profile") == PYTHON_STDLIB_WEB_PROFILE
                    and value.get("schema_version")
                    in {
                        LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                        LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                        PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
                    }
                )
                or (
                    value.get("runtime_profile") in {PYTHON_HANDLER_WEB_PROFILE, "static-records-web-v1"}
                    and value.get("schema_version")
                    in {PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION, 9}
                )
            )
            else _LAUNCH_PLAN_FIELDS
        )
        mapping = _closed_mapping(value, fields, "manifest")
        window_mapping = _closed_mapping(mapping.get("window"), _WINDOW_FIELDS, "window")
        try:
            window = WindowContract(
                width=window_mapping.get("width"),  # type: ignore[arg-type]
                height=window_mapping.get("height"),  # type: ignore[arg-type]
                minimum_width=window_mapping.get("minimum_width"),  # type: ignore[arg-type]
                minimum_height=window_mapping.get("minimum_height"),  # type: ignore[arg-type]
            )
        except (TypeError, ValueError) as exc:
            raise GeneratedAppProfileError("invalid_window_contract", field="window") from exc
        workflows = mapping.get("acceptance_workflows")
        if not isinstance(workflows, list):
            raise GeneratedAppProfileError(
                "acceptance_workflow_list_required", field="acceptance_workflows"
            )
        migrations = mapping.get("data_migrations", [])
        if not isinstance(migrations, list):
            raise GeneratedAppProfileError(
                "data_migration_list_required", field="data_migrations"
            )
        runtime_profile = _required_string(mapping, "runtime_profile", "manifest")
        if runtime_profile == STATIC_WEB_PROFILE:
            runtime: (
                StaticWebRuntimePlan
                | PythonStdlibWebRuntimePlan
                | PythonHandlerWebRuntimePlan
            ) = (
                StaticWebRuntimePlan.from_mapping(mapping.get("runtime"))
            )
        elif runtime_profile == PYTHON_STDLIB_WEB_PROFILE:
            runtime = PythonStdlibWebRuntimePlan.from_mapping(mapping.get("runtime"))
        elif runtime_profile == PYTHON_HANDLER_WEB_PROFILE:
            runtime = PythonHandlerWebRuntimePlan.from_mapping(mapping.get("runtime"))
        elif runtime_profile == "static-records-web-v1":
            from .static_records_contract import StaticRecordsRuntimePlan
            runtime = StaticRecordsRuntimePlan.from_mapping(mapping.get("runtime"))
        else:
            raise GeneratedAppProfileError(
                "profile_compiler_mismatch", field="runtime_profile"
            )
        return cls(
            schema_version=mapping.get("schema_version"),  # type: ignore[arg-type]
            profile_compiler_version=mapping.get(  # type: ignore[arg-type]
                "profile_compiler_version"
            ),
            source_manifest_path=_required_string(mapping, "source_manifest_path", "manifest"),
            source_manifest_sha256=_required_string(mapping, "source_manifest_sha256", "manifest"),
            app_id=_required_string(mapping, "app_id", "manifest"),
            name=_required_string(mapping, "name", "manifest"),
            version=_required_string(mapping, "version", "manifest"),
            runtime_profile=runtime_profile,
            runtime=runtime,
            window=window,
            data_schema_version=mapping.get("data_schema_version"),  # type: ignore[arg-type]
            data_migrations=tuple(migrations),
            acceptance_workflows=tuple(workflows),
        )


def compile_static_web_profile(
    manifest: GeneratedAppManifest,
) -> GeneratedAppLaunchPlan:
    """Compile one validated ``static-web-v1`` manifest without side effects."""

    if not isinstance(manifest, GeneratedAppManifest):
        raise GeneratedAppProfileError("manifest_instance_required", field="manifest")
    if manifest.runtime_profile != STATIC_WEB_PROFILE:
        raise GeneratedAppProfileError(
            "profile_compiler_mismatch", field="runtime_profile"
        )
    if manifest.backend is not None:
        raise GeneratedAppProfileError("static_profile_forbids_backend", field="backend")
    if manifest.data.migrations:
        raise GeneratedAppProfileError(
            "static_profile_forbids_migrations", field="data.migrations"
        )
    if manifest.capabilities.network != STATIC_NETWORK_POLICY:
        raise GeneratedAppProfileError(
            "static_profile_requires_no_network", field="capabilities.network"
        )
    if manifest.capabilities.filesystem != STATIC_FILESYSTEM_POLICY:
        raise GeneratedAppProfileError(
            "static_profile_requires_app_data_only",
            field="capabilities.filesystem",
        )

    content_root = PurePosixPath(manifest.frontend.root)
    entry_path = content_root / PurePosixPath(manifest.frontend.entry)
    runtime = StaticWebRuntimePlan(
        kind=STATIC_RUNTIME_KIND,
        launch_mode=STATIC_LAUNCH_MODE,
        resource_transport=STATIC_RESOURCE_TRANSPORT,
        navigation_policy=STATIC_NAVIGATION_POLICY,
        content_root=content_root.as_posix(),
        entry_path=entry_path.as_posix(),
        network_policy=STATIC_NETWORK_POLICY,
        filesystem_policy=STATIC_FILESYSTEM_POLICY,
    )
    manifest_sha256 = hashlib.sha256(
        render_generated_app_manifest(manifest).encode("utf-8")
    ).hexdigest()
    return GeneratedAppLaunchPlan(
        schema_version=GENERATED_APP_LAUNCH_PLAN_SCHEMA_VERSION,
        profile_compiler_version=STATIC_WEB_PROFILE_COMPILER_VERSION,
        source_manifest_path=GENERATED_APP_MANIFEST_PATH.as_posix(),
        source_manifest_sha256=manifest_sha256,
        app_id=manifest.app_id,
        name=manifest.name,
        version=manifest.version,
        runtime_profile=manifest.runtime_profile,
        runtime=runtime,
        window=manifest.window,
        data_schema_version=manifest.data.schema_version,
        data_migrations=(),
        acceptance_workflows=manifest.acceptance_workflows,
    )


def compile_python_stdlib_web_profile(
    manifest: GeneratedAppManifest,
) -> GeneratedAppLaunchPlan:
    """Compile the reviewed Python backend protocol without launching it."""

    if not isinstance(manifest, GeneratedAppManifest):
        raise GeneratedAppProfileError("manifest_instance_required", field="manifest")
    if manifest.runtime_profile != PYTHON_STDLIB_WEB_PROFILE:
        raise GeneratedAppProfileError(
            "profile_compiler_mismatch", field="runtime_profile"
        )
    if manifest.backend is None:
        raise GeneratedAppProfileError(
            "python_profile_requires_backend", field="backend"
        )
    if manifest.capabilities.network != PYTHON_NETWORK_POLICY:
        raise GeneratedAppProfileError(
            "python_profile_requires_loopback_only", field="capabilities.network"
        )
    if manifest.capabilities.filesystem != PYTHON_FILESYSTEM_POLICY:
        raise GeneratedAppProfileError(
            "python_profile_requires_app_data_only",
            field="capabilities.filesystem",
        )

    content_root = PurePosixPath(manifest.frontend.root)
    entry_path = content_root / PurePosixPath(manifest.frontend.entry)
    runtime = PythonStdlibWebRuntimePlan(
        kind=PYTHON_RUNTIME_KIND,
        launch_mode=PYTHON_LAUNCH_MODE,
        resource_transport=PYTHON_RESOURCE_TRANSPORT,
        navigation_policy=PYTHON_NAVIGATION_POLICY,
        content_root=content_root.as_posix(),
        entry_path=entry_path.as_posix(),
        network_policy=PYTHON_NETWORK_POLICY,
        filesystem_policy=PYTHON_FILESYSTEM_POLICY,
        backend_entry_path=manifest.backend.entry,
        backend_source_paths=manifest.backend.sources,
        start=PythonBackendStartContract(
            protocol=PYTHON_BACKEND_PROTOCOL,
            interpreter_policy=PYTHON_INTERPRETER_POLICY,
            bind_host=PYTHON_BIND_HOST,
            host_variable=PYTHON_HOST_VARIABLE,
            port_variable=PYTHON_PORT_VARIABLE,
            token_variable=PYTHON_TOKEN_VARIABLE,
            data_directory_variable=PYTHON_DATA_DIRECTORY_VARIABLE,
            parent_pid_variable=PYTHON_PARENT_PID_VARIABLE,
            port_policy=PYTHON_PORT_POLICY,
            token_policy=PYTHON_TOKEN_POLICY,
            data_directory_policy=PYTHON_DATA_DIRECTORY_POLICY,
            parent_policy=PYTHON_PARENT_POLICY,
        ),
        health=PythonBackendHealthContract(
            method=PYTHON_HEALTH_METHOD,
            path=manifest.backend.health_path,
            authorization=PYTHON_HEALTH_AUTHORIZATION,
            expected_status=PYTHON_HEALTH_EXPECTED_STATUS,
            expected_content_type=PYTHON_HEALTH_CONTENT_TYPE,
            ready_field=PYTHON_HEALTH_READY_FIELD,
            ready_value=PYTHON_HEALTH_READY_VALUE,
            timeout_seconds=manifest.backend.ready_timeout_seconds,
        ),
        shutdown=PythonBackendShutdownContract(
            trigger=PYTHON_SHUTDOWN_TRIGGER,
            grace_seconds=PYTHON_SHUTDOWN_GRACE_SECONDS,
            force_policy=PYTHON_SHUTDOWN_FORCE_POLICY,
        ),
    )
    manifest_sha256 = hashlib.sha256(
        render_generated_app_manifest(manifest).encode("utf-8")
    ).hexdigest()
    return GeneratedAppLaunchPlan(
        schema_version=PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION,
        profile_compiler_version=PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION,
        source_manifest_path=GENERATED_APP_MANIFEST_PATH.as_posix(),
        source_manifest_sha256=manifest_sha256,
        app_id=manifest.app_id,
        name=manifest.name,
        version=manifest.version,
        runtime_profile=manifest.runtime_profile,
        runtime=runtime,
        window=manifest.window,
        data_schema_version=manifest.data.schema_version,
        data_migrations=manifest.data.migrations,
        acceptance_workflows=manifest.acceptance_workflows,
    )


def compile_python_handler_web_profile(
    manifest: GeneratedAppManifest,
) -> GeneratedAppLaunchPlan:
    """Compile one V2 handler manifest into a closed, non-launching plan."""

    if not isinstance(manifest, GeneratedAppManifest):
        raise GeneratedAppProfileError("manifest_instance_required", field="manifest")
    if manifest.runtime_profile != PYTHON_HANDLER_WEB_PROFILE:
        raise GeneratedAppProfileError(
            "profile_compiler_mismatch", field="runtime_profile"
        )
    if (
        manifest.handler is None
        or manifest.python_capability_manifest is None
        or manifest.trust is None
        or manifest.bridge is None
    ):
        raise GeneratedAppProfileError(
            "v2_manifest_declarations_required", field="manifest"
        )
    if manifest.capabilities.network != PYTHON_HANDLER_NETWORK_POLICY:
        raise GeneratedAppProfileError(
            "v2_profile_requires_no_network", field="capabilities.network"
        )
    if manifest.capabilities.filesystem != PYTHON_HANDLER_FILESYSTEM_POLICY:
        raise GeneratedAppProfileError(
            "v2_profile_requires_runtime_brokered_filesystem",
            field="capabilities.filesystem",
        )

    content_root = PurePosixPath(manifest.frontend.root)
    entry_path = content_root / PurePosixPath(manifest.frontend.entry)
    frontend_asset_paths = tuple(
        (content_root / PurePosixPath(path)).as_posix()
        for path in (
            *manifest.frontend.style_paths,
            *manifest.frontend.script_paths,
            *manifest.frontend.asset_paths,
        )
    )
    runtime = PythonHandlerWebRuntimePlan(
        kind=PYTHON_HANDLER_RUNTIME_KIND,
        launch_mode=PYTHON_HANDLER_LAUNCH_MODE,
        resource_transport=PYTHON_HANDLER_RESOURCE_TRANSPORT,
        navigation_policy=PYTHON_HANDLER_NAVIGATION_POLICY,
        content_root=content_root.as_posix(),
        entry_path=entry_path.as_posix(),
        frontend_asset_paths=frontend_asset_paths,
        network_policy=PYTHON_HANDLER_NETWORK_POLICY,
        filesystem_policy=PYTHON_HANDLER_FILESYSTEM_POLICY,
        file_grants=manifest.capabilities.file_grants,
        handler_entry_path=manifest.handler.entry,
        handler_source_paths=manifest.handler.sources,
        handler_methods=manifest.handler.methods,
        required_python_modules=manifest.handler.required_python_modules,
        required_runtime_services=manifest.handler.required_runtime_services,
        bridge_profile=manifest.bridge.profile,
        bridge_client_path=(
            content_root / PurePosixPath(manifest.bridge.client_path)
        ).as_posix(),
        bridge_client_sha256=manifest.bridge.client_sha256,
        helper_transport=PYTHON_HANDLER_HELPER_TRANSPORT,
        helper_network_policy=PYTHON_HANDLER_HELPER_NETWORK_POLICY,
        python_capability_manifest_sha256=(
            manifest.python_capability_manifest.sha256
        ),
        minimum_runtime_version=(
            manifest.python_capability_manifest.minimum_runtime_version
        ),
        publisher_identity_sha256=manifest.trust.publisher_identity_sha256,
        adoption_policy=manifest.trust.adoption_policy,
        signature_algorithm=manifest.trust.signature_algorithm,
        data_mode=manifest.data.mode,
        migration_policy=manifest.data.migration_policy,
    )
    manifest_sha256 = hashlib.sha256(
        render_generated_app_manifest(manifest).encode("utf-8")
    ).hexdigest()
    return GeneratedAppLaunchPlan(
        schema_version=PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION,
        profile_compiler_version=PYTHON_HANDLER_WEB_PROFILE_COMPILER_VERSION,
        source_manifest_path=GENERATED_APP_MANIFEST_PATH.as_posix(),
        source_manifest_sha256=manifest_sha256,
        app_id=manifest.app_id,
        name=manifest.name,
        version=manifest.version,
        runtime_profile=manifest.runtime_profile,
        runtime=runtime,
        window=manifest.window,
        data_schema_version=manifest.data.schema_version,
        data_migrations=manifest.data.migrations,
        acceptance_workflows=manifest.acceptance_workflows,
    )


def compile_generated_app_profile(
    manifest: GeneratedAppManifest,
) -> GeneratedAppLaunchPlan:
    """Dispatch only to a profile compiler that is implemented and reviewed."""

    if not isinstance(manifest, GeneratedAppManifest):
        raise GeneratedAppProfileError("manifest_instance_required", field="manifest")
    if manifest.runtime_profile == "static-records-web-v1":
        from .static_records_contract import compile_static_records_profile
        return compile_static_records_profile(manifest)
    if manifest.runtime_profile == STATIC_WEB_PROFILE:
        return compile_static_web_profile(manifest)
    if manifest.runtime_profile == PYTHON_STDLIB_WEB_PROFILE:
        return compile_python_stdlib_web_profile(manifest)
    if manifest.runtime_profile == PYTHON_HANDLER_WEB_PROFILE:
        return compile_python_handler_web_profile(manifest)
    raise GeneratedAppProfileError(
        "profile_compiler_unavailable", field="runtime_profile"
    )


def compile_generated_app_profile_from_project(
    project_root: Path,
) -> GeneratedAppLaunchPlan:
    """Load the canonical source manifest, then compile its reviewed profile."""

    return compile_generated_app_profile(load_generated_app_manifest(project_root))


def render_generated_app_launch_plan(plan: GeneratedAppLaunchPlan) -> str:
    if not isinstance(plan, GeneratedAppLaunchPlan):
        raise GeneratedAppProfileError("launch_plan_instance_required", field="plan")
    return json.dumps(
        plan.to_dict(), sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False
    ) + "\n"


def parse_generated_app_launch_plan(value: object) -> GeneratedAppLaunchPlan:
    """Parse an already decoded package manifest with an exact field contract."""

    return GeneratedAppLaunchPlan.from_mapping(value)


def _require_closed_values(
    value: object,
    expected: dict[str, object],
    address: str,
) -> None:
    for field, required in expected.items():
        actual = getattr(value, field)
        if type(actual) is not type(required) or actual != required:
            raise GeneratedAppProfileError(
                "closed_runtime_policy_mismatch", field=f"{address}.{field}"
            )


def _validate_relative_compiled_path(value: object, field: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise GeneratedAppProfileError("unsafe_compiled_path", field=field)
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or value.startswith(("~/", "//"))
        or not path.parts
        or any(part in {"", ".", ".."} or ":" in part for part in path.parts)
    ):
        raise GeneratedAppProfileError("unsafe_compiled_path", field=field)
    return path


def _validate_content_entry_paths(content_root: object, entry_path: object) -> None:
    root = _validate_relative_compiled_path(content_root, "runtime.content_root")
    entry = _validate_relative_compiled_path(entry_path, "runtime.entry_path")
    try:
        entry.relative_to(root)
    except ValueError as exc:
        raise GeneratedAppProfileError(
            "entry_outside_content_root", field="runtime.entry_path"
        ) from exc
    if entry.suffix.lower() not in {".html", ".htm"}:
        raise GeneratedAppProfileError(
            "web_html_entry_required", field="runtime.entry_path"
        )


def _closed_mapping(value: object, fields: set[str], address: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise GeneratedAppProfileError("object_required", field=address)
    unknown = sorted(set(value) - fields)
    missing = sorted(fields - set(value))
    if unknown:
        raise GeneratedAppProfileError("unknown_field", field=f"{address}.{unknown[0]}")
    if missing:
        raise GeneratedAppProfileError("missing_field", field=f"{address}.{missing[0]}")
    return value


def _required_string(mapping: dict[str, Any], field: str, address: str) -> str:
    value = mapping.get(field)
    if not isinstance(value, str):
        raise GeneratedAppProfileError("string_required", field=f"{address}.{field}")
    return value


__all__ = [
    "GENERATED_APP_LAUNCH_PLAN_SCHEMA_VERSION",
    "GeneratedAppLaunchPlan",
    "GeneratedAppProfileError",
    "LEGACY_MIGRATING_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION",
    "LEGACY_MIGRATING_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION",
    "LEGACY_SEALED_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION",
    "LEGACY_SEALED_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION",
    "LEGACY_PYTHON_PORT_POLICY",
    "LEGACY_PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION",
    "LEGACY_PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION",
    "LEGACY_PYTHON_TOKEN_POLICY",
    "PYTHON_BACKEND_PROTOCOL",
    "PYTHON_BIND_HOST",
    "PYTHON_DATA_DIRECTORY_VARIABLE",
    "PYTHON_DATA_DIRECTORY_POLICY",
    "PYTHON_FILESYSTEM_POLICY",
    "PYTHON_HEALTH_AUTHORIZATION",
    "PYTHON_HEALTH_CONTENT_TYPE",
    "PYTHON_HEALTH_EXPECTED_STATUS",
    "PYTHON_HEALTH_METHOD",
    "PYTHON_HEALTH_READY_FIELD",
    "PYTHON_HEALTH_READY_VALUE",
    "PYTHON_HANDLER_FILESYSTEM_POLICY",
    "PYTHON_HANDLER_HELPER_NETWORK_POLICY",
    "PYTHON_HANDLER_HELPER_TRANSPORT",
    "PYTHON_HANDLER_LAUNCH_MODE",
    "PYTHON_HANDLER_LAUNCH_PLAN_SCHEMA_VERSION",
    "PYTHON_HANDLER_NAVIGATION_POLICY",
    "PYTHON_HANDLER_NETWORK_POLICY",
    "PYTHON_HANDLER_RESOURCE_TRANSPORT",
    "PYTHON_HANDLER_RUNTIME_KIND",
    "PYTHON_HANDLER_WEB_PROFILE_COMPILER_VERSION",
    "PYTHON_HOST_VARIABLE",
    "PYTHON_INTERPRETER_POLICY",
    "PYTHON_LAUNCH_MODE",
    "PYTHON_NAVIGATION_POLICY",
    "PYTHON_NETWORK_POLICY",
    "PYTHON_PARENT_PID_VARIABLE",
    "PYTHON_PARENT_POLICY",
    "PYTHON_PORT_POLICY",
    "PYTHON_PORT_VARIABLE",
    "PYTHON_RESOURCE_TRANSPORT",
    "PYTHON_RUNTIME_KIND",
    "PYTHON_SHUTDOWN_FORCE_POLICY",
    "PYTHON_SHUTDOWN_GRACE_SECONDS",
    "PYTHON_SHUTDOWN_TRIGGER",
    "PYTHON_STDLIB_LAUNCH_PLAN_SCHEMA_VERSION",
    "PYTHON_STDLIB_WEB_PROFILE_COMPILER_VERSION",
    "PYTHON_TOKEN_VARIABLE",
    "PYTHON_TOKEN_POLICY",
    "PythonBackendHealthContract",
    "PythonBackendShutdownContract",
    "PythonBackendStartContract",
    "PythonHandlerWebRuntimePlan",
    "PythonStdlibWebRuntimePlan",
    "STATIC_FILESYSTEM_POLICY",
    "STATIC_LAUNCH_MODE",
    "STATIC_NAVIGATION_POLICY",
    "STATIC_NETWORK_POLICY",
    "STATIC_RESOURCE_TRANSPORT",
    "STATIC_RUNTIME_KIND",
    "STATIC_WEB_PROFILE_COMPILER_VERSION",
    "StaticWebRuntimePlan",
    "compile_generated_app_profile",
    "compile_generated_app_profile_from_project",
    "compile_python_handler_web_profile",
    "compile_python_stdlib_web_profile",
    "compile_static_web_profile",
    "parse_generated_app_launch_plan",
    "render_generated_app_launch_plan",
]
