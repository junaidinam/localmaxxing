"""Versioned static records contract. No generated backend or Python authority."""
from dataclasses import dataclass, asdict
from pathlib import PurePosixPath
from .generated_app_schema import (
    DataContractV2, BridgeContractV2, GeneratedAppManifestError,
    PythonCapabilityManifestContractV2, _relative_path, _digest,
)

PROFILE = "static-records-web-v1"
BRIDGE = "window-lmx-records-v1"
DATA_MODE = "runtime-static-records-v1"
LAUNCH_SCHEMA = 9


@dataclass(frozen=True)
class StaticCapabilityContract(PythonCapabilityManifestContractV2):
    """Same digest/version primitive; serialized under capability_manifest."""


@dataclass(frozen=True)
class StaticRecordsDataContract(DataContractV2):
    def __post_init__(self):
        if type(self.schema_version) is not int or not 1 <= self.schema_version <= 65:
            raise GeneratedAppManifestError("static_data_version_invalid")
        if self.mode not in {"ephemeral", DATA_MODE}:
            raise GeneratedAppManifestError("static_data_mode_invalid")
        if not isinstance(self.migrations, (list, tuple)) or len(self.migrations) != self.schema_version - 1:
            raise GeneratedAppManifestError("static_migrations_invalid")
        paths = tuple(_relative_path(p, "data.migrations") for p in self.migrations)
        if len(set(paths)) != len(paths) or any(not p.startswith("migrations/") or not p.endswith(".json") for p in paths):
            raise GeneratedAppManifestError("static_migrations_invalid")
        object.__setattr__(self, "migrations", paths)
        if self.mode == "ephemeral":
            if self.schema_version != 1 or paths or self.migration_policy != "none":
                raise GeneratedAppManifestError("ephemeral_migrations_forbidden")
        elif self.migration_policy != "forward-only-json-v1" or (self.schema_version > 1 and not paths):
            raise GeneratedAppManifestError("static_migration_policy_invalid")


@dataclass(frozen=True)
class StaticRecordsBridgeContract(BridgeContractV2):
    def __post_init__(self):
        if (self.profile, self.navigation_policy, self.frame_policy) != (BRIDGE, "packaged-content-only", "top-frame-only"):
            raise GeneratedAppManifestError("static_bridge_policy_invalid")
        if not isinstance(self.methods, (list, tuple)) or tuple(self.methods) != ("records.v1",):
            raise GeneratedAppManifestError("static_bridge_methods_invalid")
        object.__setattr__(self, "methods", ("records.v1",))
        if _relative_path(self.client_path, "bridge.client_path") != "lmx-client.js":
            raise GeneratedAppManifestError("static_bridge_path_invalid")
        _digest(self.client_sha256, "bridge.client_sha256")


def validate_static_manifest(manifest):
    from .generated_app_schema import FrontendContractV2, CapabilityContractV2, TrustContractV2
    if manifest.runtime_profile != PROFILE or any(x is not None for x in (manifest.backend, manifest.handler, manifest.python_capability_manifest, manifest.static_workflow_protocol)):
        raise GeneratedAppManifestError("static_records_manifest_invalid")
    types = {"frontend": FrontendContractV2, "data": StaticRecordsDataContract,
             "capabilities": CapabilityContractV2, "trust": TrustContractV2,
             "bridge": StaticRecordsBridgeContract, "capability_manifest": StaticCapabilityContract}
    if any(not isinstance(getattr(manifest, k), t) for k, t in types.items()):
        raise GeneratedAppManifestError("static_records_contract_required")
    if manifest.capabilities.file_grants or not manifest.frontend.root.startswith("content/") or manifest.bridge.client_path not in manifest.frontend.script_paths:
        raise GeneratedAppManifestError("static_records_authority_invalid")


@dataclass(frozen=True)
class StaticRecordsRuntimePlan:
    kind: str
    launch_mode: str
    resource_transport: str
    navigation_policy: str
    content_root: str
    entry_path: str
    network_policy: str
    filesystem_policy: str
    frontend_asset_paths: tuple[str, ...]
    bridge_profile: str
    bridge_client_path: str
    bridge_client_sha256: str
    capability_manifest_sha256: str
    minimum_runtime_version: str
    publisher_identity_sha256: str
    adoption_policy: str
    signature_algorithm: str
    data_mode: str
    migration_policy: str

    def __post_init__(self):
        from .generated_app_profiles import StaticWebRuntimePlan, GeneratedAppProfileError
        StaticWebRuntimePlan(kind="static_web", launch_mode=self.launch_mode, resource_transport=self.resource_transport,
            navigation_policy=self.navigation_policy, content_root=self.content_root, entry_path=self.entry_path,
            network_policy=self.network_policy, filesystem_policy=self.filesystem_policy)
        if self.kind != "static_records_web":
            raise GeneratedAppProfileError("static_runtime_kind_invalid")
        from .generated_app_schema import TrustContractV2
        TrustContractV2(self.publisher_identity_sha256, self.adoption_policy, self.signature_algorithm)
        StaticCapabilityContract(self.capability_manifest_sha256, self.minimum_runtime_version)
        if self.bridge_profile != BRIDGE or self.bridge_client_path != self.content_root + "/lmx-client.js":
            raise GeneratedAppProfileError("static_bridge_path_invalid")
        _digest(self.bridge_client_sha256, "runtime.bridge_client_sha256")
        if not isinstance(self.frontend_asset_paths, (list, tuple)) or len(self.frontend_asset_paths) > 256:
            raise GeneratedAppProfileError("static_assets_invalid")
        paths = tuple(_relative_path(p, "runtime.frontend_asset_paths") for p in self.frontend_asset_paths)
        if len(set(paths)) != len(paths) or self.bridge_client_path not in paths or any(not p.startswith(self.content_root + "/") for p in paths):
            raise GeneratedAppProfileError("static_assets_invalid")
        object.__setattr__(self, "frontend_asset_paths", paths)
        if (self.data_mode, self.migration_policy) not in {("ephemeral", "none"), (DATA_MODE, "forward-only-json-v1")}:
            raise GeneratedAppProfileError("static_data_mode_invalid")

    def to_dict(self):
        value = asdict(self)
        value["frontend_asset_paths"] = list(self.frontend_asset_paths)
        return value

    @classmethod
    def from_mapping(cls, value):
        from dataclasses import fields
        from .generated_app_profiles import GeneratedAppProfileError
        if not isinstance(value, dict) or set(value) != {f.name for f in fields(cls)}:
            raise GeneratedAppProfileError("static_runtime_fields_invalid")
        return cls(**value)


def compile_static_records_profile(manifest):
    import hashlib
    from .generated_app_schema import render_generated_app_manifest, GENERATED_APP_MANIFEST_PATH
    from .generated_app_profiles import GeneratedAppLaunchPlan
    validate_static_manifest(manifest)
    root = manifest.frontend.root
    runtime = StaticRecordsRuntimePlan(kind="static_records_web", launch_mode="embedded_webview",
        resource_transport="app-resource", navigation_policy="packaged-content-only", content_root=root,
        entry_path=root + "/" + manifest.frontend.entry, network_policy="none", filesystem_policy="app-data-only",
        frontend_asset_paths=tuple(root + "/" + p for p in (*manifest.frontend.style_paths, *manifest.frontend.script_paths, *manifest.frontend.asset_paths)),
        bridge_profile=BRIDGE, bridge_client_path=root + "/" + manifest.bridge.client_path,
        bridge_client_sha256=manifest.bridge.client_sha256, capability_manifest_sha256=manifest.capability_manifest.sha256,
        minimum_runtime_version=manifest.capability_manifest.minimum_runtime_version,
        publisher_identity_sha256=manifest.trust.publisher_identity_sha256,
        adoption_policy=manifest.trust.adoption_policy, signature_algorithm=manifest.trust.signature_algorithm,
        data_mode=manifest.data.mode, migration_policy=manifest.data.migration_policy)
    return GeneratedAppLaunchPlan(schema_version=LAUNCH_SCHEMA, profile_compiler_version=1,
        source_manifest_path=GENERATED_APP_MANIFEST_PATH.as_posix(),
        source_manifest_sha256=hashlib.sha256(render_generated_app_manifest(manifest).encode()).hexdigest(),
        app_id=manifest.app_id, name=manifest.name, version=manifest.version, runtime_profile=PROFILE,
        runtime=runtime, window=manifest.window, data_schema_version=manifest.data.schema_version,
        data_migrations=manifest.data.migrations, acceptance_workflows=manifest.acceptance_workflows)
