"""Data-only activation handoff for the trusted generated-app desktop host."""

from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from localmaxxing_lmxapp.generated_app_profiles import (
    PYTHON_FILESYSTEM_POLICY,
    PYTHON_LAUNCH_MODE,
    PYTHON_NAVIGATION_POLICY,
    PYTHON_NETWORK_POLICY,
    PYTHON_RESOURCE_TRANSPORT,
    PYTHON_RUNTIME_KIND,
    PYTHON_HANDLER_FILESYSTEM_POLICY,
    PYTHON_HANDLER_LAUNCH_MODE,
    PYTHON_HANDLER_NAVIGATION_POLICY,
    PYTHON_HANDLER_NETWORK_POLICY,
    PYTHON_HANDLER_RESOURCE_TRANSPORT,
    PYTHON_HANDLER_RUNTIME_KIND,
    PythonHandlerWebRuntimePlan,
    STATIC_FILESYSTEM_POLICY,
    STATIC_LAUNCH_MODE,
    STATIC_NAVIGATION_POLICY,
    STATIC_NETWORK_POLICY,
    STATIC_RESOURCE_TRANSPORT,
    STATIC_RUNTIME_KIND,
)
from .generated_app_runtime import (
    GeneratedAppRuntimeError,
    PreparedGeneratedAppRuntime,
    prepare_generated_app_runtime,
    revalidate_generated_app_cache,
)
from localmaxxing_lmxapp.generated_app_schema import WindowContract
from localmaxxing_lmxapp.generated_app_security import GeneratedAppSecurityError
from localmaxxing_lmxapp.generated_app_signing import (
    GENERATED_APP_PUBLISHER_ENVELOPE_PATH,
    GeneratedAppSigningError,
    parse_generated_app_publisher_envelope,
)


GENERATED_APP_ACTIVATION_SCHEMA_VERSION = 2
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class GeneratedAppActivationError(ValueError):
    """A stable activation-contract failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppPythonHandlerActivation:
    """Data-only native-verification candidate for one sealed V2 package."""

    handler_entry_path: str
    handler_source_paths: tuple[str, ...]
    handler_methods: tuple[str, ...]
    required_python_modules: tuple[str, ...]
    required_runtime_services: tuple[str, ...]
    file_grants: tuple[dict[str, object], ...]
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
    signing_request_sha256: str
    signing_request_canonical_base64: str
    publisher_public_key_base64: str
    signature_base64: str
    data_mode: str
    migration_policy: str

    def __post_init__(self) -> None:
        for field in (
            "bridge_client_sha256",
            "python_capability_manifest_sha256",
            "publisher_identity_sha256",
            "signing_request_sha256",
        ):
            if not _SHA256.fullmatch(getattr(self, field)):
                raise GeneratedAppActivationError(
                    "invalid_python_handler_activation", field=field
                )
        try:
            signing_request = base64.b64decode(
                self.signing_request_canonical_base64, validate=True
            )
            public_key = base64.b64decode(
                self.publisher_public_key_base64, validate=True
            )
            signature = base64.b64decode(self.signature_base64, validate=True)
        except (ValueError, TypeError) as exc:
            raise GeneratedAppActivationError(
                "invalid_python_handler_activation", field="signature"
            ) from exc
        if (
            len(signing_request) > 65_536
            or len(public_key) != 32
            or len(signature) != 64
            or hashlib.sha256(signing_request).hexdigest()
            != self.signing_request_sha256
            or hashlib.sha256(public_key).hexdigest()
            != self.publisher_identity_sha256
        ):
            raise GeneratedAppActivationError(
                "invalid_python_handler_activation", field="signature"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "handler_entry_path": self.handler_entry_path,
            "handler_source_paths": list(self.handler_source_paths),
            "handler_methods": list(self.handler_methods),
            "required_python_modules": list(self.required_python_modules),
            "required_runtime_services": list(self.required_runtime_services),
            "file_grants": list(self.file_grants),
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
            "signing_request_sha256": self.signing_request_sha256,
            "signing_request_canonical_base64": (
                self.signing_request_canonical_base64
            ),
            "publisher_public_key_base64": self.publisher_public_key_base64,
            "signature_base64": self.signature_base64,
            "data_mode": self.data_mode,
            "migration_policy": self.migration_policy,
        }


@dataclass(frozen=True)
class GeneratedAppStaticRecordsActivation:
    bridge_client_path: str
    bridge_client_sha256: str
    capability_manifest_sha256: str
    minimum_runtime_version: str
    publisher_identity_sha256: str
    signing_request_sha256: str
    signing_request_canonical_base64: str
    publisher_public_key_base64: str
    signature_base64: str
    data_mode: str
    data_schema_version: int
    migration_policy: str

    def __post_init__(self):
        try:
            request = base64.b64decode(self.signing_request_canonical_base64, validate=True)
            key = base64.b64decode(self.publisher_public_key_base64, validate=True)
            signature = base64.b64decode(self.signature_base64, validate=True)
            valid = (len(request) <= 65536 and len(key) == 32 and len(signature) == 64
                and hashlib.sha256(request).hexdigest() == self.signing_request_sha256
                and hashlib.sha256(key).hexdigest() == self.publisher_identity_sha256
                and all(_SHA256.fullmatch(v) for v in (self.bridge_client_sha256, self.capability_manifest_sha256))
                and type(self.data_schema_version) is int and 1 <= self.data_schema_version <= 1_000_000
                and (self.data_mode, self.migration_policy) in {("ephemeral", "none"), ("runtime-static-records-v1", "forward-only-json-v1")})
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise GeneratedAppActivationError("invalid_static_records_activation")

    def to_dict(self):
        from dataclasses import asdict
        return asdict(self)


@dataclass(frozen=True)
class GeneratedAppActivation:
    schema_version: int
    canonical_artifact_path: Path
    artifact_sha256: str
    cache_path: Path
    cache_manifest_sha256: str
    resource_namespace: str
    content_root_path: Path
    entry_resource_path: str
    app_id: str
    name: str
    version: str
    artifact_role: str
    readiness: str
    product_ready: bool
    legacy_role: bool
    runtime_kind: str
    launch_mode: str
    resource_transport: str
    navigation_policy: str
    network_policy: str
    filesystem_policy: str
    window: WindowContract
    acceptance_workflows: tuple[str, ...]
    cache_reused: bool
    python_handler: GeneratedAppPythonHandlerActivation | None = None
    static_records: GeneratedAppStaticRecordsActivation | None = None

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != (3 if self.runtime_kind == "static_records_web" else GENERATED_APP_ACTIVATION_SCHEMA_VERSION):
            raise GeneratedAppActivationError(
                "unsupported_activation_schema", field="schema_version"
            )
        for field in (
            "artifact_sha256",
            "cache_manifest_sha256",
            "resource_namespace",
        ):
            value = getattr(self, field)
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise GeneratedAppActivationError(
                    "invalid_activation_digest", field=field
                )
        if self.resource_namespace != self.artifact_sha256:
            raise GeneratedAppActivationError(
                "resource_namespace_mismatch", field="resource_namespace"
            )
        role_readiness = {
            "project_shell": "project_created",
            "generated_preview": "verified_preview",
            "product_candidate": "verification_passed",
            "generated_application": "product_ready",
        }
        if role_readiness.get(self.artifact_role) != self.readiness:
            raise GeneratedAppActivationError(
                "activation_role_mismatch", field="readiness"
            )
        if type(self.product_ready) is not bool or self.product_ready != (
            self.artifact_role == "generated_application"
        ):
            raise GeneratedAppActivationError(
                "activation_role_mismatch", field="product_ready"
            )
        if type(self.legacy_role) is not bool or (
            self.legacy_role and self.artifact_role != "project_shell"
        ):
            raise GeneratedAppActivationError(
                "activation_role_mismatch", field="legacy_role"
            )
        expected_by_runtime = {
            "static_records_web": {
                "runtime_kind": "static_records_web", "launch_mode": STATIC_LAUNCH_MODE,
                "resource_transport": STATIC_RESOURCE_TRANSPORT, "navigation_policy": STATIC_NAVIGATION_POLICY,
                "network_policy": STATIC_NETWORK_POLICY, "filesystem_policy": STATIC_FILESYSTEM_POLICY,
            },
            STATIC_RUNTIME_KIND: {
                "runtime_kind": STATIC_RUNTIME_KIND,
                "launch_mode": STATIC_LAUNCH_MODE,
                "resource_transport": STATIC_RESOURCE_TRANSPORT,
                "navigation_policy": STATIC_NAVIGATION_POLICY,
                "network_policy": STATIC_NETWORK_POLICY,
                "filesystem_policy": STATIC_FILESYSTEM_POLICY,
            },
            PYTHON_RUNTIME_KIND: {
                "runtime_kind": PYTHON_RUNTIME_KIND,
                "launch_mode": PYTHON_LAUNCH_MODE,
                "resource_transport": PYTHON_RESOURCE_TRANSPORT,
                "navigation_policy": PYTHON_NAVIGATION_POLICY,
                "network_policy": PYTHON_NETWORK_POLICY,
                "filesystem_policy": PYTHON_FILESYSTEM_POLICY,
            },
            PYTHON_HANDLER_RUNTIME_KIND: {
                "runtime_kind": PYTHON_HANDLER_RUNTIME_KIND,
                "launch_mode": PYTHON_HANDLER_LAUNCH_MODE,
                "resource_transport": PYTHON_HANDLER_RESOURCE_TRANSPORT,
                "navigation_policy": PYTHON_HANDLER_NAVIGATION_POLICY,
                "network_policy": PYTHON_HANDLER_NETWORK_POLICY,
                "filesystem_policy": PYTHON_HANDLER_FILESYSTEM_POLICY,
            },
        }
        expected = expected_by_runtime.get(self.runtime_kind)
        if expected is None:
            raise GeneratedAppActivationError(
                "activation_policy_mismatch", field="runtime_kind"
            )
        for field, required in expected.items():
            if getattr(self, field) != required:
                raise GeneratedAppActivationError(
                    "activation_policy_mismatch", field=field
                )
        path = PurePosixPath(self.entry_resource_path)
        if (
            path.is_absolute()
            or "\\" in self.entry_resource_path
            or any(
                part in {"", ".", ".."}
                for part in self.entry_resource_path.split("/")
            )
        ):
            raise GeneratedAppActivationError(
                "unsafe_entry_resource_path", field="entry_resource_path"
            )
        if not isinstance(self.cache_reused, bool):
            raise GeneratedAppActivationError(
                "cache_reused_boolean_required", field="cache_reused"
            )
        if not isinstance(self.window, WindowContract):
            raise GeneratedAppActivationError(
                "activation_window_required", field="window"
            )
        if (self.runtime_kind == PYTHON_HANDLER_RUNTIME_KIND) != isinstance(
            self.python_handler, GeneratedAppPythonHandlerActivation
        ):
            raise GeneratedAppActivationError(
                "activation_policy_mismatch", field="python_handler"
            )
        if (self.runtime_kind == "static_records_web") != isinstance(self.static_records, GeneratedAppStaticRecordsActivation):
            raise GeneratedAppActivationError("activation_policy_mismatch", field="static_records")
        if (
            not isinstance(self.canonical_artifact_path, Path)
            or not self.canonical_artifact_path.is_absolute()
        ):
            raise GeneratedAppActivationError(
                "canonical_artifact_path_required", field="canonical_artifact_path"
            )
        if not isinstance(self.cache_path, Path) or not self.cache_path.is_absolute():
            raise GeneratedAppActivationError(
                "canonical_cache_path_required", field="cache_path"
            )
        if (
            not isinstance(self.content_root_path, Path)
            or not self.content_root_path.is_absolute()
        ):
            raise GeneratedAppActivationError(
                "canonical_content_root_required", field="content_root_path"
            )
        if self.cache_path.name != self.artifact_sha256:
            raise GeneratedAppActivationError(
                "cache_path_digest_mismatch", field="cache_path"
            )
        if self.content_root_path != self.cache_path / "content":
            raise GeneratedAppActivationError(
                "content_root_binding_mismatch", field="content_root_path"
            )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "canonical_artifact_path": str(self.canonical_artifact_path),
            "artifact_sha256": self.artifact_sha256,
            "cache_path": str(self.cache_path),
            "cache_manifest_sha256": self.cache_manifest_sha256,
            "resource_namespace": self.resource_namespace,
            "content_root_path": str(self.content_root_path),
            "entry_resource_path": self.entry_resource_path,
            "app_id": self.app_id,
            "name": self.name,
            "version": self.version,
            "artifact_role": self.artifact_role,
            "readiness": self.readiness,
            "product_ready": self.product_ready,
            "legacy_role": self.legacy_role,
            "runtime_kind": self.runtime_kind,
            "launch_mode": self.launch_mode,
            "resource_transport": self.resource_transport,
            "navigation_policy": self.navigation_policy,
            "network_policy": self.network_policy,
            "filesystem_policy": self.filesystem_policy,
            "window": self.window.to_dict(),
            "acceptance_workflows": list(self.acceptance_workflows),
            "cache_reused": self.cache_reused,
        }
        if self.python_handler is not None:
            payload["python_handler"] = self.python_handler.to_dict()
        if self.static_records is not None:
            payload["static_records"] = self.static_records.to_dict()
        return payload

    def digest(self) -> str:
        encoded = json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def prepare_generated_app_activation(
    artifact_path: Path,
    *,
    project_root: Path | None = None,
    cache_root: Path | None = None,
    expected_artifact_sha256: str | None = None,
) -> GeneratedAppActivation:
    """Prepare and revalidate the only object a WebView host may consume."""

    try:
        runtime = prepare_generated_app_runtime(
            artifact_path,
            project_root=project_root,
            cache_root=cache_root,
            expected_artifact_sha256=expected_artifact_sha256,
        )
        activation = _activation_from_runtime(runtime)
        revalidate_generated_app_activation(activation)
        return activation
    except (GeneratedAppRuntimeError, GeneratedAppSecurityError) as exc:
        raise GeneratedAppActivationError(exc.reason, field=exc.field) from None


def revalidate_generated_app_activation(
    activation: GeneratedAppActivation,
) -> None:
    """Fail unless the cache still matches the sealed activation handoff."""

    if not isinstance(activation, GeneratedAppActivation):
        raise GeneratedAppActivationError(
            "activation_instance_required", field="activation"
        )
    try:
        validation = revalidate_generated_app_cache(
            activation.cache_path,
            expected_artifact_sha256=activation.artifact_sha256,
            expected_cache_manifest_sha256=activation.cache_manifest_sha256,
        )
    except GeneratedAppRuntimeError as exc:
        raise GeneratedAppActivationError(exc.reason, field=exc.field) from None
    expected_entry = activation.content_root_path.joinpath(
        *PurePosixPath(activation.entry_resource_path).parts
    )
    if validation.entry_path != expected_entry:
        raise GeneratedAppActivationError(
            "activation_entry_binding_mismatch", field="entry_resource_path"
        )


def _activation_from_runtime(
    runtime: PreparedGeneratedAppRuntime,
) -> GeneratedAppActivation:
    plan = runtime.plan
    python_handler = (
        _python_handler_activation(runtime, plan.runtime)
        if isinstance(plan.runtime, PythonHandlerWebRuntimePlan)
        else None
    )
    return GeneratedAppActivation(
        schema_version=3 if plan.runtime_profile == "static-records-web-v1" else GENERATED_APP_ACTIVATION_SCHEMA_VERSION,
        canonical_artifact_path=runtime.canonical_artifact_path,
        artifact_sha256=runtime.artifact_sha256,
        cache_path=runtime.cache_path,
        cache_manifest_sha256=runtime.cache_manifest_sha256,
        resource_namespace=runtime.artifact_sha256,
        content_root_path=runtime.content_root_path,
        entry_resource_path=runtime.entry_path.relative_to(
            runtime.content_root_path
        ).as_posix(),
        app_id=plan.app_id,
        name=plan.name,
        version=plan.version,
        artifact_role=runtime.security_report.artifact_role,
        readiness=runtime.security_report.readiness,
        product_ready=runtime.security_report.product_ready,
        legacy_role=runtime.security_report.legacy_role,
        runtime_kind=plan.runtime.kind,
        launch_mode=plan.runtime.launch_mode,
        resource_transport=plan.runtime.resource_transport,
        navigation_policy=plan.runtime.navigation_policy,
        network_policy=plan.runtime.network_policy,
        filesystem_policy=plan.runtime.filesystem_policy,
        window=plan.window,
        acceptance_workflows=plan.acceptance_workflows,
        cache_reused=runtime.cache_reused,
        python_handler=python_handler,
        static_records=_static_records_activation(runtime) if plan.runtime_profile == "static-records-web-v1" else None,
    )


def _static_records_activation(runtime):
    plan = runtime.plan.runtime
    # The cache was just revalidated against the sealed archive and index.
    envelope = parse_generated_app_publisher_envelope((runtime.cache_path / GENERATED_APP_PUBLISHER_ENVELOPE_PATH).read_bytes())
    request, result = envelope.signing_request, envelope.signing_result
    return GeneratedAppStaticRecordsActivation(bridge_client_path=plan.bridge_client_path,
        bridge_client_sha256=plan.bridge_client_sha256, capability_manifest_sha256=plan.capability_manifest_sha256,
        minimum_runtime_version=plan.minimum_runtime_version, publisher_identity_sha256=plan.publisher_identity_sha256,
        signing_request_sha256=request.digest(), signing_request_canonical_base64=base64.b64encode(request.canonical_bytes()).decode("ascii"),
        publisher_public_key_base64=result.publisher_public_key_base64, signature_base64=result.signature_base64,
        data_mode=plan.data_mode, data_schema_version=runtime.plan.data_schema_version, migration_policy=plan.migration_policy)


def _python_handler_activation(
    runtime: PreparedGeneratedAppRuntime,
    plan: PythonHandlerWebRuntimePlan,
) -> GeneratedAppPythonHandlerActivation:
    envelope_path = runtime.cache_path.joinpath(
        *PurePosixPath(GENERATED_APP_PUBLISHER_ENVELOPE_PATH).parts
    )
    try:
        resolved = envelope_path.resolve(strict=True)
        resolved.relative_to(runtime.cache_path)
        if resolved.is_symlink() or not resolved.is_file():
            raise OSError
        envelope = parse_generated_app_publisher_envelope(resolved.read_bytes())
    except (OSError, RuntimeError, ValueError, GeneratedAppSigningError) as exc:
        raise GeneratedAppActivationError(
            "publisher_envelope_unavailable",
            field=GENERATED_APP_PUBLISHER_ENVELOPE_PATH,
        ) from exc
    request = envelope.signing_request
    result = envelope.signing_result
    return GeneratedAppPythonHandlerActivation(
        handler_entry_path=plan.handler_entry_path,
        handler_source_paths=plan.handler_source_paths,
        handler_methods=plan.handler_methods,
        required_python_modules=plan.required_python_modules,
        required_runtime_services=plan.required_runtime_services,
        file_grants=tuple(grant.to_dict() for grant in plan.file_grants),
        bridge_profile=plan.bridge_profile,
        bridge_client_path=plan.bridge_client_path,
        bridge_client_sha256=plan.bridge_client_sha256,
        helper_transport=plan.helper_transport,
        helper_network_policy=plan.helper_network_policy,
        python_capability_manifest_sha256=(
            plan.python_capability_manifest_sha256
        ),
        minimum_runtime_version=plan.minimum_runtime_version,
        publisher_identity_sha256=plan.publisher_identity_sha256,
        adoption_policy=plan.adoption_policy,
        signature_algorithm=plan.signature_algorithm,
        signing_request_sha256=request.digest(),
        signing_request_canonical_base64=base64.b64encode(
            request.canonical_bytes()
        ).decode("ascii"),
        publisher_public_key_base64=result.publisher_public_key_base64,
        signature_base64=result.signature_base64,
        data_mode=plan.data_mode,
        migration_policy=plan.migration_policy,
    )


__all__ = [
    "GENERATED_APP_ACTIVATION_SCHEMA_VERSION",
    "GeneratedAppActivation",
    "GeneratedAppActivationError",
    "GeneratedAppPythonHandlerActivation",
    "prepare_generated_app_activation",
    "revalidate_generated_app_activation",
]
