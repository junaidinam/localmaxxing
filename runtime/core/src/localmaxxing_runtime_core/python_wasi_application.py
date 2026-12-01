from __future__ import annotations

"""Trusted composition of one admitted V2 package and one WASI helper session."""

from dataclasses import dataclass
from collections import deque
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
from typing import Any, Mapping
from uuid import uuid4

from localmaxxing_lmxapp.generated_app_profiles import PythonHandlerWebRuntimePlan

from .generated_app_data import PreparedPythonHandlerData, prepare_python_handler_data
from .generated_app_runtime import (
    PreparedGeneratedAppRuntime,
    prepare_generated_app_runtime,
    revalidate_generated_app_cache,
)
from .generated_app_backend import PythonHandlerCrashLimiter
from .python_handler_protocol import (
    PYTHON_HANDLER_PROTOCOL_VERSION,
    PythonHandlerInitialization,
    PythonHandlerLimits,
    PythonHandlerProtocolSession,
    PythonHandlerRequestJournal,
)
from .python_wasi_broker import PythonWasiHandlerAdapter
from .python_wasi_activation import (
    ACTIVATION_RECEIPT_NAME,
    PythonWasiActivationError,
    validate_python_wasi_execution_gate,
)
from .python_wasi_capabilities import load_python_wasi_capability_manifest
from .python_wasi_host_abi import load_python_wasi_host_abi
from .python_wasi_records import PythonWasiRecordService
from .python_wasi_service import (
    PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
    PythonWasiNativeServiceSession,
    PythonWasiProcessTransport,
    PythonWasiServiceLaunchSpec,
)
from .runtime_trust import (
    PYTHON_HANDLER_PROFILE,
    RuntimePackageEvidence,
    evaluate_runtime_trust,
)


NATIVE_PYTHON_ADMISSION_SCHEMA_VERSION = 1
NATIVE_PYTHON_ADMISSION_VERIFIER = "localmaxxing-runtime-native-python-v1"
NATIVE_PYTHON_RUNTIME_VERSION = "2.1.0"
MAX_HANDLER_SOURCE_BYTES = 2 * 1_048_576
MAX_HANDLER_SOURCE_FILES = 257
MAX_SELECTED_FILE_BYTES = 128 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_QUALIFICATION_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_QUALIFICATION_SINGLE_ID = re.compile(r"^next_[A-Za-z][A-Za-z0-9_]*_id$")
_QUALIFICATION_ID_LIST = re.compile(r"^next_[A-Za-z][A-Za-z0-9_]*_ids$")
_QUALIFICATION_REFERENCE_SINGLE_ID = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*_id$"
)
_QUALIFICATION_REFERENCE_ID_LIST = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*_ids$"
)


class PythonWasiApplicationError(ValueError):
    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


def _canonical_bytes(value: Mapping[str, object]) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise PythonWasiApplicationError("native_python_admission_invalid") from exc


def _admission_digest(value: Mapping[str, object]) -> str:
    return hashlib.sha256(
        b"localmaxxing.native-python-admission.v1\0" + _canonical_bytes(value)
    ).hexdigest()


@dataclass(frozen=True)
class NativePythonApplicationAdmission:
    """Exact native signature/adoption decision consumed by Runtime Core."""

    schema_version: int
    verifier_id: str
    parent_pid: int
    session_id: str
    artifact_sha256: str
    cache_manifest_sha256: str
    publisher_identity_sha256: str
    signing_request_sha256: str
    capability_manifest_sha256: str
    signature_decision: str
    adoption_decision: str
    release_decision: str
    qualification_mode: bool
    admission_digest: str

    def __post_init__(self) -> None:
        if (
            self.schema_version != NATIVE_PYTHON_ADMISSION_SCHEMA_VERSION
            or self.verifier_id != NATIVE_PYTHON_ADMISSION_VERIFIER
            or type(self.parent_pid) is not int
            or self.parent_pid <= 1
            or not isinstance(self.session_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{7,127}", self.session_id)
            or self.signature_decision != "verified"
            or self.adoption_decision != "adopted"
            or self.release_decision not in {"qualified-proof", "go", "developer"}
            or type(self.qualification_mode) is not bool
            or (self.qualification_mode != (self.release_decision == "qualified-proof"))
        ):
            raise PythonWasiApplicationError("native_python_admission_invalid")
        for field in (
            "artifact_sha256",
            "cache_manifest_sha256",
            "publisher_identity_sha256",
            "signing_request_sha256",
            "capability_manifest_sha256",
            "admission_digest",
        ):
            if not isinstance(getattr(self, field), str) or not _SHA256.fullmatch(
                getattr(self, field)
            ):
                raise PythonWasiApplicationError(
                    "native_python_admission_invalid", field=field
                )
        if self.admission_digest != _admission_digest(self.unsigned_dict()):
            raise PythonWasiApplicationError("native_python_admission_digest_mismatch")

    def unsigned_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "verifier_id": self.verifier_id,
            "parent_pid": self.parent_pid,
            "session_id": self.session_id,
            "artifact_sha256": self.artifact_sha256,
            "cache_manifest_sha256": self.cache_manifest_sha256,
            "publisher_identity_sha256": self.publisher_identity_sha256,
            "signing_request_sha256": self.signing_request_sha256,
            "capability_manifest_sha256": self.capability_manifest_sha256,
            "signature_decision": self.signature_decision,
            "adoption_decision": self.adoption_decision,
            "release_decision": self.release_decision,
            "qualification_mode": self.qualification_mode,
        }

    def to_dict(self) -> dict[str, object]:
        return {**self.unsigned_dict(), "admission_digest": self.admission_digest}

    @classmethod
    def issue_for_verified_native_port(
        cls,
        *,
        parent_pid: int,
        session_id: str,
        artifact_sha256: str,
        cache_manifest_sha256: str,
        publisher_identity_sha256: str,
        signing_request_sha256: str,
        capability_manifest_sha256: str,
        qualification_mode: bool,
        developer_mode: bool = False,
    ) -> "NativePythonApplicationAdmission":
        if developer_mode and qualification_mode:
            raise PythonWasiApplicationError("native_python_admission_invalid")
        payload: dict[str, object] = {
            "schema_version": NATIVE_PYTHON_ADMISSION_SCHEMA_VERSION,
            "verifier_id": NATIVE_PYTHON_ADMISSION_VERIFIER,
            "parent_pid": parent_pid,
            "session_id": session_id,
            "artifact_sha256": artifact_sha256,
            "cache_manifest_sha256": cache_manifest_sha256,
            "publisher_identity_sha256": publisher_identity_sha256,
            "signing_request_sha256": signing_request_sha256,
            "capability_manifest_sha256": capability_manifest_sha256,
            "signature_decision": "verified",
            "adoption_decision": "adopted",
            "release_decision": "qualified-proof" if qualification_mode else "developer" if developer_mode else "go",
            "qualification_mode": qualification_mode,
        }
        return cls(**payload, admission_digest=_admission_digest(payload))  # type: ignore[arg-type]

    @classmethod
    def from_mapping(cls, value: object) -> "NativePythonApplicationAdmission":
        expected = {
            "schema_version",
            "verifier_id",
            "parent_pid",
            "session_id",
            "artifact_sha256",
            "cache_manifest_sha256",
            "publisher_identity_sha256",
            "signing_request_sha256",
            "capability_manifest_sha256",
            "signature_decision",
            "adoption_decision",
            "release_decision",
            "qualification_mode",
            "admission_digest",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise PythonWasiApplicationError("native_python_admission_invalid")
        return cls(**value)  # type: ignore[arg-type]


@dataclass(frozen=True)
class PythonWasiApplicationResources:
    helper_executable: Path
    python_wasm: Path
    capability_manifest: Path
    host_abi_manifest: Path
    execution_gate: Path
    activation_receipt: Path | None = None

    @classmethod
    def from_runtime_bundle(cls, runtime_bundle: Path) -> "PythonWasiApplicationResources":
        root = Path(runtime_bundle).expanduser().resolve(strict=True)
        if not root.is_dir() or root.is_symlink() or root.suffix != ".app":
            raise PythonWasiApplicationError("runtime_bundle_invalid")
        helper = root / "Contents/Helpers/LocalMaxxingRuntimeWasiPythonService.app"
        resources = helper / "Contents/Resources/python"
        activation_receipt = (
            root / "Contents/Resources/python" / ACTIVATION_RECEIPT_NAME
        )
        result = cls(
            helper_executable=(
                helper
                / "Contents/MacOS/LocalMaxxingRuntimeWasiPythonService"
            ),
            python_wasm=resources / "cpython-3.13.15-wasip1.wasm",
            capability_manifest=resources / "python-wasi-capabilities-v1.json",
            host_abi_manifest=resources / "python-wasi-host-abi-v1.json",
            execution_gate=(
                root
                / "Contents/Resources/python/python-wasi-execution-gate-v1.json"
            ),
            activation_receipt=(
                activation_receipt if activation_receipt.is_file() else None
            ),
        )
        for field, path in result.__dict__.items():
            if path is None:
                continue
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(root)
                metadata = path.lstat()
            except (OSError, RuntimeError, ValueError) as exc:
                raise PythonWasiApplicationError(
                    "runtime_python_resource_invalid", field=field
                ) from exc
            if path.is_symlink() or not stat_is_regular(metadata.st_mode):
                raise PythonWasiApplicationError(
                    "runtime_python_resource_invalid", field=field
                )
        if not os.access(result.helper_executable, os.X_OK):
            raise PythonWasiApplicationError(
                "runtime_python_resource_invalid", field="helper_executable"
            )
        return result


class PythonWasiApplicationSession:
    """One identity-bound V2 handler process behind the closed bridge protocol."""

    def __init__(
        self,
        package_path: Path,
        *,
        cache_root: Path,
        data_root: Path,
        resources: PythonWasiApplicationResources,
        admission: NativePythonApplicationAdmission,
        storage_root: Path | None = None,
    ) -> None:
        if not isinstance(admission, NativePythonApplicationAdmission):
            raise PythonWasiApplicationError("native_python_admission_required")
        if admission.parent_pid != os.getppid():
            raise PythonWasiApplicationError("native_python_parent_mismatch")
        if not admission.qualification_mode and admission.release_decision != "developer":
            _require_native_runtime_parent(admission.parent_pid)
        runtime = prepare_generated_app_runtime(
            package_path,
            cache_root=cache_root,
            expected_artifact_sha256=admission.artifact_sha256,
        )
        if not isinstance(runtime.plan.runtime, PythonHandlerWebRuntimePlan):
            raise PythonWasiApplicationError("python_handler_runtime_required")
        plan = runtime.plan.runtime
        if (
            runtime.cache_manifest_sha256 != admission.cache_manifest_sha256
            or plan.publisher_identity_sha256
            != admission.publisher_identity_sha256
            or plan.python_capability_manifest_sha256
            != admission.capability_manifest_sha256
        ):
            raise PythonWasiApplicationError("native_python_admission_binding_mismatch")
        manifest = load_python_wasi_capability_manifest(
            resources.capability_manifest,
            expected_sha256=plan.python_capability_manifest_sha256,
        )
        try:
            gate = validate_python_wasi_execution_gate(
                resources.execution_gate,
                activation_receipt_path=resources.activation_receipt,
                capability_manifest_sha256=plan.python_capability_manifest_sha256,
                qualification_mode=admission.qualification_mode,
            )
        except PythonWasiActivationError as exc:
            raise PythonWasiApplicationError(exc.code, field=exc.field) from exc
        if manifest.activation_status != "no-go":
            raise PythonWasiApplicationError("python_capability_base_invalid")
        if admission.qualification_mode and gate != ("no-go", "disabled"):
            raise PythonWasiApplicationError("python_qualification_gate_invalid")
        if not admission.qualification_mode and gate != (admission.release_decision, "enabled"):
            raise PythonWasiApplicationError("python_execution_gate_closed")
        if admission.release_decision == "developer":
            _require_native_runtime_parent(admission.parent_pid,
                developer_executable=resources.execution_gate.parents[3] / "Contents/MacOS/LocalMaxxingRuntime")
        if _semver_tuple(plan.minimum_runtime_version) > _semver_tuple(
            NATIVE_PYTHON_RUNTIME_VERSION
        ):
            raise PythonWasiApplicationError("minimum_runtime_version_unavailable")
        trust = evaluate_runtime_trust(
            RuntimePackageEvidence(
                artifact_sha256=runtime.artifact_sha256,
                app_id=runtime.plan.app_id,
                runtime_profile=PYTHON_HANDLER_PROFILE,
                integrity_valid=True,
                signature_status="recognized",
                signature_valid=True,
                publisher_identity_sha256=plan.publisher_identity_sha256,
            ),
            executable_release_capability=True,
        )
        if not trust.allowed:
            raise PythonWasiApplicationError(trust.code)
        prepared_data = _prepare_data(
            runtime,
            effective_app_identity=trust.effective_app_identity,
            trust_decision=trust,
            data_root=Path(data_root),
            session_id=admission.session_id,
        )
        sources = _load_handler_sources(runtime, plan)
        kernel = 'records.kernel.v1' in plan.required_runtime_services
        from .workflow_commands import sealed_definition, attest_sources
        definition, definition_digest = sealed_definition(sources) if kernel else (None, None)
        domain_members = attest_sources(sources) if kernel else {}
        if kernel and plan.data_mode != 'runtime-sqlite-v1':
            raise PythonWasiApplicationError('workflow_persistent_store_required')
        source_grants = {
            f"lmx-source-{index:04d}": value
            for index, (_path, value) in enumerate(sources.items(), start=1)
        }
        source_paths = dict(zip(sources, source_grants, strict=True))
        guest = _guest_program(
            entry_grant=source_paths[plan.handler_entry_path],
            source_grants={
                _module_name(path): source_paths[path]
                for path in plan.handler_source_paths
            },
            required_services=plan.required_runtime_services,
            maximum_requests=1_000,
        )
        limits = PythonHandlerLimits(
            max_frame_bytes=65_536,
            max_params_bytes=32_768,
            max_result_bytes=32_768,
            max_progress_frames=32,
            ready_timeout_seconds=20,
            # The first request includes interpreted CPython/bootstrap startup.
            # Keep it bounded, but allow the qualified cold-start envelope.
            request_timeout_seconds=20,
            shutdown_grace_seconds=2,
            terminate_grace_seconds=2,
        )
        initialization = PythonHandlerInitialization(
            artifact_sha256=runtime.artifact_sha256,
            effective_app_identity=trust.effective_app_identity,
            session_id=admission.session_id,
            capability_manifest_sha256=plan.python_capability_manifest_sha256,
            declared_methods=plan.handler_methods,
            # The current V2 package schema does not grant method-specific
            # effects. Conservatively journal every handler invocation.
            mutating_methods=('workflow.execute',) if kernel else plan.handler_methods,
            limits=limits,
        )
        abi = load_python_wasi_host_abi(resources.host_abi_manifest)
        journal = PythonHandlerRequestJournal(
            (prepared_data.data_dir / "handler-journal.sqlite3").resolve(),
            effective_app_identity=trust.effective_app_identity,
            session_id=admission.session_id,
        )
        record_service = PythonWasiRecordService(
            prepared_data.database_path,
            effective_app_identity=trust.effective_app_identity,
        )
        qualification_identifiers: deque[str] = deque()

        def next_identifier() -> str:
            if qualification_identifiers:
                return qualification_identifiers.popleft()
            return str(uuid4())

        selected_file_grants = dict(source_grants)
        launch = PythonWasiServiceLaunchSpec(
            executable=resources.helper_executable,
            python_wasm=resources.python_wasm,
            executable_sha256=_sha256_file(resources.helper_executable),
            python_wasm_sha256=_sha256_file(resources.python_wasm),
            # CPython initialization and the sealed bootstrap are part of the
            # same WAMR interpreter budget. The qualified broker tests use this
            # bound for persistent multi-request sessions; individual request
            # deadlines remain independently enforced by Runtime Core.
            instruction_limit=2_000_000_000,
            guest_arguments=("python.wasm", "-S", "-c", guest),
            cwd=prepared_data.data_dir.resolve(strict=True),
            launch_policy=PYTHON_WASI_RUNTIME_SANDBOX_POLICY,
        )
        transport = PythonWasiProcessTransport(launch)
        native = PythonWasiNativeServiceSession(
            abi=abi,
            initialization=initialization,
            transport=transport,
            failure_recorder=PythonHandlerCrashLimiter(
                effective_app_identity=trust.effective_app_identity,
                artifact_sha256=runtime.artifact_sha256,
                session_id=admission.session_id,
                ledger_path=_crash_ledger_path(
                    prepared_data.data_dir, admission.session_id
                ),
            ),
        )
        grants = _host_grants(plan.required_runtime_services)
        adapter = PythonWasiHandlerAdapter(
            abi=abi,
            initialization=initialization,
            journal=journal,
            grants=grants,
            runner=native,
            managed_data=(
                record_service if "records.v1" in plan.required_runtime_services else None
            ),
            log_sink=(
                _bounded_log_sink
                if "logs.v1" in plan.required_runtime_services
                else None
            ),
            migration_applier=(
                lambda version: _migration_result(prepared_data, version)
                if "migrations.v1" in plan.required_runtime_services
                else None
            ),
            selected_file_reader=lambda grant, offset, length: _read_source_grant(
                selected_file_grants, grant, offset, length
            ),
            identifier_provider=next_identifier,
        )
        protocol = PythonHandlerProtocolSession(
            initialization,
            invoker=adapter,
            journal=journal,
            mutation_recovery=(lambda method, params, request_id:
                _recover_workflow_command(record_service, params)) if kernel else None,
        )
        ready = protocol.handle_frame(initialization.to_frame())
        if len(ready) != 1 or ready[0].get("type") != "ready":
            native.close()
            raise PythonWasiApplicationError("python_handler_not_ready")
        self.runtime = runtime
        self.plan = plan
        self.admission = admission
        self.prepared_data = prepared_data
        self.initialization = initialization
        self.protocol = protocol
        self.native = native
        self.transport = transport
        self._selected_file_grants = selected_file_grants
        self._record_service = record_service
        self._qualification_identifiers = qualification_identifiers
        self._declared_file_grants = {
            grant.grant_id: grant for grant in plan.file_grants
        }
        self._file_grant_root = _file_grant_root(
            Path(data_root), admission.session_id, storage_root=storage_root
        )
        self._lifecycle_receipt = _lifecycle_receipt_path(
            Path(data_root),
            trust.effective_app_identity,
            admission.session_id,
        )
        self._ephemeral_data_dir = (
            prepared_data.data_dir if plan.data_mode == "ephemeral" else None
        )
        self._closed = False
        self._workflow_definition = definition
        self._workflow_definition_digest = definition_digest
        self._workflow_members = domain_members
        self._workflow_counts = {name: 0 for name in domain_members}
        self._workflow_identifier = next_identifier
        self._workflow_clock = None
        proof_root = Path(data_root)
        self._workflow_qualification_plan = (proof_root.name if proof_root.parent.name == runtime.artifact_sha256
            and proof_root.parent.parent.name == 'UseQualification'
            and re.fullmatch('[0-9a-f]{64}', proof_root.name) else None)
        self._workflow_lock = threading.RLock()
        self._replacement_count = 0
        self._reopen_arguments = (package_path, dict(cache_root=cache_root, data_root=data_root,
            resources=resources, admission=admission, storage_root=storage_root))

    @property
    def helper_pid(self) -> int:
        return self.transport.process.pid

    @property
    def lifecycle_receipt_path(self) -> Path:
        return self._lifecycle_receipt

    def invoke(self, *, request_id: str, method: str, params: Mapping[str, Any]) -> Any:
        if self._workflow_definition is not None:
            with self._workflow_lock:
                return self._invoke_workflow(request_id=request_id, method=method, params=params)
        return self._invoke_handler(request_id=request_id, method=method, params=params)

    def _invoke_workflow(self, *, request_id, method, params):
        from .workflow_commands import envelope
        if self._closed or method not in self.plan.handler_methods or not isinstance(params, dict) or '_workflow' in params:
            raise PythonWasiApplicationError('workflow_request_invalid')
        revalidate_generated_app_cache(self.runtime.cache_path,
            expected_artifact_sha256=self.runtime.artifact_sha256,
            expected_cache_manifest_sha256=self.runtime.cache_manifest_sha256)
        if method == 'workflow.prepare':
            value = envelope(self._workflow_definition, self._workflow_definition_digest, params,
                kind='command', identifier=self._workflow_identifier, unix_milliseconds=self._workflow_clock)
            if value['behavior'] not in self._workflow_members:
                raise PythonWasiApplicationError('workflow_behavior_not_implemented')
            value['domain_member_sha256'] = self._workflow_members[value['behavior']]
            return self._record_service.prepare_command(value)
        if method == 'workflow.pending':
            if params:
                raise PythonWasiApplicationError('workflow_request_invalid')
            return self._record_service.pending_commands()
        if method in ('workflow.status', 'workflow.execute'):
            if set(params) != {'command_id'}:
                raise PythonWasiApplicationError('workflow_request_invalid')
            command = self._record_service.command_status(params['command_id'])
            if command['envelope']['definition_sha256'] != self._workflow_definition_digest:
                raise PythonWasiApplicationError('workflow_command_definition_changed')
            if method == 'workflow.status':
                return command
            if command['status'] == 'committed':
                return command['outcome']
            value = command['envelope']
            if value.get('domain_member_sha256') != self._workflow_members.get(value['behavior']):
                raise PythonWasiApplicationError('workflow_command_source_changed')
        elif method == 'workflow.query':
            value = envelope(self._workflow_definition, self._workflow_definition_digest, params,
                kind='query', identifier=lambda: str(uuid4()), unix_milliseconds=self._workflow_clock)
        else:
            raise PythonWasiApplicationError('workflow_method_invalid')
        if self.native.failed or self.native.request_count >= 990:
            self._replace_workflow_helper(failed=self.native.failed)
        if method == 'workflow.execute':
            settled = self._record_service.bind_command(request_id, command['command_id'])
            if settled['status'] == 'committed':
                return settled['outcome']
        result = self._invoke_handler(request_id=request_id, method=method, params={'_workflow': value,
            **({'command_id': command['command_id']} if method == 'workflow.execute' else {})})
        if value['behavior'] in self._workflow_counts:
            self._workflow_counts[value['behavior']] = min(1000000, self._workflow_counts[value['behavior']] + 1)
        return result

    def read_workflow_trace(self, specs):
        from .consumer_trace import validate_specs
        from .workflow_kernel_catalog import profile, kernel_digest
        validate_specs(specs)
        version = profile(self._workflow_definition) if self._workflow_definition is not None else 0
        trace_profile = 'kernel-business-v' + str(version)
        if self._workflow_definition is None or any(row.get('profile') != trace_profile for row in specs):
            raise PythonWasiApplicationError('workflow_trace_profile_invalid')
        from importlib.resources import files
        expected_kernel = kernel_digest(version)
        rows = []
        for spec in specs:
            name = spec['producer_symbol']
            if (self._workflow_members.get(name) != spec['producer_member_sha256']
                    or spec['consumer_member_sha256'] != expected_kernel):
                raise PythonWasiApplicationError('workflow_trace_member_changed')
            rows.append({'id': spec['id'], 'status': 'installed', 'completed_calls': self._workflow_counts[name]})
        return {'profile': trace_profile, 'rows': rows}

    def _replace_workflow_helper(self, *, failed):
        if failed and self._replacement_count >= 2:
            raise PythonWasiApplicationError('workflow_helper_recovery_exhausted')
        identifiers, clock = list(self._qualification_identifiers), self._workflow_clock
        counts = dict(self._workflow_counts)
        count = self._replacement_count + int(failed)
        # A failed launch consumes its allocation too. Otherwise repeated
        # construction failures could bypass the replacement ceiling forever.
        self._replacement_count = count
        package, arguments = self._reopen_arguments
        self.native.close()
        if self.transport.exit_code is None:
            raise PythonWasiApplicationError('workflow_helper_retirement_unproven')
        _write_lifecycle_receipt(self._lifecycle_receipt.with_name(self._lifecycle_receipt.stem +
            '-retired-' + str(self.helper_pid) + '.json'), session_id=self.admission.session_id,
            artifact_sha256=self.runtime.artifact_sha256, effective_app_identity=self.initialization.effective_app_identity,
            helper_pid=self.helper_pid, exit_code=self.transport.exit_code,
            close_outcome=self.transport.close_outcome, stderr_tail=self.transport.stderr_tail)
        replacement = type(self)(package, **arguments)
        replacement._qualification_identifiers.extend(identifiers)
        replacement._workflow_clock = clock
        replacement._replacement_count = count
        replacement._workflow_counts = counts
        replacement._workflow_lock = self._workflow_lock
        self.__dict__.update(replacement.__dict__)

    def _invoke_handler(self, *, request_id: str, method: str, params: Mapping[str, Any]) -> Any:
        if self._closed:
            raise PythonWasiApplicationError("python_application_session_closed")
        revalidate_generated_app_cache(
            self.runtime.cache_path,
            expected_artifact_sha256=self.runtime.artifact_sha256,
            expected_cache_manifest_sha256=self.runtime.cache_manifest_sha256,
        )
        frames = self.protocol.handle_frame(
            {
                "type": "request",
                "protocol_version": PYTHON_HANDLER_PROTOCOL_VERSION,
                "request_id": request_id,
                "method": method,
                "params": dict(params),
                "mutation": method == 'workflow.execute' if self._workflow_definition is not None else True,
            }
        )
        error = next((frame for frame in frames if frame.get("type") == "error"), None)
        if error is not None:
            raise PythonWasiApplicationError(
                str(error.get("code") or "LMXAPP-E-HANDLER-APPLICATION")
            )
        results = [frame for frame in frames if frame.get("type") == "result"]
        if len(results) != 1:
            raise PythonWasiApplicationError("python_handler_result_invalid")
        return results[0].get("result")

    def install_use_initial_data(self, initial_data: Mapping[str, Any]) -> None:
        """Install a bounded Atlas use-plan snapshot before the page opens."""

        if self._closed or not isinstance(initial_data, dict):
            raise PythonWasiApplicationError(
                "native_python_use_initial_data_invalid"
            )
        if getattr(self, '_workflow_definition', None) is not None:
            if not self._workflow_qualification_plan:
                raise PythonWasiApplicationError('workflow_qualification_authority_required')
            initial_data = dict(initial_data)
            self._workflow_clock = initial_data.pop('workflow_unix_milliseconds', None)
            if self._workflow_clock is not None and (type(self._workflow_clock) is not int or not 0 <= self._workflow_clock <= 253402300799000):
                raise PythonWasiApplicationError('workflow_qualification_clock_invalid')
        try:
            encoded = json.dumps(
                initial_data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
            raise PythonWasiApplicationError(
                "native_python_use_initial_data_invalid"
            ) from exc
        if len(encoded) > 48 * 1024:
            raise PythonWasiApplicationError(
                "native_python_use_initial_data_invalid"
            )
        collections: dict[str, list[Mapping[str, Any]]] = {}
        identifiers: list[str] = []
        reference_count = 0
        for key, value in initial_data.items():
            if not isinstance(key, str):
                raise PythonWasiApplicationError(
                    "native_python_use_initial_data_invalid"
                )
            if _QUALIFICATION_SINGLE_ID.fullmatch(key):
                values = [value]
            elif _QUALIFICATION_ID_LIST.fullmatch(key):
                values = value
            elif _QUALIFICATION_REFERENCE_SINGLE_ID.fullmatch(key):
                values = [value]
                reference_count += 1
            elif _QUALIFICATION_REFERENCE_ID_LIST.fullmatch(key):
                values = value
                if isinstance(values, list):
                    reference_count += len(values)
            else:
                if isinstance(value, dict):
                    records = [value]
                elif isinstance(value, list) and all(
                    isinstance(item, dict) for item in value
                ):
                    records = value
                else:
                    raise PythonWasiApplicationError(
                        "native_python_use_initial_data_invalid"
                    )
                collections[key] = records
                continue
            if not isinstance(values, list) or any(
                not isinstance(item, str)
                or not _QUALIFICATION_IDENTIFIER.fullmatch(item)
                for item in values
            ):
                raise PythonWasiApplicationError(
                    "native_python_use_initial_data_invalid"
                )
            if _QUALIFICATION_SINGLE_ID.fullmatch(key) or (
                _QUALIFICATION_ID_LIST.fullmatch(key)
            ):
                identifiers.extend(values)
        if len(identifiers) + reference_count > 100:
            raise PythonWasiApplicationError(
                "native_python_use_initial_data_invalid"
            )
        self._record_service.install_qualification_snapshot(collections)
        self._qualification_identifiers.clear()
        self._qualification_identifiers.extend(identifiers)

    def read_use_storage(self) -> dict[str, list[dict[str, Any]]]:
        """Read the bounded logical record snapshot for native use proof."""

        if self._closed:
            raise PythonWasiApplicationError("python_application_session_closed")
        return self._record_service.use_storage_snapshot()

    def install_file_grant(
        self, *, grant_id: str, filename: str, data: bytes, sha256: str
    ) -> None:
        if self._closed:
            raise PythonWasiApplicationError("python_application_session_closed")
        grant = self._declared_file_grants.get(grant_id)
        if grant is None or grant.operation != "selected-file-read-v1":
            raise PythonWasiApplicationError("selected_file_grant_denied")
        if (
            not isinstance(filename, str)
            or not filename
            or "/" in filename
            or "\\" in filename
            or not isinstance(data, bytes)
            or len(data) > min(grant.max_size_bytes, MAX_SELECTED_FILE_BYTES)
            or not _SHA256.fullmatch(sha256)
            or hashlib.sha256(data).hexdigest() != sha256
        ):
            raise PythonWasiApplicationError("selected_file_grant_invalid")
        suffix = PurePosixPath(filename).suffix.lower()
        if suffix not in set(grant.extensions):
            raise PythonWasiApplicationError("selected_file_extension_denied")
        self._selected_file_grants[grant_id] = data

    def install_file_grant_path(
        self,
        *,
        grant_id: str,
        filename: str,
        staged_path: Path,
        size_bytes: int,
        sha256: str,
    ) -> None:
        expected = self._file_grant_root / f"{grant_id}.grant"
        try:
            selected = Path(staged_path)
            metadata = selected.lstat()
            if (
                selected != expected
                or selected.resolve(strict=True) != expected
                or selected.is_symlink()
                or not stat.S_ISREG(metadata.st_mode)
                or metadata.st_size != size_bytes
                or size_bytes > MAX_SELECTED_FILE_BYTES
            ):
                raise OSError("unsafe staged grant")
            data = selected.read_bytes()
        except OSError as exc:
            raise PythonWasiApplicationError("selected_file_grant_invalid") from exc
        try:
            self.install_file_grant(
                grant_id=grant_id,
                filename=filename,
                data=data,
                sha256=sha256,
            )
        finally:
            try:
                expected.unlink()
            except FileNotFoundError:
                pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.native.close()
        self._selected_file_grants.clear()
        _write_lifecycle_receipt(
            self._lifecycle_receipt,
            session_id=self.admission.session_id,
            artifact_sha256=self.runtime.artifact_sha256,
            effective_app_identity=self.initialization.effective_app_identity,
            helper_pid=self.helper_pid,
            exit_code=self.transport.exit_code,
            close_outcome=self.transport.close_outcome,
            stderr_tail=self.transport.stderr_tail,
        )
        if self._ephemeral_data_dir is not None:
            shutil.rmtree(self._ephemeral_data_dir, ignore_errors=True)
        shutil.rmtree(self._file_grant_root, ignore_errors=True)


def _prepare_data(
    runtime: PreparedGeneratedAppRuntime,
    *,
    effective_app_identity: str,
    trust_decision: Any,
    data_root: Path,
    session_id: str,
) -> PreparedPythonHandlerData:
    root = data_root.expanduser().resolve(strict=True)
    if runtime.plan.runtime.data_mode == "runtime-sqlite-v1":
        return prepare_python_handler_data(
            runtime,
            effective_app_identity=effective_app_identity,
            trust_decision=trust_decision,
            data_root=root,
        )
    ephemeral = Path(tempfile.mkdtemp(prefix=f"lmxapp-{session_id}-", dir=root))
    ephemeral.chmod(0o700)
    database = ephemeral / "app.sqlite3"
    with sqlite3.connect(database):
        pass
    database.chmod(0o600)
    metadata = ephemeral / "data-state.json"
    payload = b'{"mode":"ephemeral","schema_version":1}\n'
    metadata.write_bytes(payload)
    metadata.chmod(0o600)
    return PreparedPythonHandlerData(
        effective_app_identity=effective_app_identity,
        data_dir=ephemeral,
        database_path=database,
        metadata_path=metadata,
        schema_version=runtime.plan.data_schema_version,
        applied_migrations=(),
        newly_applied=(),
        metadata_sha256=hashlib.sha256(payload).hexdigest(),
    )


def _load_handler_sources(
    runtime: PreparedGeneratedAppRuntime,
    plan: PythonHandlerWebRuntimePlan,
) -> dict[str, bytes]:
    paths = (plan.handler_entry_path, *plan.handler_source_paths)
    if len(paths) > MAX_HANDLER_SOURCE_FILES:
        raise PythonWasiApplicationError("python_handler_source_limit")
    result: dict[str, bytes] = {}
    total = 0
    for relative in paths:
        path = runtime.content_root_path.joinpath(*PurePosixPath(relative).parts)
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(runtime.content_root_path)
            data = resolved.read_bytes()
        except (OSError, RuntimeError, ValueError) as exc:
            raise PythonWasiApplicationError(
                "python_handler_source_invalid", field=relative
            ) from exc
        total += len(data)
        if total > MAX_HANDLER_SOURCE_BYTES:
            raise PythonWasiApplicationError("python_handler_source_limit")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PythonWasiApplicationError(
                "python_handler_source_invalid", field=relative
            ) from exc
        result[relative] = data
    return result


def _module_name(path: str) -> str:
    selected = PurePosixPath(path)
    parts = selected.with_suffix("").parts
    if parts and parts[0] == "handler":
        parts = parts[1:]
    name = ".".join(parts)
    if not name or any(
        not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", part) for part in parts
    ):
        raise PythonWasiApplicationError(
            "python_handler_module_name_invalid", field=path
        )
    return name


def _guest_program(
    *,
    entry_grant: str,
    source_grants: Mapping[str, str],
    required_services: tuple[str, ...],
    maximum_requests: int,
) -> str:
    configuration = base64.b64encode(
        _canonical_bytes(
            {
                "entry": entry_grant,
                "modules": dict(sorted(source_grants.items())),
                "services": list(required_services),
                "maximum_requests": maximum_requests,
            }
        )
    ).decode("ascii")
    return _GUEST_BOOTSTRAP.replace("__LMX_CONFIGURATION__", configuration)


_GUEST_BOOTSTRAP = r'''import _localmaxxing_host as _h,base64,json
_cfg=json.loads(base64.b64decode("__LMX_CONFIGURATION__"))
def _call(fn,value):
 return json.loads(fn(json.dumps(value,sort_keys=True,separators=(",",":")).encode()))
def _read(grant):
 offset=0; chunks=[]
 while True:
  reply=_call(_h.selected_file_read,{"grant_id":grant,"offset":offset,"length":32768})
  chunk=base64.b64decode(reply["data_base64"]); chunks.append(chunk); offset+=len(chunk)
  if reply["eof"]: return b"".join(chunks).decode("utf-8")
class _Module:
 pass
_modules={}; _loading=set(); _builtins=_h.generated_builtins(); _base_import=_builtins["__import__"]
def _load(name):
 if name in _modules: return _modules[name]
 if name not in _cfg["modules"] or name in _loading: raise ImportError("local_module_denied:"+name)
 _loading.add(name); module=_Module(); scope={"__name__":name,"__builtins__":dict(_builtins)}
 scope["__builtins__"]["__import__"]=_local_import
 exec(_read(_cfg["modules"][name]),scope); module.__dict__.update(scope)
 _modules[name]=module; _loading.remove(name); return module
def _local_import(name,globals=None,locals=None,fromlist=(),level=0):
 if level==0 and name in _cfg["modules"]: return _load(name)
 return _base_import(name,globals,locals,fromlist,level)
def _records_read(operation,payload): return _call(_h.records_read,{"operation":operation,"payload":payload})
def _records_mutate(operation,payload): return _call(_h.records_mutate,{"operation":operation,"payload":payload})
_services={}
if "records.v1" in _cfg["services"]: _services["records"]={"read":_records_read,"mutate":_records_mutate}
if "migrations.v1" in _cfg["services"]: _services["migrations"]={"apply":lambda version:_call(_h.migrations_apply,{"version":version})}
if "files.selected_read.v1" in _cfg["services"] or "files.selected_csv_read.v1" in _cfg["services"]: _services["files"]={"read":lambda grant,offset=0,length=32768:_call(_h.selected_file_read,{"grant_id":grant,"offset":offset,"length":length})}
if "clock.v1" in _cfg["services"]: _services["clock"]={"now":lambda:_call(_h.clock_now,{})["unix_milliseconds"]}
if "identifiers.v1" in _cfg["services"]: _services["identifiers"]={"new":lambda:_call(_h.identifiers_new,{})["identifier"]}
if "logs.v1" in _cfg["services"]: _services["logs"]={"emit":lambda message:_call(_h.log_emit,{"message":message})}
if "serialization.v1" in _cfg["services"]: _services["serialization"]={"json":lambda value:_call(_h.serialization_json,{"value":value})["value"]}
_entry_scope={"__name__":"__localmaxxing_handler__","__builtins__":dict(_builtins)}
_entry_scope["__builtins__"]["__import__"]=_local_import
exec(_read(_cfg["entry"]),_entry_scope)
_handle=_entry_scope.get("handle")
if not callable(_handle): raise TypeError("handler_entry_missing")
for _index in range(_cfg["maximum_requests"]):
 request=_call(_h.request_read,{})
 result=_handle(request,_services)
 _call(_h.result_write,{"result":result}); _call(_h.shutdown_request,{})
'''


def _recover_workflow_command(records, params):
    if not isinstance(params, dict) or not isinstance(params.get('command_id'), str):
        return False, None
    row = records.command_status(params['command_id'])
    return (True, row['outcome']) if row['status'] == 'committed' else (False, None)


def _host_grants(services: tuple[str, ...]) -> tuple[str, ...]:
    grants = {
        "cancellation.check.v1",
        "request.read.v1",
        "result.write.v1",
        "selected-file-read.read.v1",
        "shutdown.request.v1",
    }
    mapping = {
        "clock.v1": {"clock.now.v1"},
        "identifiers.v1": {"identifiers.new.v1"},
        "logs.v1": {"log.emit.v1"},
        "migrations.v1": {"migrations.apply.v1"},
        "records.v1": {"records.mutate.v1", "records.read.v1"},
        "records.kernel.v1": {"records.mutate.v1", "records.read.v1"},
        "serialization.v1": {"serialization.json.v1"},
    }
    for service in services:
        grants.update(mapping.get(service, set()))
    return tuple(sorted(grants))


def _read_source_grant(
    grants: Mapping[str, bytes], grant: str, offset: int, length: int
) -> bytes:
    data = grants.get(grant)
    if data is None:
        raise PythonWasiApplicationError("selected_file_grant_denied")
    return data[offset : offset + length]


def _migration_result(data: PreparedPythonHandlerData, version: int) -> dict[str, object]:
    if version != data.schema_version:
        raise PythonWasiApplicationError("migration_version_denied")
    return {
        "applied": version in data.applied_migrations,
        "version": version,
        "newly_applied": version in data.newly_applied,
    }


def _bounded_log_sink(message: str) -> None:
    # Application log routing is intentionally separate from bridge responses.
    # The broker enforces the byte budget before this sink is called.
    _ = message


def _semver_tuple(value: str) -> tuple[int, int, int]:
    match = re.match(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value)
    if match is None:
        raise PythonWasiApplicationError("runtime_version_invalid")
    return tuple(int(item) for item in match.groups())  # type: ignore[return-value]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1_048_576), b""):
            digest.update(block)
    return digest.hexdigest()


def stat_is_regular(mode: int) -> bool:
    return stat.S_ISREG(mode)


def _crash_ledger_path(data_dir: Path, session_id: str) -> Path:
    root = data_dir / "handler-crashes"
    root.mkdir(mode=0o700, exist_ok=True)
    return (root / f"{session_id}.json").resolve()


def _lifecycle_receipt_path(
    data_root: Path, effective_app_identity: str, session_id: str
) -> Path:
    root = Path(data_root).expanduser().resolve(strict=True)
    lifecycle = root / "Lifecycle" / effective_app_identity
    lifecycle.mkdir(mode=0o700, parents=True, exist_ok=True)
    lifecycle.chmod(0o700)
    return (lifecycle / f"{session_id}.json").resolve()


def _file_grant_root(data_root: Path, session_id: str, *, storage_root: Path | None = None) -> Path:
    if storage_root is not None:
        from localmaxxing_shared.project_layout import ProjectLayout
        import re
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', session_id):
            raise PythonWasiApplicationError('native_python_session_invalid')
        layout = ProjectLayout.from_root(storage_root)
        grants = layout.resolve(Path('runs/localmaxxing/runtime/file-grants') / session_id)
        grants.mkdir(mode=0o700, parents=True, exist_ok=True)
        layout.resolve(grants.relative_to(layout.root))
        grants.chmod(0o700)
        return grants
    root = Path(data_root).expanduser().resolve(strict=True)
    grants = root / "FileGrants" / session_id
    grants.mkdir(mode=0o700, parents=True, exist_ok=True)
    grants.chmod(0o700)
    return grants.resolve(strict=True)


def _write_lifecycle_receipt(
    path: Path,
    *,
    session_id: str,
    artifact_sha256: str,
    effective_app_identity: str,
    helper_pid: int,
    exit_code: int | None,
    close_outcome: str,
    stderr_tail: bytes,
) -> None:
    payload = _canonical_bytes(
        {
            "schema_version": 1,
            "kind": "python_wasi_application_lifecycle",
            "session_id": session_id,
            "artifact_sha256": artifact_sha256,
            "effective_app_identity": effective_app_identity,
            "helper_pid": helper_pid,
            "exit_code": exit_code,
            "close_outcome": close_outcome,
            "forced_stop": close_outcome in {"terminated", "killed", "stuck"},
            "stderr_bytes": len(stderr_tail),
            "stderr_sha256": hashlib.sha256(stderr_tail).hexdigest(),
        }
    ) + b"\n"
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _require_native_runtime_parent(parent_pid: int, *, developer_executable: Path | None = None) -> None:
    if os.uname().sysname != "Darwin":
        raise PythonWasiApplicationError("native_python_parent_platform_invalid")
    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        buffer = ctypes.create_string_buffer(4096)
        length = libproc.proc_pidpath(
            ctypes.c_int(parent_pid), buffer, ctypes.c_uint32(len(buffer))
        )
        if length <= 0:
            raise OSError(ctypes.get_errno(), "proc_pidpath")
        executable = Path(os.fsdecode(buffer.value))
        metadata = executable.lstat()
        if executable.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise OSError("unsafe parent executable")
        if developer_executable is not None:
            if executable.resolve(strict=True) != developer_executable.resolve(strict=True):
                raise OSError("wrong developer Runtime parent")
            return  # Exact bundled parent; the gate separately binds its engine resources.
        completed = subprocess.run(
            ["/usr/bin/codesign", "-dvvv", str(executable)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={},
            cwd="/",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PythonWasiApplicationError("native_python_parent_unverified") from exc
    metadata_text = completed.stderr.decode("utf-8", "replace")
    team = next(
        (
            line.partition("=")[2].strip()
            for line in metadata_text.splitlines()
            if line.startswith("TeamIdentifier=")
        ),
        "",
    )
    if (
        completed.returncode != 0
        or "Identifier=ai.localmaxxing.runtime\n" not in metadata_text
        or not team
        or team == "not set"
        or "flags=" not in metadata_text
        or "runtime" not in metadata_text
    ):
        raise PythonWasiApplicationError("native_python_parent_unverified")


__all__ = [
    "NativePythonApplicationAdmission",
    "PythonWasiApplicationError",
    "PythonWasiApplicationResources",
    "PythonWasiApplicationSession",
]
