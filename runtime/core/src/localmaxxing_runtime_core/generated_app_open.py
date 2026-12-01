"""Bounded Launch Services dispatch for validated generated applications."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence
from xml.parsers.expat import ExpatError

from localmaxxing_lmxapp.generated_app_security import load_scanned_generated_app_archive
from localmaxxing_lmxapp.outcome_schema import OUTCOME_ARCHIVE_COMMENT
from localmaxxing_lmxapp.outcome_security import OutcomeSecurityError, load_outcome_archive


GENERATED_APP_HOST_BUNDLE_ID = "ai.localmaxxing.runtime"
GENERATED_APP_HOST_BUNDLE_IDS = (GENERATED_APP_HOST_BUNDLE_ID,)
GENERATED_APP_UTI = "ai.localmaxxing.lmxapp"
GENERATED_APP_UTIS = (GENERATED_APP_UTI,)
GENERATED_APP_EXTENSION = "lmxapp"
MACOS_OPEN_EXECUTABLE = Path("/usr/bin/open")
MACOS_CODESIGN_EXECUTABLE = Path("/usr/bin/codesign")
LAUNCH_TIMEOUT_SECONDS = 15
LAUNCH_PROOF_TIMEOUT_SECONDS = 20
USE_PROOF_TIMEOUT_SECONDS = 120
PROCESS_EXIT_TIMEOUT_SECONDS = 15
MAX_USE_PLAN_BYTES = 1024 * 1024
MAX_USE_PROOF_BYTES = 4 * 1024 * 1024
MAX_USE_FIXTURE_BYTES = 16 * 1024 * 1024
MAX_USE_FIXTURE_TOTAL_BYTES = 32 * 1024 * 1024
MAX_USE_FIXTURES_PER_PHASE = 64
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_OPAQUE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+@-]{0,159}$")
_MEDIA_TYPE = re.compile(r"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$")
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_RUNTIME_MAIN_ENTITLEMENTS: Mapping[str, bool] = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.files.user-selected.read-write": True,
    "com.apple.security.network.client": True,
}
_RUNTIME_CORE_ENTITLEMENTS: Mapping[str, bool] = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.inherit": True,
}
_STABLE_SELECTOR = re.compile(
    r'^(?:#[A-Za-z][A-Za-z0-9_.:-]*|\[data-omx(?:-[a-z0-9-]+)?="[A-Za-z0-9_.:-]+"\])$'
)
_USE_PHASES = frozenset({"first", "reopen"})
_PERSISTENCE_EXPECTATIONS = frozenset({"not_applicable", "preserve", "reset"})
_USE_ACTION_CONTRACTS: Mapping[str, tuple[frozenset[str], frozenset[str]]] = {
    "open": (frozenset(), frozenset()),
    "fill": (frozenset({"selector", "value"}), frozenset({"selector", "value"})),
    "click": (frozenset({"selector"}), frozenset({"selector"})),
    "scroll": (frozenset({"selector"}), frozenset({"selector"})),
    "select": (frozenset({"selector", "value"}), frozenset({"selector", "value"})),
    "set_checked": (
        frozenset({"selector", "checked"}),
        frozenset({"selector", "checked"}),
    ),
    "press_key": (frozenset({"selector", "key"}), frozenset({"key"})),
    "import_fixture": (
        frozenset({"selector", "fixture_id"}),
        frozenset({"fixture_id"}),
    ),
    "export": (frozenset({"selector"}), frozenset({"selector"})),
    "export_approve": (frozenset(), frozenset()),
    "clipboard_approve": (frozenset(), frozenset()),
    "reload": (frozenset(), frozenset()),
    "relaunch": (frozenset(), frozenset()),
    "close": (frozenset(), frozenset()),
    "reopen": (frozenset(), frozenset()),
    "resize": (
        frozenset({"width", "height"}),
        frozenset({"width", "height"}),
    ),
}
_USE_OBSERVATION_CONTRACTS: Mapping[
    str, tuple[frozenset[str], frozenset[str]]
] = {
    "assert_visible": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_text": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_value": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_checked": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_table": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_numeric": (
        frozenset({"selector", "expected", "tolerance", "rounding"}),
        frozenset({"selector", "expected", "tolerance"}),
    ),
    "assert_chart_data": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_attribute": (
        frozenset({"selector", "attribute", "expected"}),
        frozenset({"selector", "attribute", "expected"}),
    ),
    "assert_accessible": (
        frozenset({"selector", "expected"}),
        frozenset({"selector", "expected"}),
    ),
    "assert_download": (frozenset({"expected"}), frozenset({"expected"})),
    "assert_clipboard": (frozenset({"expected"}), frozenset({"expected"})),
    "assert_layout": (frozenset({"expected"}), frozenset({"expected"})),
    "assert_storage": (frozenset({"expected"}), frozenset({"expected"})),
    "assert_persistence": (frozenset({"expected"}), frozenset({"expected"})),
    "assert_no_external_network": (
        frozenset({"expected"}),
        frozenset({"expected"}),
    ),
    "assert_no_orphan_helper": (
        frozenset({"expected"}),
        frozenset({"expected"}),
    ),
}
# A checked action fails immediately on mismatch before any later mutation.
# Final observations still carry their independent expected/actual evidence.
_USE_ACTION_CONTRACTS = {**_USE_ACTION_CONTRACTS, **{name: _USE_OBSERVATION_CONTRACTS[name]
    for name in ("assert_visible", "assert_text", "assert_value", "assert_checked", "assert_download", "assert_clipboard", "assert_storage", "assert_layout")}}
_LAUNCH_PROOF_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "outcome",
        "artifact_sha256",
        "resource_namespace",
        "app_id",
        "name",
        "version",
        "runtime_kind",
        "entry_resource_path",
        "resource_transport",
        "navigation_policy",
        "network_policy",
        "cache_reused",
        "studio_started",
        "studio_window_visible",
        "generated_window_count",
        "generated_child_count",
        "host_pid",
        "ready_at",
    }
)
_USE_PLAN_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "artifact_sha256",
        "scan_sha256",
        "app_id",
        "app_identity_sha256",
        "runtime_build_sha256",
        "acceptance_sha256",
        "persistence_expectation",
        "issued_at_ms",
        "expires_at_ms",
        "phases",
        "authority",
        "synthetic",
        "test_only",
        "plan_sha256",
    }
)
_USE_PHASE_PLAN_FIELDS = frozenset(
    {
        "schema_version",
        "phase",
        "scenario_id",
        "scenario_sha256",
        "initial_data",
        "fixtures",
        "action_contract_sha256",
        "observation_contract_sha256",
        "persistence_expected",
        "actions",
        "observations",
    }
)
_USE_FIXTURE_FIELDS = frozenset({"id", "sha256", "media_type", "size_bytes"})
_USE_STEP_FIELDS = frozenset({"id", "kind", "arguments"})
_RUNTIME_USE_PROOF_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "outcome",
        "failure_reason",
        "phase",
        "plan_sha256",
        "artifact_sha256",
        "scan_sha256",
        "document_path_sha256",
        "app_id",
        "app_identity_sha256",
        "runtime_build_sha256",
        "acceptance_sha256",
        "scenario_id",
        "scenario_sha256",
        "action_contract_sha256",
        "observation_contract_sha256",
        "persistence_expected",
        "persistence_observed",
        "persistence_before_actions_sha256",
        "persistence_after_actions_sha256",
        "persistence_challenge_sha256",
        "persistence_challenge_observed",
        "process_id",
        "host_pid",
        "session_id",
        "actions",
        "observations",
        "network_violation_count",
        "studio_started",
        "studio_window_visible",
        "generated_window_count",
        "generated_child_count",
        "opened_at_ms",
        "used_at_ms",
        "closed_at_ms",
        "controller_owned",
        "synthetic",
        "test_only",
    }
)
_RUNTIME_USE_FAILURE_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "outcome",
        "failure_reason",
        "phase",
        "plan_transport_sha256",
        "artifact_sha256",
        "document_path_sha256",
        "host_pid",
        "failed_at_ms",
        "controller_owned",
        "synthetic",
        "test_only",
    }
)
_RUNTIME_USE_FAILURE_REASONS = frozenset(
    {
        "missing_control",
        "wrong_observation",
        "runtime_crash",
        "runtime_timeout",
        "unexpected_network_request",
        "persistence_assertion_failed",
        "second_open_failed",
        "action_failed",
        "observation_failed",
        "use_plan_unavailable",
        "use_plan_file_invalid",
        "use_plan_transport_changed",
        "use_plan_fields_invalid",
        "use_plan_identity_invalid",
        "use_plan_expired",
        "use_artifact_mismatch",
        "use_document_mismatch",
        "use_app_identity_mismatch",
        "use_runtime_build_mismatch",
        "use_acceptance_mismatch",
        "use_scenario_missing",
        "use_scenario_mismatch",
        "use_fixture_missing",
        "use_fixture_invalid",
        "use_fixture_mismatch",
        "use_action_contract_mismatch",
        "use_observation_contract_mismatch",
        "use_action_unsupported",
        "use_observation_unsupported",
        "use_visible_action_missing",
        "use_control_missing",
        "use_control_not_visible",
        "use_action_failed",
        "use_observation_failed",
        "use_persistence_failed",
        "use_network_request",
        "use_web_view_missing",
        "runtime_activation_invalid_response",
        "runtime_activation_response_too_large",
        "runtime_activation_rejected",
        "runtime_activation_command_failed",
        "runtime_activation_timeout",
        "runtime_activation_policy_mismatch",
        "runtime_document_stage_failed",
        "runtime_activation_failed",
    }
)
_RUNTIME_USE_PUBLIC_FAILURE_ROUTES = {
    # The native Runtime exposes only this closed application-source code.  It
    # is safe routing evidence, not a traceback or model-authored message.
    "LMXAPP-E-HANDLER-APPLICATION": "python_handler_application_failed",
}
_RUNTIME_ACTION_FIELDS = frozenset({"action_id", "kind", "completed_at_ms"})
_RUNTIME_OBSERVATION_FIELDS = frozenset(
    {"observation_id", "kind", "actual_sha256", "matched", "observed_at_ms"}
)


class GeneratedAppOpenError(ValueError):
    """A stable launch-dispatch failure that never exposes command output."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppOpenResult:
    canonical_artifact_path: Path
    artifact_sha256: str
    app_id: str
    name: str
    version: str
    runtime_profile: str
    host_app_path: Path
    host_bundle_id: str
    launcher_path: Path
    new_instance: bool
    launch_proof_path: Path | None
    close_after_ready: bool
    security_scan_sha256: str = ""
    manifest_sha256: str = ""
    artifact_index_sha256: str = ""
    entry_path: str = ""
    use_plan_path: Path | None = None
    use_plan_sha256: str = ""
    use_phase: str = ""
    use_proof_path: Path | None = None
    close_after_use: bool = False


@dataclass(frozen=True)
class GeneratedAppPrelaunchScan:
    """Controller-observed identity for the exact package offered to Runtime."""

    canonical_artifact_path: Path
    artifact_sha256: str
    security_scan_sha256: str
    manifest_sha256: str
    source_manifest_sha256: str
    artifact_index_sha256: str
    app_id: str
    name: str
    version: str
    runtime_profile: str
    artifact_role: str
    readiness: str
    product_ready: bool
    entry_path: str
    acceptance_scenario_ids: tuple[str, ...]
    device: int
    inode: int
    size_bytes: int
    modified_ns: int

    @property
    def document_path_sha256(self) -> str:
        return hashlib.sha256(
            str(self.canonical_artifact_path).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True)
class GeneratedAppUsePreflight:
    scan: GeneratedAppPrelaunchScan
    host_app_path: Path
    host_bundle_id: str
    host_bundle_version: str
    host_executable_sha256: str
    app_identity_sha256: str
    runtime_build_sha256: str


@dataclass(frozen=True)
class GeneratedAppLaunchProof:
    """Validated, Runtime-authored proof that an exact artifact showed a window."""

    path: Path
    artifact_sha256: str
    app_id: str
    name: str
    version: str
    runtime_kind: str
    entry_resource_path: str
    resource_transport: str
    navigation_policy: str
    network_policy: str
    cache_reused: bool
    generated_window_count: int
    host_pid: int
    ready_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "localmaxxing_generated_app_launch",
            "outcome": "ready",
            "artifact_sha256": self.artifact_sha256,
            "resource_namespace": self.artifact_sha256,
            "app_id": self.app_id,
            "name": self.name,
            "version": self.version,
            "runtime_kind": self.runtime_kind,
            "entry_resource_path": self.entry_resource_path,
            "resource_transport": self.resource_transport,
            "navigation_policy": self.navigation_policy,
            "network_policy": self.network_policy,
            "cache_reused": self.cache_reused,
            "studio_started": False,
            "studio_window_visible": False,
            "generated_window_count": self.generated_window_count,
            "generated_child_count": 0,
            "host_pid": self.host_pid,
            "ready_at": self.ready_at,
        }


@dataclass(frozen=True)
class GeneratedAppUseStep:
    id: str
    kind: str
    arguments: Mapping[str, Any]

    def to_dict(self) -> dict[str, object]:
        return {"id": self.id, "kind": self.kind, "arguments": dict(self.arguments)}


@dataclass(frozen=True)
class GeneratedAppUseFixture:
    id: str
    sha256: str
    media_type: str
    size_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "sha256": self.sha256,
            "media_type": self.media_type,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class GeneratedAppUsePhasePlan:
    phase: str
    scenario_id: str
    scenario_sha256: str
    initial_data: Mapping[str, Any]
    fixtures: tuple[GeneratedAppUseFixture, ...]
    action_contract_sha256: str
    observation_contract_sha256: str
    persistence_expected: str
    actions: tuple[GeneratedAppUseStep, ...]
    observations: tuple[GeneratedAppUseStep, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "phase": self.phase,
            "scenario_id": self.scenario_id,
            "scenario_sha256": self.scenario_sha256,
            "initial_data": dict(self.initial_data),
            "fixtures": [item.to_dict() for item in self.fixtures],
            "action_contract_sha256": self.action_contract_sha256,
            "observation_contract_sha256": self.observation_contract_sha256,
            "persistence_expected": self.persistence_expected,
            "actions": [item.to_dict() for item in self.actions],
            "observations": [item.to_dict() for item in self.observations],
        }


@dataclass(frozen=True)
class GeneratedAppUsePlan:
    path: Path
    transport_sha256: str
    plan_sha256: str
    artifact_sha256: str
    scan_sha256: str
    app_id: str
    app_identity_sha256: str
    runtime_build_sha256: str
    acceptance_sha256: str
    persistence_expectation: str
    issued_at_ms: int
    expires_at_ms: int
    authority: str
    first: GeneratedAppUsePhasePlan
    reopen: GeneratedAppUsePhasePlan
    consumer_trace: tuple = ()
    record_continuation: dict | None = None

    def phase(self, value: str) -> GeneratedAppUsePhasePlan:
        if value == "first":
            return self.first
        if value == "reopen":
            return self.reopen
        raise GeneratedAppOpenError("use_phase_invalid", field="use_phase")

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "localmaxxing_application_use_plan",
            "artifact_sha256": self.artifact_sha256,
            "scan_sha256": self.scan_sha256,
            "app_id": self.app_id,
            "app_identity_sha256": self.app_identity_sha256,
            "runtime_build_sha256": self.runtime_build_sha256,
            "acceptance_sha256": self.acceptance_sha256,
            "persistence_expectation": self.persistence_expectation,
            "issued_at_ms": self.issued_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "phases": [self.first.to_dict(), self.reopen.to_dict()],
            "authority": self.authority,
            "synthetic": False,
            "test_only": False,
            "plan_sha256": self.plan_sha256,
            **({'consumer_trace': list(self.consumer_trace)} if self.consumer_trace else {}),
            **({'record_continuation': self.record_continuation} if self.record_continuation is not None else {}),
        }


@dataclass(frozen=True)
class GeneratedAppRuntimeObservation:
    observation_id: str
    kind: str
    actual_sha256: str
    matched: bool
    observed_at_ms: int

    def to_dict(self) -> dict[str, object]:
        return {
            "observation_id": self.observation_id,
            "kind": self.kind,
            "actual_sha256": self.actual_sha256,
            "matched": self.matched,
            "observed_at_ms": self.observed_at_ms,
        }


@dataclass(frozen=True)
class GeneratedAppRuntimeAction:
    action_id: str
    kind: str
    completed_at_ms: int
    record_transition: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "action_id": self.action_id,
            "kind": self.kind,
            "completed_at_ms": self.completed_at_ms,
            **({"record_transition": self.record_transition} if self.record_transition is not None else {}),
        }


@dataclass(frozen=True)
class GeneratedAppRuntimeUseProof:
    path: Path
    sha256: str
    phase: str
    plan_sha256: str
    artifact_sha256: str
    scan_sha256: str
    document_path_sha256: str
    app_id: str
    app_identity_sha256: str
    runtime_build_sha256: str
    acceptance_sha256: str
    scenario_id: str
    scenario_sha256: str
    action_contract_sha256: str
    observation_contract_sha256: str
    persistence_expected: str
    persistence_observed: str
    persistence_before_actions_sha256: str
    persistence_after_actions_sha256: str
    persistence_challenge_sha256: str
    persistence_challenge_observed: bool
    process_id: str
    host_pid: int
    session_id: str
    actions: tuple[GeneratedAppRuntimeAction, ...]
    observations: tuple[GeneratedAppRuntimeObservation, ...]
    opened_at_ms: int
    used_at_ms: int
    closed_at_ms: int
    presentation_diagnostics: dict | None = None
    consumer_execution: dict | None = None

    @property
    def action_result_sha256(self) -> str:
        return _canonical_sha256([item.to_dict() for item in self.actions])

    @property
    def observation_result_sha256(self) -> str:
        return _canonical_sha256([item.to_dict() for item in self.observations])

    def to_dict(self) -> dict[str, object]:
        return {
            "phase": self.phase,
            "plan_sha256": self.plan_sha256,
            "artifact_sha256": self.artifact_sha256,
            "scan_sha256": self.scan_sha256,
            "document_path_sha256": self.document_path_sha256,
            "app_id": self.app_id,
            "app_identity_sha256": self.app_identity_sha256,
            "runtime_build_sha256": self.runtime_build_sha256,
            "acceptance_sha256": self.acceptance_sha256,
            "scenario_id": self.scenario_id,
            "scenario_sha256": self.scenario_sha256,
            "action_contract_sha256": self.action_contract_sha256,
            "action_result_sha256": self.action_result_sha256,
            "observation_contract_sha256": self.observation_contract_sha256,
            "observation_result_sha256": self.observation_result_sha256,
            "process_id": self.process_id,
            "host_pid": self.host_pid,
            "session_id": self.session_id,
            "actions": [item.to_dict() for item in self.actions],
            "observations": [item.to_dict() for item in self.observations],
            "opened_at_ms": self.opened_at_ms,
            "used_at_ms": self.used_at_ms,
            "closed_at_ms": self.closed_at_ms,
            "persistence_expected": self.persistence_expected,
            "persistence_observed": self.persistence_observed,
            "persistence_before_actions_sha256": (
                self.persistence_before_actions_sha256
            ),
            "persistence_after_actions_sha256": (
                self.persistence_after_actions_sha256
            ),
            "persistence_challenge_sha256": self.persistence_challenge_sha256,
            "persistence_challenge_observed": self.persistence_challenge_observed,
            "outcome": "passed",
            "controller_owned": True,
            "synthetic": False,
            "test_only": False,
            "raw_proof_sha256": self.sha256,
            **({'presentation_diagnostics': self.presentation_diagnostics} if self.presentation_diagnostics else {}),
            **({'consumer_execution': self.consumer_execution} if self.consumer_execution is not None else {}),
        }


@dataclass(frozen=True)
class GeneratedAppUseLifecycleResult:
    canonical_artifact_path: Path
    artifact_sha256: str
    scan_sha256: str
    document_path_sha256: str
    app_id: str
    app_identity_sha256: str
    runtime_build_sha256: str
    acceptance_sha256: str
    plan_path: Path
    plan_sha256: str
    plan_transport_sha256: str
    first: GeneratedAppRuntimeUseProof
    reopen: GeneratedAppRuntimeUseProof
    first_process_terminated: bool = True
    reopen_process_terminated: bool = True
    native_runtime: bool = True
    synthetic: bool = False
    test_only: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "localmaxxing_generated_app_use_lifecycle",
            "artifact_sha256": self.artifact_sha256,
            "scan_sha256": self.scan_sha256,
            "document_path_sha256": self.document_path_sha256,
            "app_id": self.app_id,
            "app_identity_sha256": self.app_identity_sha256,
            "runtime_build_sha256": self.runtime_build_sha256,
            "acceptance_sha256": self.acceptance_sha256,
            "plan_sha256": self.plan_sha256,
            "plan_transport_sha256": self.plan_transport_sha256,
            "first_proof_sha256": self.first.sha256,
            "reopen_proof_sha256": self.reopen.sha256,
            "first_action_result_sha256": self.first.action_result_sha256,
            "reopen_action_result_sha256": self.reopen.action_result_sha256,
            "first_observation_result_sha256": self.first.observation_result_sha256,
            "reopen_observation_result_sha256": self.reopen.observation_result_sha256,
            "first_process_id": self.first.process_id,
            "reopen_process_id": self.reopen.process_id,
            "first_host_pid": self.first.host_pid,
            "reopen_host_pid": self.reopen.host_pid,
            "first_session_id": self.first.session_id,
            "reopen_session_id": self.reopen.session_id,
            "first_scenario_sha256": self.first.scenario_sha256,
            "reopen_scenario_sha256": self.reopen.scenario_sha256,
            "persistence_expected": self.reopen.persistence_expected,
            "persistence_observed": (
                self.reopen.persistence_observed == self.reopen.persistence_expected
            ),
            "first_process_terminated": self.first_process_terminated,
            "reopen_process_terminated": self.reopen_process_terminated,
            "native_runtime": self.native_runtime,
            "synthetic": self.synthetic,
            "test_only": self.test_only,
            **({'consumer_execution': {'first': self.first.consumer_execution,
                                        'reopen': self.reopen.consumer_execution}}
               if self.first.consumer_execution is not None or self.reopen.consumer_execution is not None else {}),
        }


Runner = Callable[..., subprocess.CompletedProcess[str]]


_DIAGNOSTIC_DOMAIN = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}\Z")


def diagnostic_domain_accepted(value: object) -> bool:
    """A recorded NSError domain, including one that is not in the old four-name set."""
    return isinstance(value, str) and _DIAGNOSTIC_DOMAIN.fullmatch(value) is not None


def _canonical_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()


def _strict_json(data: bytes, *, reason: str, field: str) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate")
            result[key] = value
        return result

    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise GeneratedAppOpenError(reason, field=field) from exc


def _exact_mapping(
    value: object,
    fields: frozenset[str],
    field: str,
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        raise GeneratedAppOpenError("use_fields_invalid", field=field)
    return value


def _require_digest(
    value: object,
    field: str,
    *,
    empty_allowed: bool = False,
) -> str:
    if (
        not isinstance(value, str)
        or not _SHA256.fullmatch(value)
        or (not empty_allowed and value == _EMPTY_SHA256)
    ):
        raise GeneratedAppOpenError("use_digest_invalid", field=field)
    return value


def _require_identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise GeneratedAppOpenError("use_identifier_invalid", field=field)
    return value


def _nonnegative_int(value: object, field: str) -> int:
    if type(value) is not int or value < 0:
        raise GeneratedAppOpenError("use_integer_invalid", field=field)
    return value


def _positive_int(value: object, field: str) -> int:
    selected = _nonnegative_int(value, field)
    if selected <= 1 or selected > 1_000_000:
        raise GeneratedAppOpenError("use_integer_invalid", field=field)
    return selected


def _opaque_identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not _OPAQUE_IDENTIFIER.fullmatch(value):
        raise GeneratedAppOpenError("use_identifier_invalid", field=field)
    return value


def _positive_timeout(value: object, reason: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or value <= 0
        or value > 600
    ):
        raise GeneratedAppOpenError(reason, field="timeout")
    return float(value)


def scan_generated_app_before_open(
    artifact_path: Path,
    *,
    expected_sha256: str | None = None,
    require_product_ready: bool = False,
) -> GeneratedAppPrelaunchScan:
    """Scan one software package and bind its path and file identity.

    The protocol scanner validates the manifest, entrypoint, capability and
    dependency envelope, asset/member scope, provenance, and content hashes.
    This adapter gives those observations one stable digest that a Runtime use
    plan and its receipts can cite.
    """

    selected = Path(artifact_path).expanduser()
    if not selected.is_absolute() or selected.suffix.lower() != ".lmxapp":
        raise GeneratedAppOpenError("artifact_path_invalid", field="artifact")
    if _is_outcome_document(selected):
        raise GeneratedAppOpenError(
            "generated_application_package_required",
            field="artifact",
        )
    scanned = load_scanned_generated_app_archive(selected)
    report = scanned.report
    if expected_sha256 is not None and report.artifact_sha256 != expected_sha256:
        raise GeneratedAppOpenError("artifact_digest_changed", field="artifact")
    if require_product_ready and (
        report.artifact_role != "generated_application"
        or report.readiness != "product_ready"
        or not report.product_ready
        or report.legacy_role
    ):
        raise GeneratedAppOpenError("product_ready_package_required", field="artifact")
    try:
        metadata = scanned.canonical_artifact_path.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError("artifact_unavailable", field="artifact") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppOpenError("artifact_regular_file_required", field="artifact")
    scanned_identity = (
        scanned.device,
        scanned.inode,
        scanned.size_bytes,
        scanned.modified_ns,
    )
    observed_identity = (
        int(metadata.st_dev),
        int(metadata.st_ino),
        int(metadata.st_size),
        int(metadata.st_mtime_ns),
    )
    if (
        observed_identity != scanned_identity
        or metadata.st_size != len(scanned.archive_bytes)
    ):
        raise GeneratedAppOpenError("artifact_changed_after_scan", field="artifact")
    scan_payload = report.to_dict()
    return GeneratedAppPrelaunchScan(
        canonical_artifact_path=scanned.canonical_artifact_path,
        artifact_sha256=report.artifact_sha256,
        security_scan_sha256=_canonical_sha256(scan_payload),
        manifest_sha256=report.manifest_sha256,
        source_manifest_sha256=report.source_manifest_sha256,
        artifact_index_sha256=report.artifact_index_sha256,
        app_id=report.app_id,
        name=report.name,
        version=report.version,
        runtime_profile=report.runtime_profile,
        artifact_role=report.artifact_role,
        readiness=report.readiness,
        product_ready=report.product_ready,
        entry_path=report.entry_path,
        acceptance_scenario_ids=report.acceptance_workflows,
        device=scanned.device,
        inode=scanned.inode,
        size_bytes=scanned.size_bytes,
        modified_ns=scanned.modified_ns,
    )


def revalidate_generated_app_prelaunch_scan(scan: GeneratedAppPrelaunchScan) -> None:
    """Fail before launch when the scanned document path changed in place."""

    if not isinstance(scan, GeneratedAppPrelaunchScan):
        raise GeneratedAppOpenError("prelaunch_scan_required", field="artifact")
    try:
        metadata = scan.canonical_artifact_path.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError("artifact_changed_after_scan", field="artifact") from exc
    identity = (
        int(metadata.st_dev),
        int(metadata.st_ino),
        int(metadata.st_size),
        int(metadata.st_mtime_ns),
    )
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or identity != (
        scan.device,
        scan.inode,
        scan.size_bytes,
        scan.modified_ns,
    ):
        raise GeneratedAppOpenError("artifact_changed_after_scan", field="artifact")


def prepare_generated_app_use_preflight(
    artifact_path: Path,
    *,
    expected_sha256: str,
    host_app: Path | None = None,
    system_name: str | None = None,
    environment: Mapping[str, str] | None = None,
    allow_development_preview: bool = False,
) -> GeneratedAppUsePreflight:
    """Freeze package and native Runtime build identities before plan issue."""

    selected_system = system_name or platform.system()
    if selected_system == "Windows":
        # Windows Runtime can open .lmxapp documents, but the closed use-plan
        # reopen probe (first/close/reopen proofs) still lives only in the
        # macOS host. Fail as a host gap so native recovery can recheck when
        # that probe lands, instead of parking forever as verification.
        raise GeneratedAppOpenError(
            "windows_native_use_probe_unimplemented",
            field="platform",
        )
    if selected_system != "Darwin":
        raise GeneratedAppOpenError("unsupported_platform", field="platform")
    scan = scan_generated_app_before_open(
        Path(artifact_path).expanduser().resolve(strict=False),
        expected_sha256=expected_sha256,
        require_product_ready=not allow_development_preview,
    )
    selected_host = _select_macos_host_app(host_app, environment=environment)
    canonical_host, bundle_id, sandbox_sha256 = _validate_macos_host_app(
        selected_host
    )
    version, executable_sha256 = _runtime_host_build_facts(canonical_host)
    app_identity = _canonical_sha256(
        {
            "app_id": scan.app_id,
            "manifest_sha256": scan.manifest_sha256,
            "source_manifest_sha256": scan.source_manifest_sha256,
            "artifact_index_sha256": scan.artifact_index_sha256,
            "runtime_profile": scan.runtime_profile,
            "entry_path": scan.entry_path,
        }
    )
    runtime_build = _canonical_sha256(
        {
            "host_bundle_id": bundle_id,
            "host_bundle_version": version,
            "host_executable_sha256": executable_sha256,
            "host_sandbox_sha256": sandbox_sha256,
        }
    )
    return GeneratedAppUsePreflight(
        scan=scan,
        host_app_path=canonical_host,
        host_bundle_id=bundle_id,
        host_bundle_version=version,
        host_executable_sha256=executable_sha256,
        app_identity_sha256=app_identity,
        runtime_build_sha256=runtime_build,
    )


def read_generated_app_use_plan(
    plan_path: Path,
    *,
    expected_transport_sha256: str,
    scan: GeneratedAppPrelaunchScan,
    expected_acceptance_sha256: str | None = None,
    expected_runtime_build_sha256: str | None = None,
    now_ms: int | None = None,
    _settle_existing_proofs: bool = False,
) -> GeneratedAppUsePlan:
    """Read the exact controller-authored plan that Runtime will receive."""

    if not isinstance(scan, GeneratedAppPrelaunchScan):
        raise GeneratedAppOpenError("prelaunch_scan_required", field="artifact")
    transport = _require_digest(expected_transport_sha256, "use_plan")
    canonical, data = _read_regular_file(
        plan_path,
        maximum_bytes=MAX_USE_PLAN_BYTES,
        unavailable_reason="use_plan_unavailable",
        invalid_reason="use_plan_file_invalid",
        field="use_plan",
    )
    if hashlib.sha256(data).hexdigest() != transport:
        raise GeneratedAppOpenError("use_plan_digest_changed", field="use_plan")
    value = _strict_json(data, reason="use_plan_json_invalid", field="use_plan")
    optional = {k for k in ('consumer_trace', 'record_continuation') if isinstance(value, dict) and k in value}
    mapping = _exact_mapping(value, _USE_PLAN_FIELDS | optional, "use_plan")
    from .consumer_trace import validate_specs
    try:
        consumer_trace = tuple(validate_specs(mapping.get('consumer_trace', [])))
    except ValueError as exc:
        raise GeneratedAppOpenError(str(exc), field='consumer_trace') from exc
    if (
        mapping.get("schema_version") != 1
        or mapping.get("kind") != "localmaxxing_application_use_plan"
        or mapping.get("authority") != "atlas_controller"
        or mapping.get("synthetic") is not False
        or mapping.get("test_only") is not False
    ):
        raise GeneratedAppOpenError("use_plan_authority_invalid", field="use_plan")
    embedded = _require_digest(mapping.get("plan_sha256"), "plan_sha256")
    identity_payload = {key: mapping[key] for key in mapping if key != "plan_sha256"}
    if _canonical_sha256(identity_payload) != embedded:
        raise GeneratedAppOpenError("use_plan_identity_mismatch", field="plan_sha256")
    expected = {
        "artifact_sha256": scan.artifact_sha256,
        "scan_sha256": scan.security_scan_sha256,
        "app_id": scan.app_id,
        "app_identity_sha256": _canonical_sha256(
            {
                "app_id": scan.app_id,
                "manifest_sha256": scan.manifest_sha256,
                "source_manifest_sha256": scan.source_manifest_sha256,
                "artifact_index_sha256": scan.artifact_index_sha256,
                "runtime_profile": scan.runtime_profile,
                "entry_path": scan.entry_path,
            }
        ),
    }
    if expected_acceptance_sha256 is not None:
        expected["acceptance_sha256"] = _require_digest(
            expected_acceptance_sha256,
            "acceptance_sha256",
        )
    if expected_runtime_build_sha256 is not None:
        expected["runtime_build_sha256"] = _require_digest(
            expected_runtime_build_sha256,
            "runtime_build_sha256",
        )
    for field, expected_value in expected.items():
        if mapping.get(field) != expected_value:
            raise GeneratedAppOpenError("use_plan_binding_mismatch", field=field)
    for field in (
        "artifact_sha256",
        "scan_sha256",
        "app_identity_sha256",
        "runtime_build_sha256",
        "acceptance_sha256",
    ):
        _require_digest(mapping.get(field), field)
    _opaque_identifier(mapping.get("app_id"), "app_id")
    persistence_expectation = mapping.get("persistence_expectation")
    if persistence_expectation not in _PERSISTENCE_EXPECTATIONS:
        raise GeneratedAppOpenError(
            "use_plan_persistence_invalid",
            field="persistence_expectation",
        )
    issued = _nonnegative_int(mapping.get("issued_at_ms"), "issued_at_ms")
    expires = _nonnegative_int(mapping.get("expires_at_ms"), "expires_at_ms")
    selected_now = int(time.time() * 1000) if now_ms is None else _nonnegative_int(now_ms, "now_ms")
    if (issued <= 0 or issued >= expires or selected_now < issued
            or selected_now > expires and not _settle_existing_proofs):
        raise GeneratedAppOpenError("use_plan_expired", field="expires_at_ms")
    raw_phases = mapping.get("phases")
    if not isinstance(raw_phases, list) or len(raw_phases) != 2:
        raise GeneratedAppOpenError("use_plan_phases_invalid", field="phases")
    phases = tuple(
        _parse_use_phase_plan(item, scan=scan, field=f"phases[{index}]")
        for index, item in enumerate(raw_phases)
    )
    if tuple(item.phase for item in phases) != ("first", "reopen"):
        raise GeneratedAppOpenError("use_plan_phase_order_invalid", field="phases")
    by_phase = {item.phase: item for item in phases}
    if set(by_phase) != _USE_PHASES or len(by_phase) != 2:
        raise GeneratedAppOpenError("use_plan_phases_invalid", field="phases")
    if by_phase["first"].persistence_expected != "not_applicable":
        raise GeneratedAppOpenError(
            "use_plan_persistence_invalid",
            field="phases.first.persistence_expected",
        )
    reopen_persistence = by_phase["reopen"].persistence_expected
    if persistence_expectation != reopen_persistence:
        raise GeneratedAppOpenError(
            "use_plan_persistence_invalid",
            field="phases.reopen.persistence_expected",
        )
    continuation = None
    if 'record_continuation' in mapping:
        from .record_continuation import validate
        try:
            continuation = validate(mapping['record_continuation'], phases=mapping['phases'],
                                    persistence=persistence_expectation)
            expected_profile = ('static-records-web-v1' if continuation['mode'] == 'retired_static_record_snapshot'
                                else 'python-handler-web-v2')
            if scan.runtime_profile != expected_profile:
                raise ValueError('native_record_continuation_profile_required')
        except ValueError as exc:
            raise GeneratedAppOpenError(str(exc), field='record_continuation') from exc
    return GeneratedAppUsePlan(
        path=canonical,
        transport_sha256=transport,
        plan_sha256=embedded,
        artifact_sha256=str(mapping["artifact_sha256"]),
        scan_sha256=str(mapping["scan_sha256"]),
        app_id=str(mapping["app_id"]),
        app_identity_sha256=str(mapping["app_identity_sha256"]),
        runtime_build_sha256=str(mapping["runtime_build_sha256"]),
        acceptance_sha256=str(mapping["acceptance_sha256"]),
        persistence_expectation=str(persistence_expectation),
        issued_at_ms=issued,
        expires_at_ms=expires,
        authority="atlas_controller",
        consumer_trace=consumer_trace,
        record_continuation=continuation,
        first=by_phase["first"],
        reopen=by_phase["reopen"],
    )


def _parse_use_phase_plan(
    value: object,
    *,
    scan: GeneratedAppPrelaunchScan,
    field: str,
) -> GeneratedAppUsePhasePlan:
    mapping = _exact_mapping(value, _USE_PHASE_PLAN_FIELDS, field)
    if mapping.get("schema_version") != 1:
        raise GeneratedAppOpenError("use_phase_schema_invalid", field=field)
    phase = str(mapping.get("phase") or "")
    if phase not in _USE_PHASES:
        raise GeneratedAppOpenError("use_phase_invalid", field=f"{field}.phase")
    scenario_id = _require_identifier(mapping.get("scenario_id"), f"{field}.scenario_id")
    if scenario_id not in scan.acceptance_scenario_ids:
        raise GeneratedAppOpenError(
            "use_plan_scenario_not_packaged",
            field=f"{field}.scenario_id",
        )
    scenario_sha256 = _require_digest(
        mapping.get("scenario_sha256"),
        f"{field}.scenario_sha256",
    )
    initial_data = mapping.get("initial_data")
    if not isinstance(initial_data, dict):
        raise GeneratedAppOpenError(
            "use_initial_data_invalid",
            field=f"{field}.initial_data",
        )
    try:
        initial_data_size = len(
            json.dumps(
                initial_data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        )
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise GeneratedAppOpenError(
            "use_initial_data_invalid",
            field=f"{field}.initial_data",
        ) from exc
    if initial_data_size > 48 * 1024:
        raise GeneratedAppOpenError(
            "use_initial_data_invalid",
            field=f"{field}.initial_data",
        )
    fixtures = _parse_use_fixtures(
        mapping.get("fixtures"),
        field=f"{field}.fixtures",
    )
    actions = _parse_use_steps(
        mapping.get("actions"),
        contracts=_USE_ACTION_CONTRACTS,
        field=f"{field}.actions",
    )
    observations = _parse_use_steps(
        mapping.get("observations"),
        contracts=_USE_OBSERVATION_CONTRACTS,
        field=f"{field}.observations",
    )
    if not actions or not observations:
        raise GeneratedAppOpenError("use_phase_steps_required", field=field)
    if {item.id for item in actions} & {item.id for item in observations}:
        raise GeneratedAppOpenError("use_step_id_duplicate", field=field)
    fixture_ids = {item.id for item in fixtures}
    if fixture_ids & ({item.id for item in actions} | {item.id for item in observations}):
        raise GeneratedAppOpenError("use_fixture_invalid", field=f"{field}.fixtures")
    referenced_fixture_ids = {
        str(referenced)
        for action in actions
        if (referenced := action.arguments.get("fixture_id")) is not None
    }
    if referenced_fixture_ids - fixture_ids:
        raise GeneratedAppOpenError(
            "use_fixture_missing",
            field=sorted(referenced_fixture_ids - fixture_ids)[0],
        )
    if fixture_ids - referenced_fixture_ids:
        raise GeneratedAppOpenError(
            "use_fixture_invalid",
            field=sorted(fixture_ids - referenced_fixture_ids)[0],
        )
    action_digest = _require_digest(
        mapping.get("action_contract_sha256"),
        f"{field}.action_contract_sha256",
    )
    observation_digest = _require_digest(
        mapping.get("observation_contract_sha256"),
        f"{field}.observation_contract_sha256",
    )
    if action_digest != _canonical_sha256([item.to_dict() for item in actions]):
        raise GeneratedAppOpenError(
            "use_action_contract_mismatch",
            field=f"{field}.action_contract_sha256",
        )
    if observation_digest != _canonical_sha256(
        [item.to_dict() for item in observations]
    ):
        raise GeneratedAppOpenError(
            "use_observation_contract_mismatch",
            field=f"{field}.observation_contract_sha256",
        )
    persistence = str(mapping.get("persistence_expected") or "")
    if persistence not in _PERSISTENCE_EXPECTATIONS:
        raise GeneratedAppOpenError(
            "use_plan_persistence_invalid",
            field=f"{field}.persistence_expected",
        )
    return GeneratedAppUsePhasePlan(
        phase=phase,
        scenario_id=scenario_id,
        scenario_sha256=scenario_sha256,
        initial_data=dict(initial_data),
        fixtures=fixtures,
        action_contract_sha256=action_digest,
        observation_contract_sha256=observation_digest,
        persistence_expected=persistence,
        actions=actions,
        observations=observations,
    )


def _parse_use_fixtures(
    value: object,
    *,
    field: str,
) -> tuple[GeneratedAppUseFixture, ...]:
    if not isinstance(value, list) or len(value) > MAX_USE_FIXTURES_PER_PHASE:
        raise GeneratedAppOpenError("use_fixture_invalid", field=field)
    result: list[GeneratedAppUseFixture] = []
    identifiers: set[str] = set()
    total_bytes = 0
    for index, raw in enumerate(value):
        item_field = f"{field}[{index}]"
        try:
            mapping = _exact_mapping(raw, _USE_FIXTURE_FIELDS, item_field)
        except GeneratedAppOpenError as exc:
            raise GeneratedAppOpenError("use_fixture_invalid", field=item_field) from exc
        fixture_id = mapping.get("id")
        digest = mapping.get("sha256")
        media_type = mapping.get("media_type")
        size_bytes = mapping.get("size_bytes")
        if (
            not isinstance(fixture_id, str)
            or not _IDENTIFIER.fullmatch(fixture_id)
            or fixture_id in identifiers
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or not isinstance(media_type, str)
            or len(media_type) > 160
            or not _MEDIA_TYPE.fullmatch(media_type)
            or type(size_bytes) is not int
            or not 0 <= size_bytes <= MAX_USE_FIXTURE_BYTES
        ):
            raise GeneratedAppOpenError("use_fixture_invalid", field=item_field)
        total_bytes += size_bytes
        if total_bytes > MAX_USE_FIXTURE_TOTAL_BYTES:
            raise GeneratedAppOpenError("use_fixture_invalid", field=field)
        identifiers.add(fixture_id)
        result.append(
            GeneratedAppUseFixture(
                id=fixture_id,
                sha256=digest,
                media_type=media_type,
                size_bytes=size_bytes,
            )
        )
    return tuple(result)


def _validate_lifecycle_fixture_paths(
    plan: GeneratedAppUsePlan,
    values: Mapping[str, Mapping[str, Path]] | None,
) -> dict[str, dict[str, Path]]:
    expected = {"first", "reopen"}
    if values is None:
        selected: Mapping[str, Mapping[str, Path]] = {}
    elif not isinstance(values, Mapping) or any(type(key) is not str for key in values):
        raise GeneratedAppOpenError("use_fixture_invalid", field="use_fixture")
    else:
        selected = values
    unexpected = sorted(set(selected) - expected)
    if unexpected:
        raise GeneratedAppOpenError("use_fixture_invalid", field=unexpected[0])
    result: dict[str, dict[str, Path]] = {}
    for phase_name in ("first", "reopen"):
        phase = plan.phase(phase_name)
        raw_mapping = selected.get(phase_name)
        if raw_mapping is None and phase.fixtures:
            raise GeneratedAppOpenError("use_fixture_missing", field=phase_name)
        validated = _validate_use_fixture_paths(phase.fixtures, raw_mapping)
        result[phase_name] = dict(validated)
    return result


def _parse_use_steps(
    value: object,
    *,
    contracts: Mapping[str, tuple[frozenset[str], frozenset[str]]],
    field: str,
) -> tuple[GeneratedAppUseStep, ...]:
    if not isinstance(value, list) or len(value) > 256:
        raise GeneratedAppOpenError("use_steps_invalid", field=field)
    result: list[GeneratedAppUseStep] = []
    for index, raw in enumerate(value):
        item_field = f"{field}[{index}]"
        mapping = _exact_mapping(raw, _USE_STEP_FIELDS, item_field)
        step_id = _require_identifier(mapping.get("id"), f"{item_field}.id")
        kind = str(mapping.get("kind") or "")
        if kind not in contracts:
            raise GeneratedAppOpenError("use_step_kind_unsupported", field=f"{item_field}.kind")
        arguments = mapping.get("arguments")
        if not isinstance(arguments, dict):
            raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{item_field}.arguments")
        allowed, required = contracts[kind]
        if set(arguments) - allowed or required - set(arguments):
            raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{item_field}.arguments")
        selector = arguments.get("selector")
        if selector is not None and (
            not isinstance(selector, str) or not _STABLE_SELECTOR.fullmatch(selector)
        ):
            raise GeneratedAppOpenError("use_step_selector_invalid", field=f"{item_field}.arguments.selector")
        _validate_use_step_arguments(kind, arguments, field=f"{item_field}.arguments")
        try:
            normalized_arguments = json.loads(
                json.dumps(arguments, sort_keys=True, separators=(",", ":"))
            )
        except (TypeError, ValueError) as exc:
            raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{item_field}.arguments") from exc
        result.append(GeneratedAppUseStep(step_id, kind, normalized_arguments))
    if len({item.id for item in result}) != len(result):
        raise GeneratedAppOpenError("use_step_id_duplicate", field=field)
    return tuple(result)


def _validate_use_step_arguments(
    kind: str,
    arguments: Mapping[str, object],
    *,
    field: str,
) -> None:
    if kind == 'assert_layout':
        from localmaxxing_lmxapp.layout_contract import validate_layout_expected
        try:
            validate_layout_expected(arguments.get('expected'))
        except ValueError as exc:
            raise GeneratedAppOpenError('use_step_arguments_invalid', field=field) from exc
    if kind == 'assert_download':
        from localmaxxing_lmxapp.export_contract import validate_download_expected
        try:
            validate_download_expected(arguments.get('expected'))
        except ValueError as exc:
            raise GeneratedAppOpenError('use_step_arguments_invalid', field=field) from exc
    if kind == 'assert_clipboard':
        expected = arguments.get('expected')
        if not isinstance(expected, str) or '\x00' in expected or len(expected.encode()) > 16384:
            raise GeneratedAppOpenError('use_step_arguments_invalid', field=field)
    key = arguments.get("key")
    if key is not None and (
        not isinstance(key, str) or not key or len(key) > 64 or "\x00" in key
    ):
        raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{field}.key")
    for identifier_field in ("fixture_id", "attribute"):
        value = arguments.get(identifier_field)
        if value is not None:
            _require_identifier(value, f"{field}.{identifier_field}")
    for dimension in ("width", "height"):
        value = arguments.get(dimension)
        if value is not None and (
            type(value) is not int or not 1 <= int(value) <= 16_384
        ):
            raise GeneratedAppOpenError(
                "use_step_arguments_invalid",
                field=f"{field}.{dimension}",
            )
    if kind == "set_checked" and type(arguments.get("checked")) is not bool:
        raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{field}.checked")
    if kind in {
        "assert_visible",
        "assert_checked",
        "assert_no_external_network",
        "assert_no_orphan_helper",
    } and type(
        arguments.get("expected")
    ) is not bool:
        raise GeneratedAppOpenError("use_step_arguments_invalid", field=f"{field}.expected")
    if kind == "assert_numeric":
        expected = arguments.get("expected")
        tolerance = arguments.get("tolerance")
        if (
            isinstance(expected, bool)
            or not isinstance(expected, (int, float))
            or isinstance(tolerance, bool)
            or not isinstance(tolerance, (int, float))
            or tolerance < 0
        ):
            raise GeneratedAppOpenError("use_step_arguments_invalid", field=field)
        if "rounding" in arguments:
            _require_identifier(arguments["rounding"], f"{field}.rounding")


def read_generated_app_launch_proof(
    proof_path: Path,
    *,
    expected_sha256: str,
    expected_identity: Mapping[str, object] | None = None,
) -> GeneratedAppLaunchProof:
    """Read one exclusive native-host ready proof and fail closed on drift."""

    proof = Path(proof_path)
    if not proof.is_absolute() or proof.name != f"{expected_sha256}.json":
        raise GeneratedAppOpenError("launch_proof_path_invalid", field="launch_proof")
    try:
        metadata = proof.lstat()
        canonical = proof.resolve(strict=True)
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise GeneratedAppOpenError("launch_proof_regular_file_required", field="launch_proof")
        if metadata.st_size < 2 or metadata.st_size > 1024 * 1024:
            raise GeneratedAppOpenError("launch_proof_size_invalid", field="launch_proof")
        value = json.loads(canonical.read_text(encoding="utf-8"))
    except GeneratedAppOpenError:
        raise
    except (OSError, RuntimeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GeneratedAppOpenError("launch_proof_unavailable", field="launch_proof") from exc
    if not isinstance(value, dict) or set(value) != _LAUNCH_PROOF_FIELDS:
        raise GeneratedAppOpenError("launch_proof_fields_invalid", field="launch_proof")
    strings = (
        "app_id",
        "name",
        "version",
        "runtime_kind",
        "entry_resource_path",
        "resource_transport",
        "navigation_policy",
        "network_policy",
        "ready_at",
    )
    valid = bool(
        value.get("schema_version") == 1
        and value.get("kind") == "localmaxxing_generated_app_launch"
        and value.get("outcome") == "ready"
        and value.get("artifact_sha256") == expected_sha256
        and value.get("resource_namespace") == expected_sha256
        and all(isinstance(value.get(field), str) and value.get(field) for field in strings)
        and type(value.get("cache_reused")) is bool
        and value.get("studio_started") is False
        and value.get("studio_window_visible") is False
        and type(value.get("generated_window_count")) is int
        and int(value["generated_window_count"]) > 0
        and value.get("generated_child_count") == 0
        and type(value.get("host_pid")) is int
        and int(value["host_pid"]) > 1
    )
    if not valid:
        raise GeneratedAppOpenError("launch_proof_not_ready", field="launch_proof")
    for field, expected in dict(expected_identity or {}).items():
        if field not in _LAUNCH_PROOF_FIELDS or value.get(field) != expected:
            raise GeneratedAppOpenError("launch_proof_identity_mismatch", field=str(field))
    return GeneratedAppLaunchProof(
        canonical,
        expected_sha256,
        str(value["app_id"]),
        str(value["name"]),
        str(value["version"]),
        str(value["runtime_kind"]),
        str(value["entry_resource_path"]),
        str(value["resource_transport"]),
        str(value["navigation_policy"]),
        str(value["network_policy"]),
        bool(value["cache_reused"]),
        int(value["generated_window_count"]),
        int(value["host_pid"]),
        str(value["ready_at"]),
    )


def wait_for_generated_app_launch_proof(
    proof_path: Path,
    *,
    expected_sha256: str,
    expected_identity: Mapping[str, object] | None = None,
    timeout_seconds: float = LAUNCH_PROOF_TIMEOUT_SECONDS,
    poll_seconds: float = 0.05,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> GeneratedAppLaunchProof:
    """Wait a bounded time for Runtime's exclusive ready receipt."""

    if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
        raise GeneratedAppOpenError("launch_proof_timeout_invalid", field="timeout")
    deadline = clock() + float(timeout_seconds)
    while clock() < deadline:
        if Path(proof_path).exists() or Path(proof_path).is_symlink():
            return read_generated_app_launch_proof(
                proof_path,
                expected_sha256=expected_sha256,
                expected_identity=expected_identity,
            )
        sleep(max(0.001, min(float(poll_seconds), deadline - clock())))
    raise GeneratedAppOpenError("launch_proof_timeout", field="launch_proof")


def read_generated_app_runtime_use_proof(
    proof_path: Path,
    *,
    plan: GeneratedAppUsePlan,
    scan: GeneratedAppPrelaunchScan,
    phase: str,
) -> GeneratedAppRuntimeUseProof:
    """Validate one Runtime-authored phase proof against controller intent."""

    if not isinstance(plan, GeneratedAppUsePlan):
        raise GeneratedAppOpenError("use_plan_required", field="use_plan")
    if not isinstance(scan, GeneratedAppPrelaunchScan):
        raise GeneratedAppOpenError("prelaunch_scan_required", field="artifact")
    phase_plan = plan.phase(phase)
    expected_name = f"{scan.artifact_sha256}.{phase}.json"
    selected = Path(proof_path).expanduser()
    if not selected.is_absolute() or selected.name != expected_name:
        raise GeneratedAppOpenError("use_proof_path_invalid", field="use_proof")
    canonical, data = _read_regular_file(
        selected,
        maximum_bytes=MAX_USE_PROOF_BYTES,
        unavailable_reason="use_proof_unavailable",
        invalid_reason="use_proof_file_invalid",
        field="use_proof",
    )
    value = _strict_json(data, reason="use_proof_json_invalid", field="use_proof")
    if isinstance(value, Mapping) and value.get("kind") == "localmaxxing_runtime_use_failure":
        failure = _exact_mapping(value, _RUNTIME_USE_FAILURE_FIELDS, "use_proof")
        expected_failure = {
            "schema_version": 1,
            "kind": "localmaxxing_runtime_use_failure",
            "outcome": "failed",
            "phase": phase,
            "plan_transport_sha256": plan.transport_sha256,
            "artifact_sha256": scan.artifact_sha256,
            "document_path_sha256": scan.document_path_sha256,
        }
        for field, expected_value in expected_failure.items():
            if failure.get(field) != expected_value:
                raise GeneratedAppOpenError("use_proof_binding_mismatch", field=field)
        if (
            failure.get("controller_owned") is not True
            or failure.get("synthetic") is not False
            or failure.get("test_only") is not False
        ):
            raise GeneratedAppOpenError(
                "use_proof_authority_invalid",
                field="use_proof",
            )
        _positive_int(failure.get("host_pid"), "host_pid")
        failed_at_ms = _nonnegative_int(failure.get("failed_at_ms"), "failed_at_ms")
        if failed_at_ms < plan.issued_at_ms or failed_at_ms > plan.expires_at_ms:
            raise GeneratedAppOpenError(
                "use_proof_timestamps_invalid",
                field="failed_at_ms",
            )
        failure_reason = failure.get("failure_reason")
        if not isinstance(failure_reason, str) or len(failure_reason) > 128:
            raise GeneratedAppOpenError(
                "use_proof_failure_reason_invalid",
                field="failure_reason",
            )
        routed_failure_reason = _RUNTIME_USE_PUBLIC_FAILURE_ROUTES.get(
            failure_reason,
            failure_reason,
        )
        if routed_failure_reason in _RUNTIME_USE_FAILURE_REASONS or re.fullmatch(
            r"(?:native_python|python)_[a-z0-9_]{1,111}",
            routed_failure_reason,
        ):
            error = GeneratedAppOpenError(routed_failure_reason, field=phase)
        else:
            error = GeneratedAppOpenError("runtime_use_phase_failed", field=phase)
        error.runtime_failure_reason = failure_reason
        error.native_failure = dict(failure)
        diagnostic_path = canonical.with_suffix('.diagnostic.json')
        if diagnostic_path.exists() or diagnostic_path.is_symlink():
            try:
                _, diagnostic_bytes = _read_regular_file(diagnostic_path, maximum_bytes=4096,
                    unavailable_reason='native_diagnostic_unavailable', invalid_reason='native_diagnostic_invalid', field='diagnostic')
                diagnostic = _strict_json(diagnostic_bytes, reason='native_diagnostic_invalid', field='diagnostic')
                fields = {'version', 'failure_receipt_sha256', 'stage', 'error_domain', 'error_code', 'underlying'}
                if (not isinstance(diagnostic, dict) or set(diagnostic) != fields
                        or type(diagnostic['version']) is not int or diagnostic['version'] != 1
                        or diagnostic['failure_receipt_sha256'] != hashlib.sha256(data).hexdigest()
                        or not isinstance(diagnostic['stage'], str)
                        or diagnostic['stage'] not in {'document_staging', 'activation_preparation', 'plan_loading',
                            'controller_installation', 'navigation', 'scenario_execution', 'unknown'}
                        or not diagnostic_domain_accepted(diagnostic.get('error_domain'))
                        or type(diagnostic['error_code']) is not int
                        or not isinstance(diagnostic['underlying'], list) or len(diagnostic['underlying']) > 2
                        or any(not isinstance(row, dict) or set(row) != {'domain', 'code'}
                            or not diagnostic_domain_accepted(row.get('domain'))
                            or type(row['code']) is not int for row in diagnostic['underlying'])):
                    raise GeneratedAppOpenError('native_diagnostic_binding_invalid')
                error.native_diagnostic = diagnostic
            except (ValueError, OSError) as diagnostic_error:
                # A diagnostic cannot erase the validated primary failure or
                # authorize recovery when its binding is invalid.
                error.native_diagnostic_error = getattr(diagnostic_error, 'reason', 'native_diagnostic_invalid')
        raise error
    optional = {'control_diagnostics', 'layout_diagnostics', 'consumer_execution'}.intersection(value) if isinstance(value, dict) else set()
    mapping = _exact_mapping(value, _RUNTIME_USE_PROOF_FIELDS | optional, "use_proof")
    consumer_execution = None
    if mapping.get('consumer_execution') is not None:
        from .consumer_trace import validate_observations
        try:
            raw = mapping['consumer_execution']
            if not isinstance(raw, str) or len(raw.encode()) > 4096:
                raise ValueError('consumer_trace_observation_invalid')
            consumer_execution = validate_observations(json.loads(raw), plan.consumer_trace)
        except (ValueError, TypeError) as exc:
            raise GeneratedAppOpenError('consumer_trace_observation_invalid', field='consumer_execution') from exc
    expected = {
        "schema_version": 1,
        "kind": "localmaxxing_runtime_use_phase",
        "phase": phase,
        "plan_sha256": plan.plan_sha256,
        "artifact_sha256": scan.artifact_sha256,
        "scan_sha256": scan.security_scan_sha256,
        "document_path_sha256": scan.document_path_sha256,
        "app_id": scan.app_id,
        "app_identity_sha256": plan.app_identity_sha256,
        "runtime_build_sha256": plan.runtime_build_sha256,
        "acceptance_sha256": plan.acceptance_sha256,
        "scenario_id": phase_plan.scenario_id,
        "scenario_sha256": phase_plan.scenario_sha256,
        "action_contract_sha256": phase_plan.action_contract_sha256,
        "observation_contract_sha256": phase_plan.observation_contract_sha256,
        "persistence_expected": phase_plan.persistence_expected,
    }
    for field, expected_value in expected.items():
        if mapping.get(field) != expected_value:
            raise GeneratedAppOpenError("use_proof_binding_mismatch", field=field)
    if (
        mapping.get("controller_owned") is not True
        or mapping.get("synthetic") is not False
        or mapping.get("test_only") is not False
    ):
        raise GeneratedAppOpenError("use_proof_authority_invalid", field="use_proof")
    process_id = _opaque_identifier(mapping.get("process_id"), "process_id")
    session_id = _opaque_identifier(mapping.get("session_id"), "session_id")
    host_pid = _positive_int(mapping.get("host_pid"), "host_pid")
    opened = _nonnegative_int(mapping.get("opened_at_ms"), "opened_at_ms")
    used = _nonnegative_int(mapping.get("used_at_ms"), "used_at_ms")
    closed = _nonnegative_int(mapping.get("closed_at_ms"), "closed_at_ms")
    outcome = mapping.get("outcome")
    failure_reason = mapping.get("failure_reason")
    if not isinstance(failure_reason, str) or len(failure_reason) > 128:
        raise GeneratedAppOpenError("use_proof_failure_reason_invalid", field="failure_reason")
    if outcome != "passed" or failure_reason:
        from .presentation_diagnostics import extract
        diagnostics = extract(mapping)
        failure_field = _runtime_use_failure_field(
            mapping,
            phase_plan=phase_plan,
            phase=phase,
        )
        routed_failure_reason = _RUNTIME_USE_PUBLIC_FAILURE_ROUTES.get(
            failure_reason,
            failure_reason,
        )
        if routed_failure_reason in _RUNTIME_USE_FAILURE_REASONS or re.fullmatch(
            r"(?:native_python|python)_[a-z0-9_]{1,111}",
            routed_failure_reason,
        ):
            error = GeneratedAppOpenError(
                routed_failure_reason,
                field=failure_field,
            )
        else:
            error = GeneratedAppOpenError("runtime_use_phase_failed", field=failure_field)
        error.presentation_diagnostics = diagnostics
        error.runtime_failure_reason = failure_reason
        error.native_failure = {'host_pid': host_pid, 'phase': phase,
            'plan_transport_sha256': plan.transport_sha256,
            'artifact_sha256': plan.artifact_sha256,
            'document_path_sha256': scan.document_path_sha256}
        raise error
    if not opened <= used <= closed or opened < plan.issued_at_ms or closed > plan.expires_at_ms:
        raise GeneratedAppOpenError("use_proof_timestamps_invalid", field="use_proof")
    persistence_observed = mapping.get("persistence_observed")
    if persistence_observed != phase_plan.persistence_expected:
        raise GeneratedAppOpenError(
            "persistence_assertion_failed",
            field="persistence_observed",
        )
    persistence_before_actions_sha256 = _require_digest(
        mapping.get("persistence_before_actions_sha256"),
        "persistence_before_actions_sha256",
    )
    persistence_after_actions_sha256 = _require_digest(
        mapping.get("persistence_after_actions_sha256"),
        "persistence_after_actions_sha256",
    )
    persistence_challenge_sha256 = _require_digest(
        mapping.get("persistence_challenge_sha256"),
        "persistence_challenge_sha256",
    )
    expected_challenge_sha256 = hashlib.sha256(
        plan.plan_sha256.encode("utf-8")
    ).hexdigest()
    if persistence_challenge_sha256 != expected_challenge_sha256:
        raise GeneratedAppOpenError(
            "persistence_assertion_failed",
            field="persistence_challenge_sha256",
        )
    persistence_challenge_observed = mapping.get(
        "persistence_challenge_observed"
    )
    expected_challenge_observed = (
        plan.persistence_expectation != "not_applicable"
        if phase == "first"
        else plan.persistence_expectation == "preserve"
    )
    if (
        type(persistence_challenge_observed) is not bool
        or persistence_challenge_observed is not expected_challenge_observed
    ):
        raise GeneratedAppOpenError(
            "persistence_assertion_failed",
            field="persistence_challenge_observed",
        )
    if mapping.get("network_violation_count") != 0:
        raise GeneratedAppOpenError("unexpected_network_request", field="network")
    if mapping.get("studio_started") is not False or mapping.get("studio_window_visible") is not False:
        raise GeneratedAppOpenError("runtime_studio_isolation_failed", field="studio")
    if mapping.get("generated_window_count") != 1 or mapping.get("generated_child_count") != 0:
        raise GeneratedAppOpenError("runtime_window_isolation_failed", field="window")
    actions = _parse_runtime_actions(
        mapping.get("actions"),
        phase_plan=phase_plan,
        consumer_trace=plan.consumer_trace,
    )
    if any(not opened <= item.completed_at_ms <= used for item in actions):
        raise GeneratedAppOpenError("use_action_timestamps_invalid", field="actions")
    observations = _parse_runtime_observations(
        mapping.get("observations"),
        phase_plan=phase_plan,
    )
    if any(not opened <= item.observed_at_ms <= closed for item in observations):
        raise GeneratedAppOpenError(
            "use_observation_timestamps_invalid",
            field="observations",
        )
    from .presentation_diagnostics import extract
    return GeneratedAppRuntimeUseProof(
        path=canonical,
        sha256=hashlib.sha256(data).hexdigest(),
        phase=phase,
        plan_sha256=plan.plan_sha256,
        artifact_sha256=scan.artifact_sha256,
        scan_sha256=scan.security_scan_sha256,
        document_path_sha256=scan.document_path_sha256,
        app_id=scan.app_id,
        app_identity_sha256=plan.app_identity_sha256,
        runtime_build_sha256=plan.runtime_build_sha256,
        acceptance_sha256=plan.acceptance_sha256,
        scenario_id=phase_plan.scenario_id,
        scenario_sha256=phase_plan.scenario_sha256,
        action_contract_sha256=phase_plan.action_contract_sha256,
        observation_contract_sha256=phase_plan.observation_contract_sha256,
        persistence_expected=phase_plan.persistence_expected,
        persistence_observed=str(persistence_observed),
        persistence_before_actions_sha256=persistence_before_actions_sha256,
        persistence_after_actions_sha256=persistence_after_actions_sha256,
        persistence_challenge_sha256=persistence_challenge_sha256,
        persistence_challenge_observed=persistence_challenge_observed,
        process_id=process_id,
        host_pid=host_pid,
        session_id=session_id,
        actions=actions,
        observations=observations,
        opened_at_ms=opened,
        used_at_ms=used,
        closed_at_ms=closed,
        presentation_diagnostics=extract(mapping),
        consumer_execution=consumer_execution,
    )


def _runtime_use_failure_field(
    mapping: Mapping[str, object],
    *,
    phase_plan: GeneratedAppUsePhasePlan,
    phase: str,
) -> str:
    """Identify the first uncompleted controller step without disclosing DOM.

    Runtime failure receipts contain only bounded step IDs and kinds.  The
    controller can therefore name the next missing action/observation in a
    recovery packet while withholding selectors, values, source, and paths.
    """

    raw_actions = mapping.get("actions")
    action_count = len(raw_actions) if isinstance(raw_actions, list) else 0
    if action_count < len(phase_plan.actions):
        return f"{phase}:{phase_plan.actions[action_count].id}"
    raw_observations = mapping.get("observations")
    if isinstance(raw_observations, list):
        for index, raw in enumerate(raw_observations):
            if index >= len(phase_plan.observations) or not isinstance(raw, Mapping):
                break
            contract = phase_plan.observations[index]
            if (
                raw.get("observation_id") != contract.id
                or raw.get("kind") != contract.kind
            ):
                break
            # Runtime includes the observation that failed in its bounded
            # phase receipt.  Report that contracted step, rather than
            # treating it as completed and incorrectly naming the next one.
            if raw.get("matched") is False:
                return f"{phase}:{contract.id}"
    observation_count = (
        len(raw_observations) if isinstance(raw_observations, list) else 0
    )
    if observation_count < len(phase_plan.observations):
        return f"{phase}:{phase_plan.observations[observation_count].id}"
    return phase


def _parse_runtime_actions(
    value: object,
    *,
    phase_plan: GeneratedAppUsePhasePlan,
    consumer_trace: tuple[dict, ...] = (),
) -> tuple[GeneratedAppRuntimeAction, ...]:
    if not isinstance(value, list) or len(value) != len(phase_plan.actions):
        raise GeneratedAppOpenError("use_action_coverage_mismatch", field="actions")
    result: list[GeneratedAppRuntimeAction] = []
    for index, (raw, expected) in enumerate(zip(value, phase_plan.actions, strict=True)):
        field = f"actions[{index}]"
        optional = {'record_transition'} if isinstance(raw, dict) and 'record_transition' in raw else set()
        item = _exact_mapping(raw, _RUNTIME_ACTION_FIELDS | optional, field)
        if item.get("action_id") != expected.id or item.get("kind") != expected.kind:
            raise GeneratedAppOpenError("use_action_binding_mismatch", field=field)
        result.append(
            GeneratedAppRuntimeAction(
                action_id=expected.id,
                kind=expected.kind,
                completed_at_ms=_nonnegative_int(
                    item.get("completed_at_ms"),
                    f"{field}.completed_at_ms",
                ),
                record_transition=_parse_record_transition(item['record_transition'], consumer_trace=consumer_trace,
                    field=field + '.record_transition') if optional else None,
            )
        )
    return tuple(result)


def _parse_record_transition(value: object, *, consumer_trace: tuple[dict, ...], field: str) -> dict[str, object]:
    fields = frozenset({'version', 'before_revision', 'after_revision',
                       'before_snapshot_sha256', 'after_snapshot_sha256'})
    optional = {'consumer_execution'} if isinstance(value, dict) and 'consumer_execution' in value else set()
    row = _exact_mapping(value, fields | optional, field)
    if type(row.get('version')) is not int or row['version'] != 1:
        raise GeneratedAppOpenError('record_transition_version_invalid', field=field)
    before = _nonnegative_int(row['before_revision'], field + '.before_revision')
    after = _nonnegative_int(row['after_revision'], field + '.after_revision')
    before_hash = _require_digest(row['before_snapshot_sha256'], field + '.before_snapshot_sha256')
    after_hash = _require_digest(row['after_snapshot_sha256'], field + '.after_snapshot_sha256')
    if after < before or (after == before) != (after_hash == before_hash):
        raise GeneratedAppOpenError('record_transition_revision_invalid', field=field)
    if optional:
        from .consumer_trace import validate_observations
        try:
            trace = row['consumer_execution']
            if not isinstance(trace, str) or len(trace.encode()) > 4096:
                raise ValueError('record_transition_consumer_invalid')
            validate_observations(json.loads(trace), consumer_trace)
        except (ValueError, TypeError) as exc:
            raise GeneratedAppOpenError('record_transition_consumer_invalid', field=field) from exc
    return dict(row)


def _parse_runtime_observations(
    value: object,
    *,
    phase_plan: GeneratedAppUsePhasePlan,
) -> tuple[GeneratedAppRuntimeObservation, ...]:
    if not isinstance(value, list) or len(value) != len(phase_plan.observations):
        raise GeneratedAppOpenError("use_observation_coverage_mismatch", field="observations")
    result: list[GeneratedAppRuntimeObservation] = []
    for index, (raw, contract) in enumerate(
        zip(value, phase_plan.observations, strict=True)
    ):
        field = f"observations[{index}]"
        item = _exact_mapping(raw, _RUNTIME_OBSERVATION_FIELDS, field)
        observation_id = _require_identifier(item.get("observation_id"), f"{field}.observation_id")
        if observation_id != contract.id or item.get("kind") != contract.kind:
            raise GeneratedAppOpenError("use_observation_binding_mismatch", field=field)
        actual = _require_digest(
            item.get("actual_sha256"),
            f"{field}.actual_sha256",
            empty_allowed=True,
        )
        if item.get("matched") is not True:
            raise GeneratedAppOpenError("wrong_observation", field=observation_id)
        result.append(
            GeneratedAppRuntimeObservation(
                observation_id,
                contract.kind,
                actual,
                True,
                _nonnegative_int(item.get("observed_at_ms"), f"{field}.observed_at_ms"),
            )
        )
    return tuple(result)


def wait_for_generated_app_runtime_use_proof(
    proof_path: Path,
    *,
    plan: GeneratedAppUsePlan,
    scan: GeneratedAppPrelaunchScan,
    phase: str,
    timeout_seconds: float = USE_PROOF_TIMEOUT_SECONDS,
    poll_seconds: float = 0.05,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> GeneratedAppRuntimeUseProof:
    timeout = _positive_timeout(timeout_seconds, "use_proof_timeout_invalid")
    deadline = clock() + timeout
    while clock() < deadline:
        if Path(proof_path).exists() or Path(proof_path).is_symlink():
            return read_generated_app_runtime_use_proof(
                proof_path,
                plan=plan,
                scan=scan,
                phase=phase,
            )
        sleep(max(0.001, min(float(poll_seconds), deadline - clock())))
    raise GeneratedAppOpenError("runtime_use_proof_timeout", field=phase)


def wait_for_generated_app_process_exit(
    host_pid: int,
    *,
    timeout_seconds: float = PROCESS_EXIT_TIMEOUT_SECONDS,
    poll_seconds: float = 0.05,
    process_is_live: Callable[[int], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Require controller observation that a Runtime phase process is gone."""

    pid = _positive_int(host_pid, "host_pid")
    timeout = _positive_timeout(timeout_seconds, "process_exit_timeout_invalid")
    probe = _process_is_live if process_is_live is None else process_is_live
    deadline = clock() + timeout
    while clock() < deadline:
        try:
            live = probe(pid)
        except Exception as exc:
            raise GeneratedAppOpenError(
                "runtime_process_liveness_unavailable",
                field="host_pid",
            ) from exc
        if type(live) is not bool:
            raise GeneratedAppOpenError(
                "runtime_process_liveness_invalid",
                field="host_pid",
            )
        if not live:
            return
        sleep(max(0.001, min(float(poll_seconds), deadline - clock())))
    raise GeneratedAppOpenError("runtime_process_close_timeout", field="host_pid")


def _wait_phase_with_retirement(waiter, path, *, process_exit_timeout_seconds,
                                process_is_live, **arguments):
    """Keep the validated failure and exact process settlement independently.

    Only observe a PID from a receipt validated against this plan/document.
    Never signal a process; a reused or still-live PID remains unresolved.
    """
    try:
        return waiter(path, **arguments)
    except GeneratedAppOpenError as exc:
        failure = getattr(exc, 'native_failure', None)
        if failure:
            retirement = {'host_pid': failure['host_pid'], 'phase': failure['phase'],
                          'plan_transport_sha256': failure['plan_transport_sha256'],
                          'artifact_sha256': failure['artifact_sha256'],
                          'document_path_sha256': failure['document_path_sha256'],
                          'state': 'unsettled'}
            try:
                wait_for_generated_app_process_exit(failure['host_pid'],
                    timeout_seconds=process_exit_timeout_seconds, process_is_live=process_is_live,
                    clock=arguments['clock'], sleep=arguments['sleep'])
                retirement['state'] = 'retired'
            except GeneratedAppOpenError as cleanup:
                retirement['reason'] = cleanup.reason
            exc.native_retirement = retirement
        raise


def prove_generated_app_reopen_use(
    artifact_path: Path,
    *,
    expected_sha256: str,
    use_plan_path: Path,
    expected_use_plan_sha256: str,
    proof_root: Path,
    expected_acceptance_sha256: str,
    expected_runtime_build_sha256: str | None = None,
    use_fixture_paths_by_phase: Mapping[str, Mapping[str, Path]] | None = None,
    host_app: Path | None = None,
    system_name: str | None = None,
    environment: Mapping[str, str] | None = None,
    runner: Runner = subprocess.run,
    use_timeout_seconds: float = USE_PROOF_TIMEOUT_SECONDS,
    process_exit_timeout_seconds: float = PROCESS_EXIT_TIMEOUT_SECONDS,
    process_is_live: Callable[[int], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    now_ms: int | None = None,
    opener: Callable[..., GeneratedAppOpenResult] | None = None,
    proof_waiter: Callable[..., GeneratedAppRuntimeUseProof] = wait_for_generated_app_runtime_use_proof,
    before_reopen: Callable[[GeneratedAppRuntimeUseProof], None] | None = None,
    before_phase_launch: Callable[[str], None] | None = None,
    python_qualification_proof: bool = False,
    allow_development_preview: bool = False,
    storage_root: Path | None = None,
) -> GeneratedAppUseLifecycleResult:
    """Open, use, close, reopen, and reuse one exact native application."""

    selected_opener = open_generated_app if opener is None else opener
    storage_arguments = {"storage_root": storage_root} if storage_root is not None else {}
    preflight = prepare_generated_app_use_preflight(
        Path(artifact_path).expanduser().resolve(strict=False),
        expected_sha256=expected_sha256,
        host_app=host_app,
        system_name=system_name,
        environment=environment,
        allow_development_preview=allow_development_preview,
    )
    scan = preflight.scan
    if type(python_qualification_proof) is not bool or (
        python_qualification_proof
        and scan.runtime_profile != "python-handler-web-v2"
    ):
        raise GeneratedAppOpenError(
            "python_qualification_profile_invalid",
            field="runtime_profile",
        )
    if (
        expected_runtime_build_sha256 is not None
        and expected_runtime_build_sha256 != preflight.runtime_build_sha256
    ):
        raise GeneratedAppOpenError(
            "runtime_build_digest_mismatch",
            field="runtime_build_sha256",
        )
    first_path = _validate_resumable_output_path(
        Path(proof_root) / f"{scan.artifact_sha256}.first.json",
        expected_name=f"{scan.artifact_sha256}.first.json", field="use_proof")
    reopen_path = _validate_resumable_output_path(
        Path(proof_root) / f"{scan.artifact_sha256}.reopen.json",
        expected_name=f"{scan.artifact_sha256}.reopen.json", field="use_proof")
    plan = read_generated_app_use_plan(
        use_plan_path,
        expected_transport_sha256=expected_use_plan_sha256,
        scan=scan,
        expected_acceptance_sha256=expected_acceptance_sha256,
        expected_runtime_build_sha256=preflight.runtime_build_sha256,
        now_ms=now_ms,
        _settle_existing_proofs=first_path.is_file() and reopen_path.is_file(),
    )
    fixture_paths = _validate_lifecycle_fixture_paths(
        plan,
        use_fixture_paths_by_phase,
    )
    if before_reopen is not None and not callable(before_reopen):
        raise GeneratedAppOpenError("runtime_reopen_callback_invalid")
    if before_phase_launch is not None and not callable(before_phase_launch):
        raise GeneratedAppOpenError("runtime_phase_launch_callback_invalid")
    first_path = _validate_resumable_output_path(
        Path(proof_root) / f"{scan.artifact_sha256}.first.json",
        expected_name=f"{scan.artifact_sha256}.first.json",
        field="use_proof",
    )
    reopen_path = _validate_resumable_output_path(
        Path(proof_root) / f"{scan.artifact_sha256}.reopen.json",
        expected_name=f"{scan.artifact_sha256}.reopen.json",
        field="use_proof",
    )
    if not first_path.exists():
        if (now_ms if now_ms is not None else int(time.time() * 1000)) > plan.expires_at_ms:
            raise GeneratedAppOpenError("use_plan_expired", field="expires_at_ms")
        if before_phase_launch is not None:
            before_phase_launch('first')
        selected_opener(
            scan.canonical_artifact_path,
            **storage_arguments,
            expected_sha256=scan.artifact_sha256,
            host_app=preflight.host_app_path,
            new_instance=True,
            use_plan_path=plan.path,
            expected_use_plan_sha256=plan.transport_sha256,
            use_phase="first",
            use_proof_path=first_path,
            use_fixture_paths=fixture_paths["first"],
            close_after_use=True,
            python_qualification_proof=python_qualification_proof,
            system_name=system_name,
            environment=environment,
            runner=runner,
        )
    first = _wait_phase_with_retirement(
        proof_waiter,
        first_path,
        process_exit_timeout_seconds=process_exit_timeout_seconds,
        process_is_live=process_is_live,
        plan=plan,
        scan=scan,
        phase="first",
        timeout_seconds=use_timeout_seconds,
        clock=clock,
        sleep=sleep,
    )
    wait_for_generated_app_process_exit(
        first.host_pid,
        timeout_seconds=process_exit_timeout_seconds,
        process_is_live=process_is_live,
        clock=clock,
        sleep=sleep,
    )
    revalidate_generated_app_prelaunch_scan(scan)
    if before_reopen is not None:
        before_reopen(first)
    try:
        if not reopen_path.exists():
            if (now_ms if now_ms is not None else int(time.time() * 1000)) > plan.expires_at_ms:
                raise GeneratedAppOpenError("use_plan_expired", field="expires_at_ms")
            if before_phase_launch is not None:
                before_phase_launch('reopen')
            selected_opener(
                scan.canonical_artifact_path,
                **storage_arguments,
                expected_sha256=scan.artifact_sha256,
                host_app=preflight.host_app_path,
                new_instance=True,
                use_plan_path=plan.path,
                expected_use_plan_sha256=plan.transport_sha256,
                use_phase="reopen",
                use_proof_path=reopen_path,
                use_fixture_paths=fixture_paths["reopen"],
                close_after_use=True,
                python_qualification_proof=python_qualification_proof,
                system_name=system_name,
                environment=environment,
                runner=runner,
            )
        reopen = _wait_phase_with_retirement(
            proof_waiter,
            reopen_path,
            process_exit_timeout_seconds=process_exit_timeout_seconds,
            process_is_live=process_is_live,
            plan=plan,
            scan=scan,
            phase="reopen",
            timeout_seconds=use_timeout_seconds,
            clock=clock,
            sleep=sleep,
        )
    except GeneratedAppOpenError as exc:
        if exc.reason in {"artifact_digest_changed", "artifact_changed_after_scan"}:
            raise
        wrapped = GeneratedAppOpenError("second_open_failed", field=exc.reason)
        for field in ('native_failure', 'native_retirement', 'native_diagnostic', 'native_diagnostic_error'):
            if hasattr(exc, field):
                setattr(wrapped, field, getattr(exc, field))
        wrapped.runtime_failure_reason = getattr(exc, 'runtime_failure_reason', exc.reason)
        raise wrapped from exc
    if (
        reopen.host_pid == first.host_pid
        or reopen.process_id == first.process_id
        or reopen.session_id == first.session_id
    ):
        raise GeneratedAppOpenError("runtime_reopen_identity_reused", field="reopen")
    _validate_runtime_persistence_pair(plan, first=first, reopen=reopen)
    wait_for_generated_app_process_exit(
        reopen.host_pid,
        timeout_seconds=process_exit_timeout_seconds,
        process_is_live=process_is_live,
        clock=clock,
        sleep=sleep,
    )
    final_scan = scan_generated_app_before_open(
        scan.canonical_artifact_path,
        expected_sha256=scan.artifact_sha256,
        require_product_ready=not allow_development_preview,
    )
    if final_scan.security_scan_sha256 != scan.security_scan_sha256:
        raise GeneratedAppOpenError("artifact_scan_changed", field="artifact")
    return GeneratedAppUseLifecycleResult(
        canonical_artifact_path=scan.canonical_artifact_path,
        artifact_sha256=scan.artifact_sha256,
        scan_sha256=scan.security_scan_sha256,
        document_path_sha256=scan.document_path_sha256,
        app_id=scan.app_id,
        app_identity_sha256=plan.app_identity_sha256,
        runtime_build_sha256=plan.runtime_build_sha256,
        acceptance_sha256=plan.acceptance_sha256,
        plan_path=plan.path,
        plan_sha256=plan.plan_sha256,
        plan_transport_sha256=plan.transport_sha256,
        first=first,
        reopen=reopen,
    )


def _validate_runtime_persistence_pair(
    plan: GeneratedAppUsePlan,
    *,
    first: GeneratedAppRuntimeUseProof,
    reopen: GeneratedAppRuntimeUseProof,
) -> None:
    if first.persistence_challenge_sha256 != reopen.persistence_challenge_sha256:
        raise GeneratedAppOpenError(
            "persistence_assertion_failed", field="persistence_challenge_sha256"
        )
    expectation = plan.persistence_expectation
    if expectation == "preserve":
        if (
            not first.persistence_challenge_observed
            or not reopen.persistence_challenge_observed
            or first.persistence_after_actions_sha256
            != reopen.persistence_before_actions_sha256
        ):
            raise GeneratedAppOpenError(
                "persistence_assertion_failed", field="preserve"
            )
    elif expectation == "reset":
        if (
            not first.persistence_challenge_observed
            or reopen.persistence_challenge_observed
            or first.persistence_after_actions_sha256
            == reopen.persistence_before_actions_sha256
        ):
            raise GeneratedAppOpenError(
                "persistence_assertion_failed", field="reset"
            )
    elif expectation == "not_applicable":
        if first.persistence_challenge_observed or reopen.persistence_challenge_observed:
            raise GeneratedAppOpenError(
                "persistence_assertion_failed", field="not_applicable"
            )
    else:
        raise GeneratedAppOpenError(
            "persistence_assertion_failed", field="persistence_expectation"
        )


def _process_is_live(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if getattr(exc, "errno", None) == 3:
            return False
        return True
    return True


def open_generated_app(
    artifact_path: Path,
    *,
    expected_sha256: str | None = None,
    host_app: Path | None = None,
    new_instance: bool = False,
    launch_proof_path: Path | None = None,
    close_after_ready: bool = False,
    use_plan_path: Path | None = None,
    expected_use_plan_sha256: str | None = None,
    use_phase: str | None = None,
    use_proof_path: Path | None = None,
    use_fixture_paths: Mapping[str, Path] | None = None,
    close_after_use: bool = False,
    python_qualification_proof: bool = False,
    system_name: str | None = None,
    environment: Mapping[str, str] | None = None,
    runner: Runner = subprocess.run,
    storage_root: Path | None = None,
) -> GeneratedAppOpenResult:
    """Validate one artifact and ask macOS Launch Services to open it."""

    selected_system = system_name or platform.system()
    if selected_system != "Darwin":
        raise GeneratedAppOpenError("unsupported_platform", field="platform")
    prelaunch_scan = None
    outcome = None
    if _is_outcome_document(Path(artifact_path)):
        try:
            outcome = load_outcome_archive(Path(artifact_path))
        except OutcomeSecurityError as exc:
            raise GeneratedAppOpenError(exc.reason, field=exc.field) from exc
        canonical_artifact = Path(artifact_path).resolve(strict=True)
        artifact_sha256 = outcome.report.artifact_sha256
    else:
        prelaunch_scan = scan_generated_app_before_open(
            Path(artifact_path).expanduser().resolve(strict=False),
            expected_sha256=expected_sha256,
        )
        canonical_artifact = prelaunch_scan.canonical_artifact_path
        artifact_sha256 = prelaunch_scan.artifact_sha256
    if expected_sha256 is not None and artifact_sha256 != expected_sha256:
        raise GeneratedAppOpenError("artifact_digest_changed", field="artifact")
    if outcome is not None and (
        use_plan_path is not None
        or expected_use_plan_sha256 is not None
        or use_phase is not None
        or use_proof_path is not None
        or use_fixture_paths is not None
        or close_after_use
        or python_qualification_proof
    ):
        raise GeneratedAppOpenError(
            "generated_application_package_required",
            field="artifact",
        )
    selected_host = _select_macos_host_app(host_app, environment=environment)
    canonical_host, host_bundle_id, _ = _validate_macos_host_app(selected_host)
    proof = _validate_launch_proof_path(
        launch_proof_path,
        artifact_sha256=artifact_sha256,
    )
    if close_after_ready and proof is None:
        raise GeneratedAppOpenError(
            "launch_proof_required",
            field="close_after_ready",
        )
    use = _validate_use_launch_configuration(
        use_plan_path=use_plan_path,
        expected_plan_sha256=expected_use_plan_sha256,
        use_phase=use_phase,
        use_proof_path=use_proof_path,
        use_fixture_paths=use_fixture_paths,
        artifact_sha256=artifact_sha256,
        close_after_use=close_after_use,
    )
    if use is not None and (proof is not None or close_after_ready):
        raise GeneratedAppOpenError("use_launch_probe_conflict", field="use")
    if type(python_qualification_proof) is not bool or (
        python_qualification_proof
        and (
            use is None
            or not close_after_use
            or prelaunch_scan is None
            or prelaunch_scan.runtime_profile != "python-handler-web-v2"
        )
    ):
        raise GeneratedAppOpenError(
            "python_qualification_use_proof_required",
            field="python_qualification_proof",
        )
    selected_storage = storage_root or (os.environ if environment is None else environment).get("LOCALMAXXING_PROJECT_ROOT")
    if selected_storage is not None:
        from localmaxxing_shared.project_layout import ProjectLayout
        selected_storage = ProjectLayout.from_root(selected_storage).root
    launcher = _validate_launcher()
    command = _launch_services_command(
        launcher,
        canonical_host,
        canonical_artifact,
        new_instance=new_instance,
        launch_proof_path=proof,
        close_after_ready=close_after_ready,
        use_plan_path=None if use is None else use[0],
        use_plan_sha256="" if use is None else use[1],
        use_phase="" if use is None else use[2],
        use_proof_path=None if use is None else use[3],
        use_fixture_paths=() if use is None else use[4],
        close_after_use=close_after_use,
        python_qualification_proof=python_qualification_proof,
        storage_root=selected_storage,
    )
    if prelaunch_scan is not None:
        revalidate_generated_app_prelaunch_scan(prelaunch_scan)
    try:
        completed = runner(
            command,
            cwd=Path("/"),
            env=_launch_environment(environment),
            text=True,
            capture_output=True,
            check=False,
            timeout=LAUNCH_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise GeneratedAppOpenError(
            "launch_services_timeout",
            field="launcher",
        ) from exc
    except OSError as exc:
        raise GeneratedAppOpenError(
            "launch_services_unavailable",
            field="launcher",
        ) from exc
    if completed.returncode != 0:
        raise GeneratedAppOpenError(
            "launch_services_failed",
            field="launcher",
        )
    if outcome is not None:
        return GeneratedAppOpenResult(
            canonical_artifact_path=canonical_artifact,
            artifact_sha256=artifact_sha256,
            app_id=outcome.report.package_id,
            name=outcome.report.name,
            version=outcome.report.version,
            runtime_profile=outcome.report.presentation_profile,
            host_app_path=canonical_host,
            host_bundle_id=host_bundle_id,
            launcher_path=launcher,
            new_instance=new_instance,
            launch_proof_path=proof,
            close_after_ready=close_after_ready,
            use_plan_path=None if use is None else use[0],
            use_plan_sha256="" if use is None else use[1],
            use_phase="" if use is None else use[2],
            use_proof_path=None if use is None else use[3],
            close_after_use=close_after_use,
        )
    assert prelaunch_scan is not None
    return _result_from_prelaunch_scan(
        prelaunch_scan,
        host_app=canonical_host,
        host_bundle_id=host_bundle_id,
        launcher=launcher,
        new_instance=new_instance,
        launch_proof_path=proof,
        close_after_ready=close_after_ready,
        use_plan_path=None if use is None else use[0],
        use_plan_sha256="" if use is None else use[1],
        use_phase="" if use is None else use[2],
        use_proof_path=None if use is None else use[3],
        close_after_use=close_after_use,
    )


def _is_outcome_document(path: Path) -> bool:
    try:
        metadata = path.lstat()
        with path.open("rb") as stream:
            stream.seek(max(0, metadata.st_size - len(OUTCOME_ARCHIVE_COMMENT) - 2))
            tail = stream.read(len(OUTCOME_ARCHIVE_COMMENT) + 2)
    except OSError:
        return False
    return tail.endswith(OUTCOME_ARCHIVE_COMMENT)


def _select_macos_host_app(
    explicit: Path | None,
    *,
    environment: Mapping[str, str] | None,
) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    source = dict(os.environ if environment is None else environment)
    candidates: list[Path] = []
    for variable in (
        "LOCALMAXXING_RUNTIME_APP_BUNDLE",
        "LOCALMAXXING_APP_BUNDLE",
    ):
        configured = source.get(variable, "").strip()
        if configured:
            # An explicit choice is never silently replaced by another build.
            selected = Path(configured).expanduser()
            if source.get('LOCALMAXXING_BUNDLED_CORE') == '1':
                _validate_product_pair_runtime(selected.parent / 'LocalMaxxing Studio.app', selected)
            return selected
    executable = Path(sys.executable).expanduser()
    for bundle in _app_bundle_ancestors(executable):
        if bundle.name == 'LocalMaxxing Studio.app':
            sibling = bundle.parent / 'LocalMaxxing Runtime.app'
            _validate_product_pair_runtime(bundle, sibling)
            return sibling
        if bundle.name == 'LocalMaxxing Runtime.app':
            return bundle
    candidates.extend(
        [
            Path("/Applications/LocalMaxxing Runtime.app"),
            Path.home() / "Applications" / "LocalMaxxing Runtime.app",
        ]
    )
    candidates.extend(_developer_runtime_app_candidates(Path(__file__)))
    for candidate in _unique_paths(candidates):
        if candidate.is_dir():
            return candidate
    raise GeneratedAppOpenError("host_app_not_found", field="host_app")


def _validate_product_pair_runtime(studio: Path, runtime: Path) -> None:
    """Frozen Studio opens only its hash-bound sibling, never LaunchServices."""
    from localmaxxing_shared.product_bundle_identity import product_bundle_digest
    manifest = studio.parent / 'localmaxxing-build-manifest.json'
    try:
        if manifest.is_symlink() or manifest.stat().st_size > 4 * 1024 * 1024:
            raise ValueError('manifest unsafe')
        pair = json.loads(manifest.read_bytes())['products']
        for name, bundle in (('studio', studio), ('runtime', runtime)):
            if product_bundle_digest(bundle) != pair[name]['bundle_digest_sha256']:
                raise ValueError('bundle changed')
        info = plistlib.loads((runtime / 'Contents/Info.plist').read_bytes())
        if info.get('LMXDiagnosticBuild') is True:
            raise ValueError('diagnostic Runtime is not an installed consumer')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise GeneratedAppOpenError('runtime_pair_identity_mismatch', field='host_app') from exc


def _developer_runtime_app_candidates(module_path: Path) -> tuple[Path, ...]:
    """Find a source checkout's built Runtime without assuming package depth."""

    return tuple(
        parent / "dist" / "macos" / "LocalMaxxing Runtime.app"
        for parent in Path(module_path).resolve().parents
    )


def _app_bundle_ancestors(executable: Path) -> tuple[Path, ...]:
    return tuple(
        parent
        for parent in executable.parents
        if parent.name.lower().endswith(".app")
    )


def _unique_paths(paths: Sequence[Path]) -> tuple[Path, ...]:
    result: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        key = str(path)
        if key not in seen:
            result.append(path)
            seen.add(key)
    return tuple(result)


def _validate_macos_host_app(path: Path) -> tuple[Path, str, str]:
    selected = Path(path).expanduser()
    try:
        metadata = selected.lstat()
        canonical = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppOpenError("host_app_unavailable", field="host_app") from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise GeneratedAppOpenError("host_app_symlink_rejected", field="host_app")
    if not stat.S_ISDIR(metadata.st_mode) or canonical.suffix.lower() != ".app":
        raise GeneratedAppOpenError("host_app_bundle_required", field="host_app")
    plist_path = canonical / "Contents" / "Info.plist"
    try:
        plist_metadata = plist_path.lstat()
        if stat.S_ISLNK(plist_metadata.st_mode) or not stat.S_ISREG(plist_metadata.st_mode):
            raise GeneratedAppOpenError("host_plist_invalid", field="host_app")
        if plist_metadata.st_size > 1024 * 1024:
            raise GeneratedAppOpenError("host_plist_invalid", field="host_app")
        payload = plistlib.loads(plist_path.read_bytes())
    except GeneratedAppOpenError:
        raise
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError) as exc:
        raise GeneratedAppOpenError("host_plist_invalid", field="host_app") from exc
    if not isinstance(payload, dict):
        raise GeneratedAppOpenError("host_plist_invalid", field="host_app")
    bundle_id = payload.get("CFBundleIdentifier")
    if bundle_id not in GENERATED_APP_HOST_BUNDLE_IDS:
        raise GeneratedAppOpenError("host_bundle_id_mismatch", field="host_app")
    executable_name = payload.get("CFBundleExecutable")
    if not isinstance(executable_name, str) or not executable_name or "/" in executable_name:
        raise GeneratedAppOpenError("host_executable_invalid", field="host_app")
    executable_path = canonical / "Contents" / "MacOS" / executable_name
    try:
        executable_metadata = executable_path.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError("host_executable_invalid", field="host_app") from exc
    if (
        stat.S_ISLNK(executable_metadata.st_mode)
        or not stat.S_ISREG(executable_metadata.st_mode)
        or not os.access(executable_path, os.X_OK)
    ):
        raise GeneratedAppOpenError("host_executable_invalid", field="host_app")
    if not _claims_generated_app_document(payload):
        raise GeneratedAppOpenError("host_document_type_missing", field="host_app")
    sandbox_sha256 = _validate_runtime_host_sandbox(canonical)
    return canonical, str(bundle_id), sandbox_sha256


def _validate_runtime_host_sandbox(
    host_app: Path,
    *,
    runner: Runner = subprocess.run,
) -> str:
    """Require a signed App Sandbox host and inherit-only embedded core."""

    codesign = MACOS_CODESIGN_EXECUTABLE
    try:
        metadata = codesign.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="codesign"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or not os.access(codesign, os.X_OK)
    ):
        raise GeneratedAppOpenError("runtime_sandbox_unproven", field="codesign")
    core = (
        host_app
        / "Contents"
        / "Resources"
        / "localmaxxing-runtime-core"
        / "localmaxxing-runtime"
    )
    try:
        core_metadata = core.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="runtime_core"
        ) from exc
    if (
        stat.S_ISLNK(core_metadata.st_mode)
        or not stat.S_ISREG(core_metadata.st_mode)
        or not os.access(core, os.X_OK)
    ):
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="runtime_core"
        )
    for selected, field in ((host_app, "host_app"), (core, "runtime_core")):
        try:
            verified = runner(
                [str(codesign), "--verify", "--strict", str(selected)],
                cwd=Path("/"),
                env={},
                capture_output=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise GeneratedAppOpenError(
                "runtime_sandbox_unproven", field=field
            ) from exc
        if verified.returncode != 0:
            raise GeneratedAppOpenError(
                "runtime_sandbox_unproven", field=field
            )
    main_entitlements = _read_codesign_entitlements(host_app, runner=runner)
    core_entitlements = _read_codesign_entitlements(core, runner=runner)
    # Older readers did not persist folder grants. Accept only these two closed
    # entitlement profiles; the new host also attests bookmark access at startup.
    bookmark_profile = {**_RUNTIME_MAIN_ENTITLEMENTS,
                        'com.apple.security.files.bookmarks.app-scope': True}
    if main_entitlements not in (dict(_RUNTIME_MAIN_ENTITLEMENTS), bookmark_profile):
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="host_app"
        )
    if core_entitlements != dict(_RUNTIME_CORE_ENTITLEMENTS):
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="runtime_core"
        )
    return _canonical_sha256(
        {
            "host_entitlements": main_entitlements,
            "core_entitlements": core_entitlements,
        }
    )


def _read_codesign_entitlements(
    selected: Path,
    *,
    runner: Runner,
) -> dict[str, bool]:
    try:
        completed = runner(
            [
                str(MACOS_CODESIGN_EXECUTABLE),
                "-d",
                "--entitlements",
                ":-",
                "--xml",
                str(selected),
            ],
            cwd=Path("/"),
            env={},
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="entitlements"
        ) from exc
    if completed.returncode != 0:
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="entitlements"
        )
    output = completed.stdout or b""
    error = completed.stderr or b""
    if isinstance(output, str):
        output = output.encode("utf-8", errors="replace")
    if isinstance(error, str):
        error = error.encode("utf-8", errors="replace")
    values: list[object] = []
    for stream in (output, error):
        marker = stream.find(b"<?xml")
        if marker < 0:
            marker = stream.find(b"<plist")
        end = stream.find(b"</plist>", marker if marker >= 0 else 0)
        if marker < 0 or end < 0:
            continue
        try:
            values.append(plistlib.loads(stream[marker : end + len(b"</plist>")]))
        except (
            plistlib.InvalidFileException,
            ExpatError,
            ValueError,
            TypeError,
        ) as exc:
            raise GeneratedAppOpenError(
                "runtime_sandbox_unproven", field="entitlements"
            ) from exc
    if not values or any(item != values[0] for item in values[1:]):
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="entitlements"
        )
    value = values[0]
    if (
        not isinstance(value, dict)
        or any(not isinstance(key, str) for key in value)
        or any(type(item) is not bool for item in value.values())
    ):
        raise GeneratedAppOpenError(
            "runtime_sandbox_unproven", field="entitlements"
        )
    return {str(key): bool(item) for key, item in value.items()}


def _runtime_host_build_facts(host_app: Path) -> tuple[str, str]:
    plist_path = host_app / "Contents" / "Info.plist"
    try:
        payload = plistlib.loads(plist_path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError) as exc:
        raise GeneratedAppOpenError("host_plist_invalid", field="host_app") from exc
    if not isinstance(payload, dict):
        raise GeneratedAppOpenError("host_plist_invalid", field="host_app")
    short_version = payload.get("CFBundleShortVersionString")
    build_version = payload.get("CFBundleVersion")
    version = (
        short_version.strip()
        if isinstance(short_version, str) and short_version.strip()
        else build_version.strip()
        if isinstance(build_version, str) and build_version.strip()
        else ""
    )
    if not _OPAQUE_IDENTIFIER.fullmatch(version):
        raise GeneratedAppOpenError("host_bundle_version_invalid", field="host_app")
    executable_name = payload.get("CFBundleExecutable")
    if not isinstance(executable_name, str) or not executable_name:
        raise GeneratedAppOpenError("host_executable_invalid", field="host_app")
    executable = host_app / "Contents" / "MacOS" / executable_name
    return version, _regular_file_sha256(executable, field="host_app")


def _regular_file_sha256(path: Path, *, field: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise GeneratedAppOpenError("host_executable_invalid", field=field)
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                hasher.update(chunk)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
    except GeneratedAppOpenError:
        raise
    except OSError as exc:
        raise GeneratedAppOpenError("host_executable_invalid", field=field) from exc
    if (
        (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        or total != before.st_size
    ):
        raise GeneratedAppOpenError("host_executable_changed", field=field)
    return hasher.hexdigest()


def _claims_generated_app_document(payload: dict[object, object]) -> bool:
    document_types = payload.get("CFBundleDocumentTypes")
    if not isinstance(document_types, list):
        return False
    for item in document_types:
        if not isinstance(item, dict):
            continue
        extensions = item.get("CFBundleTypeExtensions")
        content_types = item.get("LSItemContentTypes")
        if (
            isinstance(extensions, list)
            and GENERATED_APP_EXTENSION in extensions
            and isinstance(content_types, list)
            and any(item in GENERATED_APP_UTIS for item in content_types)
        ):
            return True
    return False


def _validate_launch_proof_path(
    value: Path | None,
    *,
    artifact_sha256: str,
) -> Path | None:
    if value is None:
        return None
    selected = Path(value).expanduser()
    if not selected.is_absolute() or selected.name != f"{artifact_sha256}.json":
        raise GeneratedAppOpenError("launch_proof_path_invalid", field="launch_proof")
    parent = selected.parent
    try:
        parent_metadata = parent.lstat()
        canonical_parent = parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppOpenError("launch_proof_parent_invalid", field="launch_proof") from exc
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise GeneratedAppOpenError("launch_proof_parent_invalid", field="launch_proof")
    canonical = canonical_parent / selected.name
    if canonical.exists() or canonical.is_symlink():
        raise GeneratedAppOpenError("launch_proof_exists", field="launch_proof")
    return canonical


def _read_regular_file(
    value: Path,
    *,
    maximum_bytes: int,
    unavailable_reason: str,
    invalid_reason: str,
    field: str,
) -> tuple[Path, bytes]:
    selected = Path(value).expanduser()
    if not selected.is_absolute():
        raise GeneratedAppOpenError(invalid_reason, field=field)
    try:
        metadata = selected.lstat()
        canonical = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppOpenError(unavailable_reason, field=field) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_size < 2
        or metadata.st_size > maximum_bytes
    ):
        raise GeneratedAppOpenError(invalid_reason, field=field)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(canonical, flags)
        try:
            before = os.fstat(descriptor)
            chunks: list[bytes] = []
            remaining = maximum_bytes + 1
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise GeneratedAppOpenError(unavailable_reason, field=field) from exc
    if (
        len(data) > maximum_bytes
        or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        or len(data) != before.st_size
    ):
        raise GeneratedAppOpenError(invalid_reason, field=field)
    return canonical, data


def _validate_absent_output_path(
    value: Path,
    *,
    expected_name: str,
    field: str,
) -> Path:
    selected = Path(value).expanduser()
    if not selected.is_absolute() or selected.name != expected_name:
        raise GeneratedAppOpenError(f"{field}_path_invalid", field=field)
    try:
        parent_metadata = selected.parent.lstat()
        canonical_parent = selected.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppOpenError(f"{field}_parent_invalid", field=field) from exc
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise GeneratedAppOpenError(f"{field}_parent_invalid", field=field)
    canonical = canonical_parent / expected_name
    if canonical.exists() or canonical.is_symlink():
        raise GeneratedAppOpenError(f"{field}_exists", field=field)
    return canonical


def _validate_resumable_output_path(
    value: Path,
    *,
    expected_name: str,
    field: str,
) -> Path:
    """Admit a missing proof target or one existing regular restart receipt."""

    selected = Path(value).expanduser()
    if not selected.is_absolute() or selected.name != expected_name:
        raise GeneratedAppOpenError(f"{field}_path_invalid", field=field)
    try:
        parent_metadata = selected.parent.lstat()
        canonical_parent = selected.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppOpenError(f"{field}_parent_invalid", field=field) from exc
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise GeneratedAppOpenError(f"{field}_parent_invalid", field=field)
    canonical = canonical_parent / expected_name
    if canonical.is_symlink():
        raise GeneratedAppOpenError(f"{field}_path_invalid", field=field)
    if canonical.exists():
        try:
            metadata = canonical.lstat()
        except OSError as exc:
            raise GeneratedAppOpenError(
                f"{field}_path_invalid", field=field
            ) from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise GeneratedAppOpenError(f"{field}_path_invalid", field=field)
    return canonical


def _validate_use_launch_configuration(
    *,
    use_plan_path: Path | None,
    expected_plan_sha256: str | None,
    use_phase: str | None,
    use_proof_path: Path | None,
    use_fixture_paths: Mapping[str, Path] | None,
    artifact_sha256: str,
    close_after_use: bool,
) -> tuple[Path, str, str, Path, tuple[tuple[str, Path], ...]] | None:
    values = (use_plan_path, expected_plan_sha256, use_phase, use_proof_path)
    if all(value is None for value in values):
        if use_fixture_paths is not None:
            raise GeneratedAppOpenError(
                "use_launch_configuration_incomplete",
                field="use_fixture",
            )
        if close_after_use:
            raise GeneratedAppOpenError("use_plan_required", field="close_after_use")
        return None
    if any(value is None for value in values):
        raise GeneratedAppOpenError("use_launch_configuration_incomplete", field="use")
    if not close_after_use:
        raise GeneratedAppOpenError("close_after_use_required", field="use")
    assert use_plan_path is not None
    assert expected_plan_sha256 is not None
    assert use_phase is not None
    assert use_proof_path is not None
    if not _SHA256.fullmatch(expected_plan_sha256):
        raise GeneratedAppOpenError("use_plan_digest_invalid", field="use_plan")
    phase = str(use_phase)
    if phase not in {"first", "reopen"}:
        raise GeneratedAppOpenError("use_phase_invalid", field="use_phase")
    plan, plan_bytes = _read_regular_file(
        use_plan_path,
        maximum_bytes=MAX_USE_PLAN_BYTES,
        unavailable_reason="use_plan_unavailable",
        invalid_reason="use_plan_file_invalid",
        field="use_plan",
    )
    actual_plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()
    if actual_plan_sha256 != expected_plan_sha256:
        raise GeneratedAppOpenError("use_plan_digest_changed", field="use_plan")
    fixture_contract = _fixture_contract_from_plan_bytes(plan_bytes, phase=phase)
    fixtures = _validate_use_fixture_paths(
        fixture_contract,
        use_fixture_paths,
    )
    proof = _validate_absent_output_path(
        use_proof_path,
        expected_name=f"{artifact_sha256}.{phase}.json",
        field="use_proof",
    )
    return plan, actual_plan_sha256, phase, proof, fixtures


def _fixture_contract_from_plan_bytes(
    data: bytes,
    *,
    phase: str,
) -> tuple[GeneratedAppUseFixture, ...]:
    value = _strict_json(data, reason="use_plan_json_invalid", field="use_plan")
    optional = {k for k in ('consumer_trace', 'record_continuation') if isinstance(value, dict) and k in value}
    mapping = _exact_mapping(value, _USE_PLAN_FIELDS | optional, "use_plan")
    embedded = _require_digest(mapping.get("plan_sha256"), "plan_sha256")
    unsigned = {key: mapping[key] for key in mapping if key != "plan_sha256"}
    if _canonical_sha256(unsigned) != embedded:
        raise GeneratedAppOpenError("use_plan_identity_mismatch", field="plan_sha256")
    raw_phases = mapping.get("phases")
    if not isinstance(raw_phases, list) or len(raw_phases) != 2:
        raise GeneratedAppOpenError("use_plan_phases_invalid", field="phases")
    selected: Mapping[str, Any] | None = None
    for index, raw in enumerate(raw_phases):
        phase_mapping = _exact_mapping(raw, _USE_PHASE_PLAN_FIELDS, f"phases[{index}]")
        if phase_mapping.get("phase") == phase:
            if selected is not None:
                raise GeneratedAppOpenError("use_plan_phases_invalid", field="phases")
            selected = phase_mapping
    if selected is None:
        raise GeneratedAppOpenError("use_phase_invalid", field="use_phase")
    return _parse_use_fixtures(
        selected.get("fixtures"),
        field=f"phases.{phase}.fixtures",
    )


def _validate_use_fixture_paths(
    fixtures: Sequence[GeneratedAppUseFixture],
    values: Mapping[str, Path] | None,
) -> tuple[tuple[str, Path], ...]:
    expected_ids = tuple(item.id for item in fixtures)
    if values is None:
        selected: Mapping[str, Path] = {}
    elif not isinstance(values, Mapping) or any(type(key) is not str for key in values):
        raise GeneratedAppOpenError("use_fixture_invalid", field="use_fixture")
    else:
        selected = values
    missing = [fixture_id for fixture_id in expected_ids if fixture_id not in selected]
    if missing:
        raise GeneratedAppOpenError("use_fixture_missing", field=missing[0])
    unexpected = sorted(set(selected) - set(expected_ids))
    if unexpected:
        raise GeneratedAppOpenError("use_fixture_invalid", field=unexpected[0])
    result: list[tuple[str, Path]] = []
    for fixture in fixtures:
        raw_path = selected[fixture.id]
        if not isinstance(raw_path, Path):
            raise GeneratedAppOpenError("use_fixture_invalid", field=fixture.id)
        path, data = _read_staged_use_fixture(raw_path, fixture=fixture)
        if len(data) != fixture.size_bytes or hashlib.sha256(data).hexdigest() != fixture.sha256:
            raise GeneratedAppOpenError("use_fixture_mismatch", field=fixture.id)
        result.append((fixture.id, path))
    return tuple(result)


def _read_staged_use_fixture(
    value: Path,
    *,
    fixture: GeneratedAppUseFixture,
) -> tuple[Path, bytes]:
    selected = Path(value)
    if (
        not selected.is_absolute()
        or selected.name != fixture.sha256
        or any(part in {"", ".", ".."} for part in selected.parts)
    ):
        raise GeneratedAppOpenError("use_fixture_invalid", field=fixture.id)
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    opened: list[int] = []
    descriptor = -1
    try:
        current = os.open(Path(selected.anchor), directory_flags | nofollow)
        opened.append(current)
        relative_parts = selected.parts[1:]
        for part in relative_parts[:-1]:
            current = os.open(
                part,
                directory_flags | nofollow,
                dir_fd=current,
            )
            opened.append(current)
        descriptor = os.open(
            relative_parts[-1],
            os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0),
            dir_fd=current,
        )
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o400
        ):
            raise GeneratedAppOpenError("use_fixture_invalid", field=fixture.id)
        if (
            before.st_size != fixture.size_bytes
            or before.st_size > MAX_USE_FIXTURE_BYTES
        ):
            raise GeneratedAppOpenError("use_fixture_mismatch", field=fixture.id)
        chunks: list[bytes] = []
        remaining = int(before.st_size)
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise GeneratedAppOpenError("use_fixture_mismatch", field=fixture.id)
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise GeneratedAppOpenError("use_fixture_mismatch", field=fixture.id)
        after = os.fstat(descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise GeneratedAppOpenError("use_fixture_mismatch", field=fixture.id)
        return selected, b"".join(chunks)
    except GeneratedAppOpenError:
        raise
    except FileNotFoundError as exc:
        raise GeneratedAppOpenError("use_fixture_missing", field=fixture.id) from exc
    except OSError as exc:
        raise GeneratedAppOpenError("use_fixture_invalid", field=fixture.id) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        for opened_descriptor in reversed(opened):
            os.close(opened_descriptor)


def _validate_launcher() -> Path:
    try:
        metadata = MACOS_OPEN_EXECUTABLE.lstat()
    except OSError as exc:
        raise GeneratedAppOpenError(
            "launch_services_unavailable",
            field="launcher",
        ) from exc
    if not stat.S_ISREG(metadata.st_mode) or not os.access(MACOS_OPEN_EXECUTABLE, os.X_OK):
        raise GeneratedAppOpenError("launch_services_unavailable", field="launcher")
    return MACOS_OPEN_EXECUTABLE


def _launch_services_command(
    launcher: Path,
    host_app: Path,
    artifact: Path,
    *,
    new_instance: bool,
    launch_proof_path: Path | None,
    close_after_ready: bool,
    use_plan_path: Path | None,
    use_plan_sha256: str,
    use_phase: str,
    use_proof_path: Path | None,
    use_fixture_paths: Sequence[tuple[str, Path]],
    close_after_use: bool,
    python_qualification_proof: bool,
    storage_root: Path | None = None,
) -> list[str]:
    command = [str(launcher)]
    # Proof configuration is process-scoped. Launch Services cannot replace
    # argv in an existing process; ordinary document opens remain reusable.
    if new_instance or launch_proof_path is not None or use_plan_path is not None or storage_root is not None:
        command.extend(["-n", "-F"])
    if (launch_proof_path is not None and close_after_ready) or (use_plan_path is not None and close_after_use):
        # Launch Services can activate the process before Runtime configures
        # its hidden probe windows. Keep both halves of automation in back.
        command.append("-g")
    documents = [str(artifact)]
    if storage_root is not None:
        documents.append(str(storage_root))
    if launch_proof_path is not None:
        documents.append(str(launch_proof_path.parent))
    if use_plan_path is not None and use_proof_path is not None:
        documents.extend([str(use_plan_path), str(use_proof_path.parent)])
        # A selected-file sandbox extension grants the exact document but does
        # not necessarily grant component-by-component directory traversal.
        # Runtime's race-resistant reader opens every parent with openat(2), so
        # also grant the controller-created fixture directory. The directory
        # contains only the digest-named, mode-0400 fixtures declared by this
        # exact phase; Runtime still admits and reads only the exact file path,
        # size, and digest from the signed use plan.
        documents.extend(str(path.parent) for _fixture_id, path in use_fixture_paths)
        documents.extend(str(path) for _fixture_id, path in use_fixture_paths)
    command.extend(["-a", str(host_app), *dict.fromkeys(documents)])
    # Keep the artifact in the Launch Services document list for the sandbox
    # extension, and also pass its absolute path to Runtime's closed argument
    # parser.  Relying only on the asynchronous open-document callback races
    # applicationDidFinishLaunching on fresh `open -n` processes.
    arguments: list[str] = [str(artifact)] if (
        launch_proof_path is not None or use_plan_path is not None or storage_root is not None
    ) else []
    if storage_root is not None:
        arguments.extend(["--localmaxxing-storage-root", str(storage_root)])
    if launch_proof_path is not None:
        arguments.extend(
            ["--localmaxxing-generated-app-launch-proof", str(launch_proof_path)]
        )
        if close_after_ready:
            arguments.append("--localmaxxing-generated-app-close-after-ready")
    if use_plan_path is not None and use_proof_path is not None:
        arguments.extend(
            [
                "--localmaxxing-generated-app-use-plan",
                str(use_plan_path),
                "--localmaxxing-generated-app-use-plan-sha256",
                use_plan_sha256,
                "--localmaxxing-generated-app-use-phase",
                use_phase,
                "--localmaxxing-generated-app-use-proof",
                str(use_proof_path),
            ]
        )
        for fixture_id, fixture_path in use_fixture_paths:
            arguments.extend(
                [
                    "--localmaxxing-generated-app-use-fixture",
                    fixture_id,
                    str(fixture_path),
                ]
            )
        if close_after_use:
            arguments.append("--localmaxxing-generated-app-close-after-use")
        if python_qualification_proof:
            arguments.append("--localmaxxing-python-qualification-proof")
    if arguments:
        command.extend(["--args", *arguments])
    return command


def _launch_environment(source: Mapping[str, str] | None) -> dict[str, str]:
    selected = os.environ if source is None else source
    allowed = ("HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "USER")
    return {
        key: value
        for key in allowed
        if isinstance((value := selected.get(key)), str) and value
    }


def _result_from_prelaunch_scan(
    scan: GeneratedAppPrelaunchScan,
    *,
    host_app: Path,
    host_bundle_id: str,
    launcher: Path,
    new_instance: bool,
    launch_proof_path: Path | None,
    close_after_ready: bool,
    use_plan_path: Path | None,
    use_plan_sha256: str,
    use_phase: str,
    use_proof_path: Path | None,
    close_after_use: bool,
) -> GeneratedAppOpenResult:
    return GeneratedAppOpenResult(
        canonical_artifact_path=scan.canonical_artifact_path,
        artifact_sha256=scan.artifact_sha256,
        app_id=scan.app_id,
        name=scan.name,
        version=scan.version,
        runtime_profile=scan.runtime_profile,
        host_app_path=host_app,
        host_bundle_id=host_bundle_id,
        launcher_path=launcher,
        new_instance=new_instance,
        launch_proof_path=launch_proof_path,
        close_after_ready=close_after_ready,
        security_scan_sha256=scan.security_scan_sha256,
        manifest_sha256=scan.manifest_sha256,
        artifact_index_sha256=scan.artifact_index_sha256,
        entry_path=scan.entry_path,
        use_plan_path=use_plan_path,
        use_plan_sha256=use_plan_sha256,
        use_phase=use_phase,
        use_proof_path=use_proof_path,
        close_after_use=close_after_use,
    )


__all__ = [
    "GENERATED_APP_HOST_BUNDLE_ID",
    "GENERATED_APP_HOST_BUNDLE_IDS",
    "GENERATED_APP_UTI",
    "GENERATED_APP_UTIS",
    "GeneratedAppOpenError",
    "GeneratedAppLaunchProof",
    "GeneratedAppOpenResult",
    "GeneratedAppPrelaunchScan",
    "GeneratedAppRuntimeAction",
    "GeneratedAppRuntimeObservation",
    "GeneratedAppRuntimeUseProof",
    "GeneratedAppUseLifecycleResult",
    "GeneratedAppUseFixture",
    "GeneratedAppUsePhasePlan",
    "GeneratedAppUsePlan",
    "GeneratedAppUsePreflight",
    "GeneratedAppUseStep",
    "prepare_generated_app_use_preflight",
    "prove_generated_app_reopen_use",
    "read_generated_app_runtime_use_proof",
    "read_generated_app_use_plan",
    "read_generated_app_launch_proof",
    "revalidate_generated_app_prelaunch_scan",
    "scan_generated_app_before_open",
    "wait_for_generated_app_process_exit",
    "wait_for_generated_app_runtime_use_proof",
    "wait_for_generated_app_launch_proof",
    "open_generated_app",
]
