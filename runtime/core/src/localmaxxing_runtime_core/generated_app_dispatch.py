"""Closed platform dispatch for validated generated-app artifacts.

Only the bundled macOS/Windows hosts and fixed reveal executables are valid.
There is no PATH lookup, shell command, file-association fallback, or Linux
fallback.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
from typing import Any, Callable

from .generated_app_open import GeneratedAppOpenError, open_generated_app
from localmaxxing_lmxapp.generated_app_security import (
    GeneratedAppSecurityError,
    load_scanned_generated_app_archive,
)
from localmaxxing_lmxapp.outcome_schema import OUTCOME_ARCHIVE_COMMENT
from localmaxxing_lmxapp.outcome_security import (
    OutcomeSecurityError,
    load_outcome_archive,
)


WINDOWS_GENERATED_APP_HOST = "LocalMaxxingGeneratedApp.exe"
WINDOWS_EXPLORER = Path(r"C:\Windows\explorer.exe")
MACOS_OPEN = Path("/usr/bin/open")


class GeneratedAppDispatchError(ValueError):
    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


@dataclass(frozen=True)
class GeneratedAppDispatchCapability:
    action: str
    platform: str
    platform_label: str
    adapter: str
    enabled: bool
    reason_code: str
    reason: str
    executable_path: Path | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "capability_code": f"generated_app.dispatch.{self.action}.v1",
            "action": self.action,
            "platform": {"code": self.platform, "label": self.platform_label},
            "adapter": self.adapter,
            "enabled": self.enabled,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "executable": (
                None
                if self.executable_path is None
                else {
                    "name": self.executable_path.name,
                    "approved": True,
                }
            ),
        }


@dataclass(frozen=True)
class GeneratedAppDispatchResult:
    action: str
    platform: str
    adapter: str
    artifact_path: Path
    artifact_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "action": self.action,
            "platform": self.platform,
            "adapter": self.adapter,
            "artifact_path": str(self.artifact_path),
            "artifact_sha256": self.artifact_sha256,
            "dispatched": True,
        }


ProcessLauncher = Callable[..., Any]


def inspect_generated_app_dispatch(
    action: str,
    *,
    system_name: str | None = None,
    windows_host: Path | None = None,
    windows_explorer: Path | None = None,
) -> GeneratedAppDispatchCapability:
    selected_action = str(action or "").strip().lower()
    if selected_action not in {"open", "reveal"}:
        raise GeneratedAppDispatchError("dispatch_action_unsupported", field="action")
    system = _platform(system_name or platform.system())
    if system == "macos":
        executable = MACOS_OPEN
        valid = _fixed_executable_available(executable, expected_name="open")
        return GeneratedAppDispatchCapability(
            action=selected_action,
            platform=system,
            platform_label="macOS",
            adapter=("macos_launch_services" if selected_action == "open" else "macos_finder_reveal"),
            enabled=valid,
            reason_code=("dispatch_ready" if valid else "macos_open_unavailable"),
            reason=(
                "Use the trusted macOS generated-app host."
                if selected_action == "open" and valid
                else "Reveal the artifact in Finder with the fixed /usr/bin/open executable."
                if valid
                else "The fixed macOS open executable is unavailable."
            ),
            executable_path=executable if valid else None,
        )
    if system == "windows":
        executable = (
            _windows_host_candidate(windows_host)
            if selected_action == "open"
            else Path(windows_explorer or WINDOWS_EXPLORER)
        )
        expected = WINDOWS_GENERATED_APP_HOST if selected_action == "open" else "explorer.exe"
        valid = _fixed_executable_available(executable, expected_name=expected)
        reason_code = (
            "dispatch_ready"
            if valid
            else "windows_generated_app_host_unavailable"
            if selected_action == "open"
            else "windows_explorer_unavailable"
        )
        return GeneratedAppDispatchCapability(
            action=selected_action,
            platform=system,
            platform_label="Windows",
            adapter=("windows_bundled_generated_app_host" if selected_action == "open" else "windows_explorer_select"),
            enabled=valid,
            reason_code=reason_code,
            reason=(
                "Use the validated bundled Windows generated-app host."
                if valid and selected_action == "open"
                else "Select the artifact in File Explorer with the fixed explorer executable."
                if valid
                else "The approved Windows generated-app host is unavailable."
                if selected_action == "open"
                else "The fixed Windows File Explorer executable is unavailable."
            ),
            executable_path=executable if valid else None,
        )
    label = "Linux" if system == "linux" else "this platform"
    return GeneratedAppDispatchCapability(
        action=selected_action,
        platform=system,
        platform_label=label,
        adapter="unsupported",
        enabled=False,
        reason_code="dispatch_unsupported_platform",
        reason=f"Generated-app {selected_action} is not implemented on {label}.",
        executable_path=None,
    )


def dispatch_generated_app_open(
    artifact_path: Path,
    *,
    expected_sha256: str,
    system_name: str | None = None,
    windows_host: Path | None = None,
    launcher: ProcessLauncher = subprocess.Popen,
    macos_opener: Callable[..., Any] = open_generated_app,
) -> GeneratedAppDispatchResult:
    artifact, digest = _validated_artifact(artifact_path, expected_sha256)
    capability = inspect_generated_app_dispatch(
        "open",
        system_name=system_name,
        windows_host=windows_host,
    )
    _require_capability(capability)
    if capability.platform == "macos":
        try:
            macos_opener(artifact, expected_sha256=digest)
        except GeneratedAppOpenError as exc:
            raise GeneratedAppDispatchError(exc.reason, field=exc.field) from exc
    elif capability.platform == "windows":
        _launch_exact([str(capability.executable_path), str(artifact)], launcher)
    else:  # pragma: no cover - closed capability gate
        raise GeneratedAppDispatchError("dispatch_unsupported_platform", field="platform")
    return GeneratedAppDispatchResult("open", capability.platform, capability.adapter, artifact, digest)


def dispatch_generated_app_reveal(
    artifact_path: Path,
    *,
    expected_sha256: str,
    system_name: str | None = None,
    windows_explorer: Path | None = None,
    launcher: ProcessLauncher = subprocess.Popen,
) -> GeneratedAppDispatchResult:
    artifact, digest = _validated_artifact(artifact_path, expected_sha256)
    capability = inspect_generated_app_dispatch(
        "reveal",
        system_name=system_name,
        windows_explorer=windows_explorer,
    )
    _require_capability(capability)
    if capability.platform == "macos":
        command = [str(capability.executable_path), "-R", str(artifact)]
    elif capability.platform == "windows":
        command = [str(capability.executable_path), "/select,", str(artifact)]
    else:  # pragma: no cover - closed capability gate
        raise GeneratedAppDispatchError("dispatch_unsupported_platform", field="platform")
    _launch_exact(command, launcher)
    return GeneratedAppDispatchResult("reveal", capability.platform, capability.adapter, artifact, digest)


def _validated_artifact(path: Path, expected_sha256: str) -> tuple[Path, str]:
    selected = Path(path).expanduser()
    if not selected.is_absolute() or selected.suffix.lower() != ".lmxapp":
        raise GeneratedAppDispatchError("artifact_path_invalid", field="artifact")
    try:
        metadata = selected.lstat()
        canonical = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise GeneratedAppDispatchError("artifact_unavailable", field="artifact") from exc
    if _unsafe_file_metadata(metadata) or not stat.S_ISREG(metadata.st_mode):
        raise GeneratedAppDispatchError("artifact_regular_file_required", field="artifact")
    if _is_outcome_document(canonical):
        try:
            digest = load_outcome_archive(canonical).report.artifact_sha256
        except OutcomeSecurityError as exc:
            raise GeneratedAppDispatchError(exc.reason, field=exc.field) from exc
    else:
        try:
            scanned = load_scanned_generated_app_archive(canonical)
        except GeneratedAppSecurityError as exc:
            raise GeneratedAppDispatchError(exc.reason, field=exc.field) from exc
        digest = scanned.report.artifact_sha256
    if digest != str(expected_sha256 or ""):
        raise GeneratedAppDispatchError("artifact_digest_changed", field="artifact")
    return canonical, digest


def _is_outcome_document(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - len(OUTCOME_ARCHIVE_COMMENT) - 2))
            tail = stream.read(len(OUTCOME_ARCHIVE_COMMENT) + 2)
    except OSError:
        return False
    return tail.endswith(OUTCOME_ARCHIVE_COMMENT)


def _windows_host_candidate(explicit: Path | None) -> Path:
    if explicit is not None:
        return Path(explicit)
    candidates = (
        Path(sys.executable).resolve(strict=False).parent / WINDOWS_GENERATED_APP_HOST,
        Path(__file__).resolve().parents[1] / "dist" / "windows" / "package" / WINDOWS_GENERATED_APP_HOST,
    )
    return next((candidate for candidate in candidates if candidate.is_file()), candidates[0])


def _fixed_executable_available(path: Path, *, expected_name: str) -> bool:
    selected = Path(path)
    if not selected.is_absolute() or selected.name.lower() != expected_name.lower():
        return False
    try:
        metadata = selected.lstat()
    except OSError:
        return False
    return bool(stat.S_ISREG(metadata.st_mode) and not _unsafe_file_metadata(metadata))


def _unsafe_file_metadata(metadata: os.stat_result) -> bool:
    reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    attributes = int(getattr(metadata, "st_file_attributes", 0))
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & reparse_flag)


def _require_capability(capability: GeneratedAppDispatchCapability) -> None:
    if not capability.enabled or capability.executable_path is None:
        raise GeneratedAppDispatchError(capability.reason_code, field="platform")


def _launch_exact(command: list[str], launcher: ProcessLauncher) -> None:
    try:
        launcher(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
            shell=False,
        )
    except OSError as exc:
        raise GeneratedAppDispatchError("dispatch_launch_failed", field="launcher") from exc


def _platform(system_name: str) -> str:
    selected = str(system_name or "").strip().lower()
    if selected in {"darwin", "macos"}:
        return "macos"
    if selected in {"windows", "win32"}:
        return "windows"
    if selected == "linux":
        return "linux"
    return "unsupported"


__all__ = [
    "GeneratedAppDispatchCapability",
    "GeneratedAppDispatchError",
    "GeneratedAppDispatchResult",
    "dispatch_generated_app_open",
    "dispatch_generated_app_reveal",
    "inspect_generated_app_dispatch",
]
