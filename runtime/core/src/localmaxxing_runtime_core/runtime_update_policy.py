from __future__ import annotations

"""Pure Runtime/package/update compatibility policy."""

from dataclasses import dataclass
import re


_SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
)


class RuntimeUpdatePolicyError(ValueError):
    pass


@dataclass(frozen=True, order=True)
class RuntimeVersion:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, value: str) -> "RuntimeVersion":
        match = _SEMVER.fullmatch(value)
        if match is None:
            raise RuntimeUpdatePolicyError("runtime_version_invalid")
        return cls(*(int(part) for part in match.groups()))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


@dataclass(frozen=True)
class RuntimeUpdateMetadata:
    schema_version: int
    channel: str
    version: str
    minimum_runtime: str
    maximum_runtime: str
    package_format_versions: tuple[int, ...]
    artifact_sha256: str
    signed_metadata_valid: bool


@dataclass(frozen=True)
class RuntimeUpdateDecision:
    allowed: bool
    code: str
    update_available: bool


def evaluate_runtime_update(
    metadata: RuntimeUpdateMetadata,
    *,
    installed_runtime: str,
    current_application_version: str,
    package_format_version: int,
) -> RuntimeUpdateDecision:
    if (
        metadata.schema_version != 1
        or metadata.channel not in {"stable", "beta", "development"}
        or not re.fullmatch(r"[0-9a-f]{64}", metadata.artifact_sha256)
    ):
        return RuntimeUpdateDecision(False, "update_metadata_invalid", False)
    if not metadata.signed_metadata_valid:
        return RuntimeUpdateDecision(False, "update_metadata_untrusted", False)
    try:
        runtime = RuntimeVersion.parse(installed_runtime)
        current = RuntimeVersion.parse(current_application_version)
        candidate = RuntimeVersion.parse(metadata.version)
        minimum = RuntimeVersion.parse(metadata.minimum_runtime)
        maximum = RuntimeVersion.parse(metadata.maximum_runtime)
    except RuntimeUpdatePolicyError:
        return RuntimeUpdateDecision(False, "update_version_invalid", False)
    if minimum > maximum or runtime < minimum or runtime > maximum:
        return RuntimeUpdateDecision(False, "runtime_version_incompatible", False)
    if (
        type(package_format_version) is not int
        or package_format_version not in metadata.package_format_versions
        or not metadata.package_format_versions
        or any(type(item) is not int or item < 1 for item in metadata.package_format_versions)
    ):
        return RuntimeUpdateDecision(False, "package_format_incompatible", False)
    if candidate <= current:
        return RuntimeUpdateDecision(True, "no_update", False)
    return RuntimeUpdateDecision(True, "update_ready", True)


__all__ = [
    "RuntimeUpdateDecision",
    "RuntimeUpdateMetadata",
    "RuntimeUpdatePolicyError",
    "RuntimeVersion",
    "evaluate_runtime_update",
]
