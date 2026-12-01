"""Durable authority contract for one LMXFlow and one selected local folder."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time
from uuid import uuid4


WORKSPACE_GRANT_SCHEMA_VERSION = 1
MAX_GRANT_LIFETIME_MS = 366 * 24 * 60 * 60 * 1_000
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GRANT_ID = re.compile(r"^grant-[0-9a-f]{32}$")
_PROVIDERS = frozenset({"local", "frontier"})
_CONTENT_SHARING = frozenset({"none", "declared_inputs", "declared_inputs_and_outputs"})
_RESERVED_PARTS = frozenset(
    {".env", ".git", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519"}
)


class WorkspaceGrantError(ValueError):
    """Stable grant validation failure."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


def _exact_mapping(value: object, fields: frozenset[str], field: str) -> Mapping[object, object]:
    if not isinstance(value, Mapping):
        raise WorkspaceGrantError("grant_mapping_required", field=field)
    unknown = set(value) - fields
    missing = fields - set(value)
    if unknown:
        raise WorkspaceGrantError("grant_unknown_field", field=f"{field}.{sorted(map(str, unknown))[0]}".strip("."))
    if missing:
        raise WorkspaceGrantError("grant_required_field", field=f"{field}.{sorted(missing)[0]}".strip("."))
    return value


def _bounded_int(value: object, field: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise WorkspaceGrantError("grant_integer_required", field=field)
    if value < minimum or value > maximum:
        raise WorkspaceGrantError("grant_integer_out_of_range", field=field)
    return value


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise WorkspaceGrantError("grant_digest_invalid", field=field)
    return value


def _relative_pattern(value: object, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 1_024:
        raise WorkspaceGrantError("grant_pattern_invalid", field=field)
    if "\\" in value or "\x00" in value or value.startswith(("/", "~/", "//")):
        raise WorkspaceGrantError("grant_pattern_unsafe", field=field)
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or len(path.parts) > 64:
        raise WorkspaceGrantError("grant_pattern_unsafe", field=field)
    for part in path.parts:
        if part in {"", ".", ".."} or ":" in part or any(char in part for char in "[]{}"):
            raise WorkspaceGrantError("grant_pattern_unsafe", field=field)
        if part.casefold() in _RESERVED_PARTS:
            raise WorkspaceGrantError("grant_sensitive_pattern", field=field)
    return path.as_posix()


def _patterns(value: object, field: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence) or len(value) > 64:
        raise WorkspaceGrantError("grant_pattern_list_invalid", field=field)
    result = tuple(_relative_pattern(item, f"{field}[{index}]") for index, item in enumerate(value))
    if len(result) != len(set(result)):
        raise WorkspaceGrantError("grant_pattern_duplicate", field=field)
    return result


def _providers(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence) or len(value) > 2:
        raise WorkspaceGrantError("grant_provider_list_invalid", field="providers")
    result = tuple(value)
    if len(result) != len(set(result)) or any(
        not isinstance(item, str) or item not in _PROVIDERS for item in result
    ):
        raise WorkspaceGrantError("grant_provider_invalid", field="providers")
    return result  # type: ignore[return-value]


@dataclass(frozen=True)
class WorkspaceFileLimits:
    max_operations: int
    max_files_per_list: int
    max_file_read_bytes: int
    max_total_read_bytes: int
    max_file_write_bytes: int
    max_total_write_bytes: int

    def __post_init__(self) -> None:
        ranges = {
            "max_operations": (1, 100_000),
            "max_files_per_list": (1, 10_000),
            "max_file_read_bytes": (1, 1_073_741_824),
            "max_total_read_bytes": (1, 10_737_418_240),
            "max_file_write_bytes": (1, 1_073_741_824),
            "max_total_write_bytes": (1, 10_737_418_240),
        }
        for name, (minimum, maximum) in ranges.items():
            _bounded_int(getattr(self, name), f"file_limits.{name}", minimum=minimum, maximum=maximum)
        if self.max_file_read_bytes > self.max_total_read_bytes:
            raise WorkspaceGrantError("grant_read_limit_inconsistent", field="file_limits")
        if self.max_file_write_bytes > self.max_total_write_bytes:
            raise WorkspaceGrantError("grant_write_limit_inconsistent", field="file_limits")

    @classmethod
    def from_mapping(cls, value: object) -> "WorkspaceFileLimits":
        fields = frozenset(
            {
                "max_operations",
                "max_files_per_list",
                "max_file_read_bytes",
                "max_total_read_bytes",
                "max_file_write_bytes",
                "max_total_write_bytes",
            }
        )
        mapping = _exact_mapping(value, fields, "file_limits")
        return cls(**{name: mapping[name] for name in fields})  # type: ignore[arg-type]

    def to_dict(self) -> dict[str, int]:
        return {
            "max_operations": self.max_operations,
            "max_files_per_list": self.max_files_per_list,
            "max_file_read_bytes": self.max_file_read_bytes,
            "max_total_read_bytes": self.max_total_read_bytes,
            "max_file_write_bytes": self.max_file_write_bytes,
            "max_total_write_bytes": self.max_total_write_bytes,
        }


@dataclass(frozen=True)
class WorkspaceModelBudget:
    max_model_calls: int
    max_frontier_calls: int
    max_frontier_tokens: int

    def __post_init__(self) -> None:
        _bounded_int(self.max_model_calls, "model_budget.max_model_calls", minimum=0, maximum=100_000)
        _bounded_int(self.max_frontier_calls, "model_budget.max_frontier_calls", minimum=0, maximum=10_000)
        _bounded_int(self.max_frontier_tokens, "model_budget.max_frontier_tokens", minimum=0, maximum=100_000_000)
        if self.max_frontier_calls > self.max_model_calls:
            raise WorkspaceGrantError("grant_model_limit_inconsistent", field="model_budget")

    @classmethod
    def from_mapping(cls, value: object) -> "WorkspaceModelBudget":
        fields = frozenset({"max_model_calls", "max_frontier_calls", "max_frontier_tokens"})
        mapping = _exact_mapping(value, fields, "model_budget")
        return cls(**{name: mapping[name] for name in fields})  # type: ignore[arg-type]

    def to_dict(self) -> dict[str, int]:
        return {
            "max_model_calls": self.max_model_calls,
            "max_frontier_calls": self.max_frontier_calls,
            "max_frontier_tokens": self.max_frontier_tokens,
        }


@dataclass(frozen=True)
class WorkspaceGrantV1:
    grant_id: str
    workflow_sha256: str
    root_path: str
    root_device: int
    root_inode: int
    read_patterns: tuple[str, ...]
    write_patterns: tuple[str, ...]
    providers: tuple[str, ...]
    content_sharing: str
    file_limits: WorkspaceFileLimits
    model_budget: WorkspaceModelBudget
    created_at_ms: int
    expires_at_ms: int
    revoked_at_ms: int | None = None
    network: str = "none"
    schema_version: int = WORKSPACE_GRANT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != WORKSPACE_GRANT_SCHEMA_VERSION:
            raise WorkspaceGrantError("grant_schema_unsupported", field="schema_version")
        if not isinstance(self.grant_id, str) or not _GRANT_ID.fullmatch(self.grant_id):
            raise WorkspaceGrantError("grant_id_invalid", field="grant_id")
        _digest(self.workflow_sha256, "workflow_sha256")
        if not isinstance(self.root_path, str):
            raise WorkspaceGrantError("grant_root_not_canonical", field="root_path")
        root = Path(self.root_path)
        if not root.is_absolute() or str(root) != os.path.normpath(str(root)):
            raise WorkspaceGrantError("grant_root_not_canonical", field="root_path")
        _bounded_int(self.root_device, "root_device", minimum=0, maximum=2**63 - 1)
        _bounded_int(self.root_inode, "root_inode", minimum=1, maximum=2**64 - 1)
        object.__setattr__(self, "read_patterns", _patterns(self.read_patterns, "read_patterns"))
        object.__setattr__(self, "write_patterns", _patterns(self.write_patterns, "write_patterns"))
        object.__setattr__(self, "providers", _providers(self.providers))
        if not isinstance(self.content_sharing, str) or self.content_sharing not in _CONTENT_SHARING:
            raise WorkspaceGrantError("grant_content_sharing_invalid", field="content_sharing")
        if not isinstance(self.network, str) or self.network != "none":
            raise WorkspaceGrantError("grant_network_forbidden", field="network")
        _bounded_int(self.created_at_ms, "created_at_ms", minimum=0, maximum=2**63 - 1)
        _bounded_int(self.expires_at_ms, "expires_at_ms", minimum=1, maximum=2**63 - 1)
        if not self.created_at_ms < self.expires_at_ms <= self.created_at_ms + MAX_GRANT_LIFETIME_MS:
            raise WorkspaceGrantError("grant_expiry_invalid", field="expires_at_ms")
        if self.revoked_at_ms is not None:
            _bounded_int(self.revoked_at_ms, "revoked_at_ms", minimum=self.created_at_ms, maximum=2**63 - 1)
        if "frontier" not in self.providers and (
            self.model_budget.max_frontier_calls or self.model_budget.max_frontier_tokens
        ):
            raise WorkspaceGrantError("grant_frontier_budget_without_provider", field="model_budget")

    @classmethod
    def create(
        cls,
        root: str | Path,
        *,
        workflow_sha256: str,
        read_patterns: Sequence[str],
        write_patterns: Sequence[str],
        providers: Sequence[str],
        content_sharing: str,
        file_limits: WorkspaceFileLimits,
        model_budget: WorkspaceModelBudget,
        lifetime_ms: int = 24 * 60 * 60 * 1_000,
        now_ms: int | None = None,
        grant_id: str | None = None,
    ) -> "WorkspaceGrantV1":
        raw = Path(root)
        if raw.is_symlink():
            raise WorkspaceGrantError("grant_root_symlink_rejected", field="root")
        try:
            canonical = raw.resolve(strict=True)
            details = canonical.stat()
        except FileNotFoundError as exc:
            raise WorkspaceGrantError("grant_root_missing", field="root") from exc
        except OSError as exc:
            raise WorkspaceGrantError("grant_root_unreadable", field="root") from exc
        if not stat.S_ISDIR(details.st_mode):
            raise WorkspaceGrantError("grant_root_not_directory", field="root")
        created = int(time.time() * 1_000) if now_ms is None else now_ms
        lifetime = _bounded_int(
            lifetime_ms, "lifetime_ms", minimum=1, maximum=MAX_GRANT_LIFETIME_MS
        )
        return cls(
            grant_id=grant_id or f"grant-{uuid4().hex}",
            workflow_sha256=workflow_sha256,
            root_path=str(canonical),
            root_device=details.st_dev,
            root_inode=details.st_ino,
            read_patterns=tuple(read_patterns),
            write_patterns=tuple(write_patterns),
            providers=tuple(providers),
            content_sharing=content_sharing,
            file_limits=file_limits,
            model_budget=model_budget,
            created_at_ms=created,
            expires_at_ms=created + lifetime,
        )

    @classmethod
    def from_mapping(cls, value: object) -> "WorkspaceGrantV1":
        fields = frozenset(
            {
                "schema_version",
                "grant_id",
                "workflow_sha256",
                "root_path",
                "root_device",
                "root_inode",
                "read_patterns",
                "write_patterns",
                "providers",
                "content_sharing",
                "file_limits",
                "model_budget",
                "created_at_ms",
                "expires_at_ms",
                "revoked_at_ms",
                "network",
            }
        )
        mapping = _exact_mapping(value, fields, "")
        return cls(
            schema_version=mapping["schema_version"],  # type: ignore[arg-type]
            grant_id=mapping["grant_id"],  # type: ignore[arg-type]
            workflow_sha256=mapping["workflow_sha256"],  # type: ignore[arg-type]
            root_path=mapping["root_path"],  # type: ignore[arg-type]
            root_device=mapping["root_device"],  # type: ignore[arg-type]
            root_inode=mapping["root_inode"],  # type: ignore[arg-type]
            read_patterns=mapping["read_patterns"],  # type: ignore[arg-type]
            write_patterns=mapping["write_patterns"],  # type: ignore[arg-type]
            providers=mapping["providers"],  # type: ignore[arg-type]
            content_sharing=mapping["content_sharing"],  # type: ignore[arg-type]
            file_limits=WorkspaceFileLimits.from_mapping(mapping["file_limits"]),
            model_budget=WorkspaceModelBudget.from_mapping(mapping["model_budget"]),
            created_at_ms=mapping["created_at_ms"],  # type: ignore[arg-type]
            expires_at_ms=mapping["expires_at_ms"],  # type: ignore[arg-type]
            revoked_at_ms=mapping["revoked_at_ms"],  # type: ignore[arg-type]
            network=mapping["network"],  # type: ignore[arg-type]
        )

    @property
    def root_token(self) -> str:
        material = f"{self.root_device}:{self.root_inode}".encode("ascii")
        return hashlib.sha256(material).hexdigest()

    @property
    def digest(self) -> str:
        return hashlib.sha256(
            json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        ).hexdigest()

    def assert_active(self, workflow_sha256: str, *, now_ms: int | None = None) -> None:
        _digest(workflow_sha256, "workflow_sha256")
        if workflow_sha256 != self.workflow_sha256:
            raise WorkspaceGrantError("grant_workflow_mismatch", field="workflow_sha256")
        current = int(time.time() * 1_000) if now_ms is None else now_ms
        if self.revoked_at_ms is not None:
            raise WorkspaceGrantError("grant_revoked", field="revoked_at_ms")
        if current >= self.expires_at_ms:
            raise WorkspaceGrantError("grant_expired", field="expires_at_ms")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.root_path, flags)
        except FileNotFoundError as exc:
            raise WorkspaceGrantError("grant_root_missing", field="root_path") from exc
        except OSError as exc:
            raise WorkspaceGrantError("grant_root_unreadable", field="root_path") from exc
        try:
            details = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_dev != self.root_device
            or details.st_ino != self.root_inode
        ):
            raise WorkspaceGrantError("grant_root_replaced", field="root_path")

    def revoke(self, *, now_ms: int | None = None) -> "WorkspaceGrantV1":
        revoked = int(time.time() * 1_000) if now_ms is None else now_ms
        if self.revoked_at_ms is not None:
            return self
        return replace(self, revoked_at_ms=revoked)

    def public_summary(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "grant_id": self.grant_id,
            "workflow_sha256": self.workflow_sha256,
            "root_token": self.root_token,
            "read_patterns": list(self.read_patterns),
            "write_patterns": list(self.write_patterns),
            "providers": list(self.providers),
            "content_sharing": self.content_sharing,
            "network": self.network,
            "expires_at_ms": self.expires_at_ms,
            "revoked": self.revoked_at_ms is not None,
            "file_limits": self.file_limits.to_dict(),
            "model_budget": self.model_budget.to_dict(),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "grant_id": self.grant_id,
            "workflow_sha256": self.workflow_sha256,
            "root_path": self.root_path,
            "root_device": self.root_device,
            "root_inode": self.root_inode,
            "read_patterns": list(self.read_patterns),
            "write_patterns": list(self.write_patterns),
            "providers": list(self.providers),
            "content_sharing": self.content_sharing,
            "file_limits": self.file_limits.to_dict(),
            "model_budget": self.model_budget.to_dict(),
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "revoked_at_ms": self.revoked_at_ms,
            "network": self.network,
        }


__all__ = [
    "MAX_GRANT_LIFETIME_MS",
    "WORKSPACE_GRANT_SCHEMA_VERSION",
    "WorkspaceFileLimits",
    "WorkspaceGrantError",
    "WorkspaceGrantV1",
    "WorkspaceModelBudget",
]
