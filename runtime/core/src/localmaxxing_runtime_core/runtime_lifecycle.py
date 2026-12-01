from __future__ import annotations

"""Independent Runtime storage and removal planning."""

from dataclasses import dataclass
import os
from pathlib import Path
import re


_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")


class RuntimeLifecycleError(ValueError):
    pass


@dataclass(frozen=True)
class RuntimeStorageLayout:
    effective_app_identity: str
    settings: Path
    data: Path
    cache: Path
    logs: Path
    crashes: Path
    backups: Path

    @classmethod
    def macos(cls, home: Path, effective_app_identity: str) -> "RuntimeStorageLayout":
        _identity(effective_app_identity)
        root = home.resolve(strict=True)
        support = root / "Library/Application Support/LocalMaxxing Runtime"
        cache = root / "Library/Caches/LocalMaxxing Runtime"
        logs = root / "Library/Logs/LocalMaxxing Runtime"
        return cls(
            effective_app_identity=effective_app_identity,
            settings=support / "apps" / effective_app_identity / "settings",
            data=support / "apps" / effective_app_identity / "data",
            cache=cache / "apps" / effective_app_identity,
            logs=logs / "apps" / effective_app_identity / "logs",
            crashes=logs / "apps" / effective_app_identity / "crashes",
            backups=support / "apps" / effective_app_identity / "backups",
        )

    @classmethod
    def windows(
        cls,
        local_app_data: Path,
        effective_app_identity: str,
    ) -> "RuntimeStorageLayout":
        _identity(effective_app_identity)
        root = local_app_data.resolve(strict=True)
        product = root / "LocalMaxxing Runtime"
        return cls(
            effective_app_identity=effective_app_identity,
            settings=product / "apps" / effective_app_identity / "settings",
            data=product / "apps" / effective_app_identity / "data",
            cache=product / "cache" / "apps" / effective_app_identity,
            logs=product / "logs" / "apps" / effective_app_identity / "logs",
            crashes=product / "logs" / "apps" / effective_app_identity / "crashes",
            backups=product / "apps" / effective_app_identity / "backups",
        )

    def prepare(self) -> None:
        for destination in (
            self.settings,
            self.data,
            self.cache,
            self.logs,
            self.crashes,
            self.backups,
        ):
            _private_parents(destination)


@dataclass(frozen=True)
class RuntimeRemovalPlan:
    action: str
    remove: tuple[Path, ...]
    retain: tuple[Path, ...]
    confirmation: str


def uninstall_plan(
    *,
    product_binaries: tuple[Path, ...],
    layout: RuntimeStorageLayout,
) -> RuntimeRemovalPlan:
    """Plan binary removal while retaining every generated-app data class."""

    binaries = tuple(_absolute(path) for path in product_binaries)
    return RuntimeRemovalPlan(
        action="uninstall",
        remove=binaries,
        retain=(
            layout.settings,
            layout.data,
            layout.cache,
            layout.logs,
            layout.crashes,
            layout.backups,
        ),
        confirmation="",
    )


def delete_app_data_plan(
    layout: RuntimeStorageLayout,
    *,
    confirmation: str,
) -> RuntimeRemovalPlan:
    expected = f"delete:{layout.effective_app_identity}"
    if confirmation != expected:
        raise RuntimeLifecycleError("runtime_data_delete_confirmation_required")
    return RuntimeRemovalPlan(
        action="delete-app-data",
        remove=(
            layout.settings,
            layout.data,
            layout.cache,
            layout.logs,
            layout.crashes,
            layout.backups,
        ),
        retain=(),
        confirmation=expected,
    )


def _identity(value: str) -> None:
    if not _IDENTITY.fullmatch(value):
        raise RuntimeLifecycleError("runtime_identity_invalid")


def _absolute(path: Path) -> Path:
    selected = path.expanduser().absolute()
    if not selected.is_absolute():
        raise RuntimeLifecycleError("runtime_binary_path_invalid")
    return selected


def _private_parents(destination: Path) -> None:
    current = Path(destination.anchor)
    for part in destination.parts[1:]:
        current = current / part
        if current.exists() and current.is_symlink():
            raise RuntimeLifecycleError("runtime_storage_symlink_forbidden")
        current.mkdir(exist_ok=True, mode=0o700)
    os.chmod(destination, 0o700)


__all__ = [
    "RuntimeLifecycleError",
    "RuntimeRemovalPlan",
    "RuntimeStorageLayout",
    "delete_app_data_plan",
    "uninstall_plan",
]
