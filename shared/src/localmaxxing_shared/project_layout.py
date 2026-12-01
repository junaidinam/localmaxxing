from __future__ import annotations

"""Canonical project-root storage layout and path confinement.

LocalMaxxing has one durable filesystem authority: the user-selected project
folder.  This module gives every writer the same boring, inspectable mapping
from that root to inputs, planning records, generated source, runtime state,
persistent generated-application data, and user-facing outputs.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePath
import stat
from typing import Final


PROJECT_LAYOUT_VERSION: Final[int] = 1
PROJECT_CONFIG_FILENAME: Final[str] = "localmaxxing.toml"
PROJECT_PRODUCT_KIND_SCHEMA_VERSION: Final[int] = 1
PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW: Final[str] = "local_workflow"
PROJECT_PRODUCT_KIND_GENERATED_APP: Final[str] = "generated_app"
SUPPORTED_PROJECT_PRODUCT_KINDS: Final[frozenset[str]] = frozenset(
    {
        PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW,
        PROJECT_PRODUCT_KIND_GENERATED_APP,
    }
)
PROJECT_ROOT_MARKERS: Final[tuple[Path, ...]] = (
    Path(PROJECT_CONFIG_FILENAME),
    Path("project-inputs/project.json"),
    Path("atlas"),
    Path("work/localmaxxing-app.json"),
)
_PROJECT_PRODUCT_RECORD = Path("project-inputs/project.json")
_MAX_PROJECT_PRODUCT_RECORD_BYTES: Final[int] = 1_048_576
_WORKFLOW_PRODUCT_IDENTITY_MARKERS: Final[tuple[Path, ...]] = (
    Path("workflow/authoring-request.json"),
    Path("runs/localmaxxing/workflow-authoring/parent.json"),
)


class ProjectLayoutError(ValueError):
    """A selected root or derived path violates the storage contract."""

    def __init__(self, reason: str, *, path: Path | None = None) -> None:
        self.reason = reason
        self.path = path
        detail = f": {path}" if path is not None else ""
        super().__init__(f"{reason}{detail}")


@dataclass(frozen=True, slots=True)
class ProjectProductKind:
    """One canonical, provenance-bearing project-family decision."""

    product_kind: str
    schema_version: int | None
    explicit: bool
    source: str

    def __post_init__(self) -> None:
        if self.product_kind not in SUPPORTED_PROJECT_PRODUCT_KINDS:
            raise ProjectLayoutError("project_product_kind_unsupported")
        if type(self.explicit) is not bool:
            raise ProjectLayoutError("project_product_kind_explicit_invalid")
        if self.explicit:
            if (
                type(self.schema_version) is not int
                or self.schema_version != PROJECT_PRODUCT_KIND_SCHEMA_VERSION
            ):
                raise ProjectLayoutError(
                    "project_product_schema_version_unsupported"
                )
            if self.source != "project_record":
                raise ProjectLayoutError("project_product_kind_source_invalid")
            return
        if (
            self.product_kind != PROJECT_PRODUCT_KIND_GENERATED_APP
            or (
                self.schema_version is not None
                and (
                    type(self.schema_version) is not int
                    or self.schema_version
                    != PROJECT_PRODUCT_KIND_SCHEMA_VERSION
                )
            )
            or self.source != "legacy_missing"
        ):
            raise ProjectLayoutError("project_product_kind_legacy_invalid")

    @property
    def is_local_workflow(self) -> bool:
        return self.product_kind == PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW

    @property
    def is_generated_app(self) -> bool:
        return self.product_kind == PROJECT_PRODUCT_KIND_GENERATED_APP


@dataclass(frozen=True)
class ProjectLayout:
    """Typed root-relative paths for one selected LocalMaxxing project."""

    root: Path

    @classmethod
    def from_root(
        cls,
        root: str | os.PathLike[str],
        *,
        create: bool = False,
    ) -> "ProjectLayout":
        selected = Path(root).expanduser()
        if not selected.is_absolute():
            selected = selected.resolve()
        if create and not selected.exists():
            selected.mkdir(parents=True, exist_ok=False)
        try:
            metadata = selected.lstat()
        except OSError as exc:
            raise ProjectLayoutError(
                "project_root_unavailable",
                path=selected,
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ProjectLayoutError("project_root_symlink", path=selected)
        if not stat.S_ISDIR(metadata.st_mode):
            raise ProjectLayoutError("project_root_directory_required", path=selected)
        try:
            canonical = selected.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ProjectLayoutError(
                "project_root_unavailable",
                path=selected,
            ) from exc
        if (canonical / ".localmaxxing-restore-incomplete").exists():
            raise ProjectLayoutError("project_restore_incomplete", path=canonical)
        return cls(root=canonical)

    @property
    def config(self) -> Path:
        return self.root / PROJECT_CONFIG_FILENAME

    @property
    def inputs(self) -> Path:
        return self.root / "project-inputs"

    @property
    def atlas(self) -> Path:
        return self.root / "atlas"

    @property
    def work(self) -> Path:
        return self.root / "work"

    @property
    def data(self) -> Path:
        return self.root / "data"

    @property
    def generated_app_data(self) -> Path:
        return self.data / "generated-apps"

    @property
    def runtime(self) -> Path:
        return self.root / "runs" / "localmaxxing"

    @property
    def runtime_db(self) -> Path:
        return self.runtime / "run.db"

    @property
    def daemon(self) -> Path:
        return self.runtime / "daemon"

    @property
    def sessions(self) -> Path:
        return self.runtime / "sessions"

    @property
    def logs(self) -> Path:
        return self.runtime / "logs"

    @property
    def storage(self) -> Path:
        return self.runtime / "storage"

    @property
    def toolchains(self) -> Path:
        return self.runtime / "cache" / "toolchains"

    @property
    def scratch(self) -> Path:
        return self.runtime / "scratch"

    @property
    def provider_state(self) -> Path:
        return self.runtime / "providers"

    @property
    def rollbacks(self) -> Path:
        return self.runtime / "rollbacks"

    @property
    def patches(self) -> Path:
        return self.runtime / "patches"

    @property
    def worktrees(self) -> Path:
        return self.runtime / "worktrees"

    @property
    def sandboxes(self) -> Path:
        return self.runtime / "sandboxes"

    @property
    def generated_app_cache(self) -> Path:
        return self.runtime / "cache" / "generated-apps"

    @property
    def generated_app_runtime(self) -> Path:
        return self.runtime / "runtime" / "generated-apps"

    @property
    def outputs(self) -> Path:
        return self.root / "outputs"

    @property
    def deliverables(self) -> Path:
        return self.outputs / "deliverables"

    @property
    def exports(self) -> Path:
        return self.outputs / "exports"

    @property
    def reports(self) -> Path:
        return self.outputs / "reports"

    def resolve(
        self,
        relative: str | os.PathLike[str],
        *,
        allow_root: bool = False,
    ) -> Path:
        """Resolve a relative path without permitting a root or symlink escape."""

        raw = os.fspath(relative)
        if not raw or raw.startswith("~"):
            raise ProjectLayoutError("project_relative_path_required")
        candidate_path = Path(raw)
        if candidate_path.is_absolute():
            raise ProjectLayoutError(
                "absolute_project_path_rejected",
                path=candidate_path,
            )
        if any(part == ".." for part in PurePath(raw).parts):
            raise ProjectLayoutError(
                "project_parent_traversal",
                path=candidate_path,
            )
        candidate = self.root / candidate_path
        self._reject_existing_symlink_chain(candidate)
        try:
            resolved = candidate.resolve(strict=False)
            relative_result = resolved.relative_to(self.root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ProjectLayoutError(
                "project_path_escape",
                path=candidate,
            ) from exc
        if not allow_root and relative_result == Path("."):
            raise ProjectLayoutError("project_child_path_required", path=candidate)
        return resolved

    def relative(self, path: str | os.PathLike[str]) -> str:
        selected = Path(path)
        try:
            resolved = selected.resolve(strict=False)
            relative = resolved.relative_to(self.root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ProjectLayoutError(
                "project_path_escape",
                path=selected,
            ) from exc
        return relative.as_posix()

    def ensure_runtime_layout(self) -> None:
        """Create only the standard operational directories beneath this root."""

        for path in (
            self.runtime,
            self.daemon,
            self.sessions,
            self.logs,
        ):
            self._mkdir_confined(path)

    def ensure_project_layout(self) -> None:
        """Create the canonical top-level project directories."""

        for path in (
            self.inputs,
            self.atlas,
            self.work,
            self.data,
            self.runtime,
            self.outputs,
        ):
            self._mkdir_confined(path)

    def _mkdir_confined(self, path: Path) -> None:
        self.relative(path)
        path.mkdir(parents=True, exist_ok=True)
        self._reject_existing_symlink_chain(path)

    def _reject_existing_symlink_chain(self, candidate: Path) -> None:
        try:
            relative = candidate.relative_to(self.root)
        except ValueError as exc:
            raise ProjectLayoutError(
                "project_path_escape",
                path=candidate,
            ) from exc
        current = self.root
        for part in relative.parts:
            current = current / part
            try:
                metadata = current.lstat()
            except FileNotFoundError:
                break
            except OSError as exc:
                raise ProjectLayoutError(
                    "project_path_unavailable",
                    path=current,
                ) from exc
            if stat.S_ISLNK(metadata.st_mode):
                raise ProjectLayoutError(
                    "project_path_symlink",
                    path=current,
                )


def read_project_product_kind(
    root: str | os.PathLike[str],
    *,
    allow_legacy_missing: bool = False,
) -> ProjectProductKind:
    """Read the explicit project family, with one opt-in legacy migration path.

    The strict default never infers a family from idea text, task files, or
    generated artifacts.  ``allow_legacy_missing`` recognizes only a valid
    historical project record with no ``product_kind`` key, and classifies it
    as compatibility generated-app work with explicit provenance.
    """

    layout = ProjectLayout.from_root(root)
    record_path = layout.resolve(_PROJECT_PRODUCT_RECORD)
    try:
        metadata = record_path.lstat()
    except FileNotFoundError as exc:
        reason = (
            "project_product_record_missing_with_workflow_identity"
            if _workflow_product_identity_present(layout)
            else "project_product_record_missing"
        )
        raise ProjectLayoutError(
            reason,
            path=record_path,
        ) from exc
    except OSError as exc:
        raise ProjectLayoutError(
            "project_product_record_unavailable",
            path=record_path,
        ) from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise ProjectLayoutError(
            "project_product_record_invalid",
            path=record_path,
        )
    if metadata.st_size > _MAX_PROJECT_PRODUCT_RECORD_BYTES:
        raise ProjectLayoutError(
            "project_product_record_too_large",
            path=record_path,
        )
    try:
        encoded = record_path.read_bytes()
        if len(encoded) > _MAX_PROJECT_PRODUCT_RECORD_BYTES:
            raise ProjectLayoutError(
                "project_product_record_too_large",
                path=record_path,
            )
        value = json.loads(
            encoded.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except ProjectLayoutError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ProjectLayoutError(
            "project_product_record_invalid",
            path=record_path,
        ) from exc
    if not isinstance(value, dict):
        raise ProjectLayoutError(
            "project_product_record_invalid",
            path=record_path,
        )

    schema_version = _project_product_schema_version(
        value,
        required="product_kind" in value,
        path=record_path,
    )
    if "product_kind" not in value:
        if not allow_legacy_missing:
            raise ProjectLayoutError(
                "project_product_kind_missing",
                path=record_path,
            )
        return ProjectProductKind(
            product_kind=PROJECT_PRODUCT_KIND_GENERATED_APP,
            schema_version=schema_version,
            explicit=False,
            source="legacy_missing",
        )

    product_kind = value["product_kind"]
    if not isinstance(product_kind, str) or not product_kind:
        raise ProjectLayoutError(
            "project_product_kind_invalid",
            path=record_path,
        )
    if product_kind not in SUPPORTED_PROJECT_PRODUCT_KINDS:
        raise ProjectLayoutError(
            "project_product_kind_unsupported",
            path=record_path,
        )
    return ProjectProductKind(
        product_kind=product_kind,
        schema_version=schema_version,
        explicit=True,
        source="project_record",
    )


def _workflow_product_identity_present(layout: ProjectLayout) -> bool:
    """Keep deletion of the canonical family record fail-closed.

    These are protocol identity records written by workflow project creation,
    not artifact or idea-text heuristics.  Their only purpose here is to stop a
    deleted ``project.json`` from being reinterpreted as an uninitialized
    compatibility project.
    """

    return any(
        (layout.root / marker).exists() or (layout.root / marker).is_symlink()
        for marker in _WORKFLOW_PRODUCT_IDENTITY_MARKERS
    )


def _project_product_schema_version(
    record: dict[str, object],
    *,
    required: bool,
    path: Path,
) -> int | None:
    if "schema_version" not in record:
        if required:
            raise ProjectLayoutError(
                "project_product_schema_version_missing",
                path=path,
            )
        return None
    value = record["schema_version"]
    if type(value) is not int:
        raise ProjectLayoutError(
            "project_product_schema_version_invalid",
            path=path,
        )
    if value != PROJECT_PRODUCT_KIND_SCHEMA_VERSION:
        raise ProjectLayoutError(
            "project_product_schema_version_unsupported",
            path=path,
        )
    return value


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate_project_product_record_key")
        value[key] = item
    return value


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"invalid_project_product_record_constant:{value}")


def discover_project_root(path: str | os.PathLike[str]) -> Path:
    """Find the owning project for an artifact, falling back to its directory."""

    selected = Path(path).expanduser().resolve()
    start = selected if selected.is_dir() else selected.parent
    for candidate in (start, *start.parents):
        if any((candidate / marker).exists() for marker in PROJECT_ROOT_MARKERS):
            return ProjectLayout.from_root(candidate).root
    return ProjectLayout.from_root(start).root


__all__ = [
    "PROJECT_CONFIG_FILENAME",
    "PROJECT_LAYOUT_VERSION",
    "PROJECT_PRODUCT_KIND_GENERATED_APP",
    "PROJECT_PRODUCT_KIND_LOCAL_WORKFLOW",
    "PROJECT_PRODUCT_KIND_SCHEMA_VERSION",
    "PROJECT_ROOT_MARKERS",
    "ProjectLayout",
    "ProjectLayoutError",
    "ProjectProductKind",
    "SUPPORTED_PROJECT_PRODUCT_KINDS",
    "discover_project_root",
    "read_project_product_kind",
]
