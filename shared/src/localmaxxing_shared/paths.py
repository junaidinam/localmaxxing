from __future__ import annotations

from pathlib import Path

from .project_layout import ProjectLayout


def generated_app_cache_root(project_root: Path | None = None) -> Path:
    """Return the selected project's immutable generated-app cache root."""

    return ProjectLayout.from_root(project_root or Path.cwd()).generated_app_cache


def generated_app_runtime_root(project_root: Path | None = None) -> Path:
    """Return the selected project's generated-app process-session root."""

    return ProjectLayout.from_root(project_root or Path.cwd()).generated_app_runtime


def generated_app_data_root(project_root: Path | None = None) -> Path:
    """Return the selected project's persistent generated-application data root."""

    return ProjectLayout.from_root(project_root or Path.cwd()).generated_app_data
