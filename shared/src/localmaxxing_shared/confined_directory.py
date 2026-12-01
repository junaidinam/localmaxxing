"""No-follow directory lookup/creation beneath a selected project root.

This POSIX primitive never follows a project-relative link. Callers must still
use confined I/O for files: a returned Path is not enduring filesystem authority.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat


def confined_directory(root: Path, relative: Path | str, *, create: bool = False) -> Path:
    selected = Path(root).resolve(strict=True)
    relative = Path(relative)
    if relative.is_absolute() or not relative.parts or any(part in {"..", "."} for part in relative.parts):
        raise ValueError("confined_directory_relative_path_required")
    if os.name == "nt" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        # Windows lacks durable dir_fd / O_NOFOLLOW confinement. Reject links and
        # keep the resolved path under the selected root with Path semantics.
        current = selected
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("confined_directory_ancestor_changed")
            if current.exists():
                info = current.lstat()
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError("confined_directory_ancestor_changed")
            elif create:
                current.mkdir(mode=0o700)
            else:
                return selected / relative
        try:
            (selected / relative).resolve(strict=True).relative_to(selected)
        except (OSError, ValueError) as exc:
            raise ValueError("confined_directory_root_changed") from exc
        return selected / relative
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptors: list[int] = []
    links: list[tuple[int, str, int]] = []
    created: list[tuple[int, str, tuple[int, int]]] = []

    def identity(info):
        return info.st_dev, info.st_ino

    def validate():
        if identity(selected.stat()) != identity(os.fstat(descriptors[0])):
            raise ValueError("confined_directory_root_changed")
        for parent, name, child in links:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode) or identity(info) != identity(os.fstat(child)):
                raise ValueError("confined_directory_ancestor_changed")

    try:
        descriptors.append(os.open(selected, flags))
        for part in relative.parts:
            validate()
            parent = descriptors[-1]
            made = False
            try:
                child = os.open(part, flags, dir_fd=parent)
            except FileNotFoundError:
                if not create:
                    validate()
                    return selected / relative
                validate()
                try:
                    os.mkdir(part, mode=0o700, dir_fd=parent)
                    made = True
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=parent)
            descriptors.append(child)
            links.append((parent, part, child))
            if made:
                created.append((parent, part, identity(os.fstat(child))))
                os.fsync(parent)
            validate()
        return selected / relative
    except BaseException:
        # Remove only our still-identical empty creations if an ancestor moved.
        # Never remove an existing entry or another writer's replacement/data.
        for parent, name, expected in reversed(created):
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and identity(info) == expected:
                    os.rmdir(name, dir_fd=parent)
                    os.fsync(parent)
            except OSError:
                pass  # Preserve nonempty/replaced evidence; original error wins.
        raise
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
