"""Read-only product bundle hashing shared by packaging and installed admission.

The canonical records preserve the macOS build manifest's schema-1 identity.
No application is launched and no signature or release qualification is implied.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any


# A running Studio re-enters this for every native host selection. Reading
# both app trees each time kept one worker in file reads long enough to pin
# the check lane. The stat token is the whole tree, so a changed byte still
# misses the cache.
_DIGEST_CACHE: dict[tuple[Any, ...], str] = {}


def _bundle_stat_token(bundle: Path, bundle_root: Path) -> tuple[Any, ...]:
    token: list[Any] = []
    for path in sorted(bundle.rglob("*"), key=lambda item: item.as_posix()):
        metadata = path.lstat()
        token.append((
            path.relative_to(bundle).as_posix(),
            metadata.st_mode,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ino,
            metadata.st_dev,
        ))
        if len(token) > 50_000:
            raise ValueError("product_bundle_limit")
    return (str(bundle_root), tuple(token))


def product_bundle_digest(bundle: Path) -> str:
    bundle = Path(bundle)
    if not bundle.is_absolute() or bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("product_bundle_unsafe")
    bundle_root = bundle.resolve(strict=True)
    token = _bundle_stat_token(bundle, bundle_root)
    cached = _DIGEST_CACHE.get(token)
    if cached is not None:
        return cached
    records: list[dict[str, Any]] = []
    total = 0
    for path in sorted(bundle.rglob("*"), key=lambda item: item.as_posix()):
        metadata = path.lstat()
        relative = path.relative_to(bundle).as_posix()
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if stat.S_ISLNK(metadata.st_mode):
            target = os.readlink(path)
            if os.path.isabs(target):
                raise ValueError("product_bundle_symlink_escape")
            try:
                path.resolve(strict=True).relative_to(bundle_root)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError("product_bundle_symlink_escape") from exc
            records.append({"path": relative, "kind": "symlink",
                "mode": stat.S_IMODE(metadata.st_mode), "size_bytes": metadata.st_size,
                "target": target, "sha256": hashlib.sha256(target.encode("utf-8")).hexdigest()})
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("product_bundle_entry_unsafe")
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            before = os.fstat(handle.fileno())
            while chunk := handle.read(1024 * 1024):
                total += len(chunk)
                if total > 2 * 1024 * 1024 * 1024:
                    raise ValueError("product_bundle_limit")
                digest.update(chunk)
            after = os.fstat(handle.fileno())
        def stable(item: os.stat_result) -> tuple[int, ...]:
            return (item.st_dev, item.st_ino, item.st_mode, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if stable(metadata) != stable(before) or stable(before) != stable(after) or stable(after) != stable(path.lstat()):
            raise ValueError("product_bundle_changed_during_hash")
        records.append({"path": relative, "mode": stat.S_IMODE(metadata.st_mode),
            "size_bytes": metadata.st_size, "sha256": digest.hexdigest()})
    raw = (json.dumps(records, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    value = hashlib.sha256(raw).hexdigest()
    _DIGEST_CACHE[token] = value
    return value
