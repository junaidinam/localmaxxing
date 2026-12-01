"""Read-only, closed identity of this process's Python and SQLite dependencies.

Only an in-memory database is opened. No paths, environment, project records or
timestamps enter the receipt. This describes loaded code, not a filename's claim.
SQLite policy: https://www.sqlite.org/wal.html section 11 (WAL-reset fix).
Passing this minimum dependency policy does not qualify a product release.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path
import re
import struct
import sys
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = 1
KIND = "localmaxxing_runtime_dependency_identity"
POLICY = "python-3.11-3.13-sqlite-wal-reset-fixed-v1"
MAX_RECEIPT_BYTES = 65_536
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_SOURCE_ID = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [0-9a-f]{40,64}(?:alt[0-9]+)?$")


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _version(value: str) -> tuple[int, int, int] | None:
    match = _VERSION.fullmatch(value) if isinstance(value, str) else None
    return tuple(map(int, match.groups())) if match else None


def sqlite_has_wal_reset_fix(version: str) -> bool:
    """Accept upstream fixed versions and the two explicitly documented branches."""
    parts = _version(version)
    return bool(parts and (parts >= (3, 51, 3)
                          or parts[:2] == (3, 44) and parts[2] >= 6
                          or parts[:2] == (3, 50) and parts[2] >= 7))


def _file_digest(path: object) -> str:
    try:
        selected = Path(path).resolve(strict=True)
        if not selected.is_file():
            return ""
        digest = hashlib.sha256()
        with selected.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, TypeError, ValueError, RuntimeError):
        return ""


def _reasons(value: Mapping[str, Any]) -> list[str]:
    python, sqlite, host = value["python"], value["sqlite"], value["platform"]
    reasons = []
    version = _version(python["version"])
    if python["implementation"] != "CPython" or version is None or not (3, 11, 0) <= version < (3, 14, 0):
        reasons.append("python_version_unqualified")
    if not _DIGEST.fullmatch(python["executable_sha256"]):
        reasons.append("python_executable_identity_missing")
    if not sqlite_has_wal_reset_fix(sqlite["version"]):
        reasons.append("sqlite_wal_reset_fix_unqualified")
    if not _SOURCE_ID.fullmatch(sqlite["source_id"]):
        reasons.append("sqlite_source_identity_missing")
    if not sqlite["compile_options"]:
        reasons.append("sqlite_compile_options_missing")
    if not _DIGEST.fullmatch(sqlite["module_sha256"]):
        reasons.append("sqlite_module_identity_missing")
    if host["system"] not in {"Darwin", "Linux", "Windows"} or not host["machine"] or host["pointer_bits"] not in {32, 64}:
        reasons.append("platform_identity_unqualified")
    return reasons


def collect_runtime_dependency_identity() -> dict[str, Any]:
    sqlite = {"version": "", "source_id": "", "compile_options": [], "module_sha256": ""}
    try:
        import sqlite3
        import _sqlite3
        with sqlite3.connect(":memory:") as connection:
            sqlite["version"], sqlite["source_id"] = connection.execute(
                "SELECT sqlite_version(), sqlite_source_id()"
            ).fetchone()
            sqlite["compile_options"] = sorted({row[0] for row in connection.execute("PRAGMA compile_options")})
        sqlite["module_sha256"] = _file_digest(getattr(_sqlite3, "__file__", None))
    except (ImportError, OSError, ValueError):
        pass
    except Exception:
        # Identity failure is represented as unqualified; exception text may
        # contain local paths and never belongs in the receipt.
        sqlite = {"version": "", "source_id": "", "compile_options": [], "module_sha256": ""}
    value = {
        "schema_version": SCHEMA_VERSION, "kind": KIND,
        "python": {"implementation": platform.python_implementation(),
                   "version": platform.python_version(),
                   "executable_sha256": _file_digest(sys.executable),
                   "frozen": bool(getattr(sys, "frozen", False))},
        "sqlite": sqlite,
        "platform": {"system": platform.system(), "machine": platform.machine(),
                     "pointer_bits": struct.calcsize("P") * 8},
    }
    reasons = _reasons(value)
    value["policy"] = {"id": POLICY, "qualified": not reasons, "reasons": reasons}
    value["identity_sha256"] = hashlib.sha256(_canonical(value)).hexdigest()
    return validate_runtime_dependency_identity(value)


def validate_runtime_dependency_identity(
    value: object, *, require_qualified: bool = False, require_frozen: bool = False,
    expected_executable_sha256: str | None = None,
) -> dict[str, Any]:
    """Reject malformed/tampered/self-asserted qualification and stale binaries."""
    def closed(item: object, keys: set[str]) -> None:
        if not isinstance(item, dict) or set(item) != keys:
            raise ValueError("runtime_dependency_identity_invalid")
    closed(value, {"schema_version", "kind", "python", "sqlite", "platform", "policy", "identity_sha256"})
    if type(value["schema_version"]) is not int or value["schema_version"] != SCHEMA_VERSION or value["kind"] != KIND:
        raise ValueError("runtime_dependency_identity_version_invalid")
    closed(value["python"], {"implementation", "version", "executable_sha256", "frozen"})
    closed(value["sqlite"], {"version", "source_id", "compile_options", "module_sha256"})
    closed(value["platform"], {"system", "machine", "pointer_bits"})
    closed(value["policy"], {"id", "qualified", "reasons"})
    for group, keys in (("python", ("implementation", "version", "executable_sha256")),
                        ("sqlite", ("version", "source_id", "module_sha256")),
                        ("platform", ("system", "machine"))):
        if any(not isinstance(value[group][key], str) or len(value[group][key]) > 256 for key in keys):
            raise ValueError("runtime_dependency_identity_invalid")
    if type(value["python"]["frozen"]) is not bool or type(value["platform"]["pointer_bits"]) is not int:
        raise ValueError("runtime_dependency_identity_invalid")
    options = value["sqlite"]["compile_options"]
    if (not isinstance(options, list) or len(options) > 256
            or any(not isinstance(item, str) or not item or len(item) > 256 or not item.isascii() or not item.isprintable() for item in options)
            or sorted(set(options)) != options):
        raise ValueError("runtime_dependency_compile_options_invalid")
    reasons = _reasons(value)
    if value["policy"] != {"id": POLICY, "qualified": not reasons, "reasons": reasons} or type(value["policy"]["qualified"]) is not bool:
        raise ValueError("runtime_dependency_policy_mismatch")
    digest = hashlib.sha256(_canonical({k: v for k, v in value.items() if k != "identity_sha256"})).hexdigest()
    if value["identity_sha256"] != digest or len(_canonical(value)) > MAX_RECEIPT_BYTES:
        raise ValueError("runtime_dependency_identity_digest_mismatch")
    if require_qualified and reasons:
        raise ValueError("runtime_dependencies_unqualified")
    if require_frozen and value["python"]["frozen"] is not True:
        raise ValueError("runtime_dependency_packaged_process_required")
    if expected_executable_sha256 is not None:
        if (not isinstance(expected_executable_sha256, str)
                or not _DIGEST.fullmatch(expected_executable_sha256)
                or value["python"]["executable_sha256"] != expected_executable_sha256):
            raise ValueError("runtime_dependency_executable_mismatch")
    return json.loads(_canonical(value))


def dependency_identity_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Describe this process's loaded Python and SQLite; read-only.")
    parser.add_argument("--json", action="store_true", help="Emit the closed JSON receipt (also the default).")
    parser.parse_args(argv)
    sys.stdout.write(_canonical(collect_runtime_dependency_identity()).decode("ascii") + "\n")
    return 0
