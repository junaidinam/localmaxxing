"""Host installation of packages declared by a generated application.

The model never receives pip or npm. Requirements stay in the application.
An install failure is a receipt, and this module does not edit or delete them.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

_PYTHON_REQUIREMENT = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?(?:[<>=!~]=?[A-Za-z0-9.*?_,]+)?$"
)
_NODE_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_NODE_VERSION = re.compile(r"^[A-Za-z0-9.*?^~<>=\s|+-]+$")
_FORBIDDEN = ("/", "\\", " ", ";", "&", "|", "$", "`", "\n", "..", "git+", "http:", "https:", "file:", "link:")
_MAX_REQUIREMENTS = 32
_MAX_LENGTH = 200

Runner = Callable[[list[str], Path, int], subprocess.CompletedProcess[str]]


def distribution_name(requirement: str) -> str:
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", requirement or "")
    if not match:
        return ""
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def python_requirement_allowed(requirement: str) -> bool:
    text = str(requirement or "").strip()
    if not text or len(text) > _MAX_LENGTH or any(token in text.lower() for token in _FORBIDDEN):
        return False
    return _PYTHON_REQUIREMENT.fullmatch(text) is not None


def node_requirement_allowed(name: str, version: str) -> bool:
    package = str(name or "").strip()
    pin = str(version or "").strip()
    if not package or not pin or len(package) > _MAX_LENGTH or len(pin) > _MAX_LENGTH:
        return False
    if any(token in package.lower() or token in pin.lower() for token in _FORBIDDEN):
        return False
    return _NODE_NAME.fullmatch(package) is not None and _NODE_VERSION.fullmatch(pin) is not None


def declared_requirements(root: Path) -> dict[str, Any]:
    """Read installable Python and Node requirements. Illegal rows are rejected, not removed."""
    python: list[str] = []
    node: list[dict[str, str]] = []
    rejected: list[str] = []
    errors: list[str] = []
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            import tomllib
            payload = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            project = payload.get("project") if isinstance(payload, dict) else {}
            dependencies = project.get("dependencies") if isinstance(project, dict) else []
            if isinstance(dependencies, list):
                for item in dependencies:
                    text = str(item).strip()
                    if not text:
                        continue
                    if python_requirement_allowed(text):
                        python.append(text)
                    else:
                        rejected.append(text)
            elif dependencies is not None:
                errors.append("project.dependencies must be a list")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            errors.append("pyproject.toml is invalid: " + type(exc).__name__)
    package_json = root / "package.json"
    if package_json.is_file():
        try:
            payload = json.loads(package_json.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                errors.append("package.json must be an object")
            else:
                for field in ("dependencies", "devDependencies"):
                    rows = payload.get(field) or {}
                    if rows is None:
                        continue
                    if not isinstance(rows, dict):
                        errors.append(field + " must be an object")
                        continue
                    for name, version in rows.items():
                        pin = version if isinstance(version, str) else ""
                        if node_requirement_allowed(str(name), pin):
                            node.append({"name": str(name), "version": pin})
                        elif str(name).strip() or pin:
                            rejected.append(str(name) + "@" + pin)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            errors.append("package.json is invalid")
    if len(python) + len(node) > _MAX_REQUIREMENTS:
        errors.append("too many requirements")
    return {"python": python, "node": node, "rejected": rejected, "errors": errors}


def site_packages(env_dir: Path) -> str:
    lib = env_dir / "lib"
    if not lib.is_dir():
        return ""
    found = [path for path in sorted(lib.glob("python*/site-packages")) if path.is_dir()]
    return os.pathsep.join(str(path) for path in found)


def env_python(env_dir: Path) -> Path | None:
    candidate = env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return candidate if candidate.is_file() else None


def install_declared(
    root: Path,
    *,
    env_dir: Path,
    runner: Runner | None = None,
    timeout: int = 180,
) -> dict[str, Any]:
    """Install the application's own requirements into env_dir.

    A matching receipt skips the installer. Failure leaves the declaration files untouched.
    """
    declared = declared_requirements(root)
    if declared["rejected"] or declared["errors"]:
        return {"status": "failed", "reason": "requirement_rejected", **declared}
    if not declared["python"] and not declared["node"]:
        return {"status": "absent", **declared}
    identity = hashlib.sha256(json.dumps(
        {"python": declared["python"], "node": declared["node"]}, sort_keys=True).encode()).hexdigest()
    receipt_path = env_dir / "install-receipt.json"
    python = env_python(env_dir)
    try:
        previous = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path.is_file() else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        previous = {}
    node_present = not declared["node"] or (root / "node_modules").is_dir()
    python_present = not declared["python"] or python is not None
    if (previous.get("identity") == identity and previous.get("status") == "installed"
            and node_present and python_present):
        return {"status": "unchanged", "identity": identity, **declared}
    execute = runner or _run
    env_dir.mkdir(parents=True, exist_ok=True)
    if declared["python"]:
        if python is None:
            created = execute([sys.executable, "-m", "venv", str(env_dir)], root, timeout)
            if created.returncode != 0:
                return _failed("venv_unavailable", declared, created)
            python = env_python(env_dir)
            if python is None:
                return {"status": "failed", "reason": "venv_python_missing", **declared}
        requirements = env_dir / "requirements.txt"
        requirements.write_text("\n".join(declared["python"]) + "\n", encoding="utf-8")
        installed = execute(
            [str(python), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "-r", str(requirements)],
            root, timeout)
        if installed.returncode != 0:
            return _failed("pip_install_failed", declared, installed)
    if declared["node"]:
        installed = execute(
            ["npm", "install", "--no-audit", "--no-fund", "--ignore-scripts"],
            root, timeout)
        if installed.returncode != 0:
            return _failed("npm_install_failed", declared, installed)
    receipt = {"status": "installed", "identity": identity, "scripts": "ignored",
               "python": declared["python"], "node": declared["node"]}
    receipt_path.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    return receipt


def _failed(reason: str, declared: Mapping[str, Any], completed: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    detail = (completed.stderr or completed.stdout or "").strip().splitlines()
    return {"status": "failed", "reason": reason, "detail": detail[-1][:300] if detail else "",
            **declared}


def _run(argv: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv, cwd=str(cwd), timeout=timeout, capture_output=True, text=True, shell=False, check=False)
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(argv, 124, "", "install_timeout")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", type(exc).__name__)
