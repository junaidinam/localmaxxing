from __future__ import annotations

"""Public neutral command for pure LMXApp inspection and validation."""

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .lmxapp_conformance import inspect_lmxapp, validate_lmxapp


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lmxapp",
        description="Inspect or validate an LMXApp package without launching it.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    for command in ("inspect", "validate"):
        child = subcommands.add_parser(command)
        child.add_argument("package", type=Path)
        child.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    operation = inspect_lmxapp if args.command == "inspect" else validate_lmxapp
    result = operation(args.package)
    if args.as_json:
        sys.stdout.write(
            json.dumps(
                result.payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        )
    elif result.valid:
        package = result.payload["package"]
        trust = result.payload["trust"]
        profile = package.get("runtime_profile") or package.get("presentation_profile")
        version = package.get("container_version", 1)
        sys.stdout.write(
            f"valid LMXApp v{version}: {package['name']} {package['version']}\n"
            f"profile: {profile}\n"
            f"integrity: {trust['integrity']}; publisher: {trust['publisher']}\n"
        )
        for warning in result.payload["warnings"]:
            sys.stdout.write(f"warning {warning['code']}: {warning['message']}\n")
    else:
        error = result.payload["error"]
        sys.stderr.write(f"{error['code']}: {error['explanation']}\n")
    return result.exit_status


__all__ = ["main"]


if __name__ == "__main__":
    raise SystemExit(main())
