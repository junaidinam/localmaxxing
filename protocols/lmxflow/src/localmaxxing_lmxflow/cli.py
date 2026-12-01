"""Command line interface for canonical LMXFlow documents."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .document import build_lmxflow_file, read_lmxflow
from .schema import LMXFlowValidationError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lmxflow")
    commands = parser.add_subparsers(dest="command", required=True)

    validate = commands.add_parser("validate", help="Validate canonical LMXFlow bytes")
    validate.add_argument("path", type=Path)

    inspect = commands.add_parser("inspect", help="Inspect identity and bounded metadata")
    inspect.add_argument("path", type=Path)
    inspect.add_argument(
        "--show-content",
        action="store_true",
        help="Explicitly include the full validated document",
    )

    build = commands.add_parser("build", help="Build canonical .lmxflow from YAML or JSON")
    build.add_argument("source", type=Path)
    build.add_argument("output", type=Path)
    return parser


def _emit(value: object, *, stream) -> None:
    print(json.dumps(value, sort_keys=True, separators=(",", ":")), file=stream)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "build":
            document = build_lmxflow_file(args.source, args.output)
            _emit(
                {
                    "ok": True,
                    "command": "build",
                    "output": str(args.output),
                    "sha256": document.sha256,
                    "size_bytes": document.size_bytes,
                    "workflow_id": document.spec.workflow_id,
                },
                stream=sys.stdout,
            )
            return 0
        document = read_lmxflow(args.path)
        if args.command == "inspect":
            value = document.inspection(include_content=args.show_content)
            value.update({"ok": True, "command": "inspect"})
        else:
            value = {
                "ok": True,
                "command": "validate",
                "sha256": document.sha256,
                "size_bytes": document.size_bytes,
                "workflow_id": document.spec.workflow_id,
                "version": document.spec.version,
            }
        _emit(value, stream=sys.stdout)
        return 0
    except LMXFlowValidationError as exc:
        _emit({"ok": False, "error": exc.as_dict()}, stream=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
