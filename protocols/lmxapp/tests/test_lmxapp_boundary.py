from __future__ import annotations

import ast
from pathlib import Path

from localmaxxing_lmxapp import STATIC_WEB_PROFILE, inspect_lmxapp


PACKAGE = Path(__file__).resolve().parents[1] / "src/localmaxxing_lmxapp"


def test_lmxapp_has_no_private_product_imports() -> None:
    imports: set[str] = set()
    for path in PACKAGE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module)
    assert not {
        name
        for name in imports
        if name.startswith("localmaxxing.")
        or "studio" in name
        or "runtime_core" in name
        or "atlas" in name
    }
    assert STATIC_WEB_PROFILE == "static-web-v1"
    assert callable(inspect_lmxapp)
