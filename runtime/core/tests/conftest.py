from __future__ import annotations

import sys
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SOURCE_ROOT))
LMXFLOW_SOURCE_ROOT = Path(__file__).resolve().parents[4] / "protocols/lmxflow/src"
sys.path.insert(0, str(LMXFLOW_SOURCE_ROOT))
