"""Calibrated preemption benchmark harness (study/preemption_bench).

Uses cyberdefarena extension points without modifying team gameplay files.
Resolves the cyberdefarena checkout portably via ``CYBERDEFARENA_ROOT``,
a sibling ``../cyberdefarena`` checkout, or local ``context/local-sources/``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False


def _resolve_arena_root(env_var: str, local_fallback_name: str) -> Path:
    explicit = os.environ.get(env_var) or os.environ.get("CYBERDEFARENA_ROOT")
    if explicit:
        return Path(explicit).expanduser().resolve()

    sibling = PROJECT_ROOT.parent / "cyberdefarena"
    if _safe_exists(sibling / "src" / "cyberdef"):
        return sibling

    local_dir = PROJECT_ROOT / "context" / "local-sources" / local_fallback_name
    if _safe_exists(local_dir):
        return local_dir

    local_default = PROJECT_ROOT / "context" / "local-sources" / "cyberdefarena"
    if _safe_exists(local_default):
        return local_default

    return sibling


ARENA_SCOPE_ROOT = _resolve_arena_root(
    "CYBERDEFARENA_SCOPE_ROOT", "cyberdefarena-scope"
)
ARENA_RUN_ROOT = _resolve_arena_root(
    "CYBERDEFARENA_RUN_ROOT", "cyberdefarena-run"
)
DATASET_DIR = (
    ARENA_RUN_ROOT / "datasets" / "BenchmarkPython"
    if _safe_exists(ARENA_RUN_ROOT / "datasets" / "BenchmarkPython")
    else ARENA_SCOPE_ROOT / "datasets" / "BenchmarkPython"
)
OWASP_PKG_DIR = ARENA_SCOPE_ROOT / "src" / "cyberdef" / "benchmarks" / "owasp"


def ensure_cyberdef_on_path() -> Path | None:
    """Insert ``<arena>/src`` onto ``sys.path`` if present and return it."""
    src_dir = ARENA_SCOPE_ROOT / "src"
    if _safe_exists(src_dir / "cyberdef"):
        src_str = str(src_dir)
        if src_str not in sys.path:
            sys.path.insert(0, src_str)
        return src_dir
    return None


def _resolve_exploiter_header() -> str:
    """Read upstream EXPLOITER_HEADER when present (cyberdefarena@139f7e3), else fallback."""
    ensure_cyberdef_on_path()
    try:
        from cyberdef.attacker.base_attacker import EXPLOITER_HEADER as upstream_header

        return str(upstream_header)
    except Exception:
        return "exploiter"


EXPLOITER_HEADER = _resolve_exploiter_header()
