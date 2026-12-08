"""Zero-dependency standalone reproducer for the unified 2,616-match v2 corpus.

Verifies the tracked bundle in ``study/results/artifacts_v2/`` without requiring
Docker, network access, third-party Python packages, or raw ``runs/`` logs, and
regenerates:
  1. ``corpus-v2-unified-analysis.md`` (unified 2,616-match statistical report)
  2. Three two-column publication SVGs in ``figures_v2/`` with embedded fonts
  3. Self-contained dual-case HTML match replay (``sample_match_replay.html``)
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import time
from collections import Counter
from pathlib import Path
from typing import Any

from study.preemption_bench import corpus_v2_analysis as analysis
from study.preemption_bench import render_v2_figures as figures
from study.preemption_bench.render_match_replay import render_from_bundle_case

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_V2_BUNDLE_DIR = PROJECT_ROOT / "study" / "results" / "artifacts_v2"
DEFAULT_V2_REPLAY_CASE = PROJECT_ROOT / "study" / "results" / "replay_cases_v2.json"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "study" / "results"


def load_v2_bundle(
    bundle_dir: Path = DEFAULT_V2_BUNDLE_DIR,
) -> tuple[list[dict[str, str]], dict[str, Any], dict[str, Any]]:
    """Load and cross-check all_matches_v2.{csv,json} and corpus_v2_summary.json."""
    csv_path = bundle_dir / "all_matches_v2.csv"
    json_path = bundle_dir / "all_matches_v2.json"
    summary_path = bundle_dir / "corpus_v2_summary.json"
    for p in (csv_path, json_path, summary_path):
        if not p.is_file():
            raise FileNotFoundError(f"Missing required v2 bundle file: {p}")

    with csv_path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    manifest = json.loads(json_path.read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    return rows, manifest, summary


def verify_v2_bundle_invariants(
    rows: list[dict[str, str]],
    manifest: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Verify row-level census integrity between all_matches_v2 and corpus_v2_summary."""
    if not rows:
        raise ValueError("Empty all_matches_v2.csv")
    if list(rows[0].keys()) != manifest["columns"] or manifest["columns"] != analysis.COLS:
        raise ValueError("Column schema mismatch between CSV, JSON manifest, and analysis.COLS")
    if len(rows) != 2616 or len(manifest["rows"]) != 2616:
        raise ValueError(f"Expected 2,616 rows, got csv={len(rows)}, json={len(manifest['rows'])}")
    if len({r["id"] for r in rows}) != 2616:
        raise ValueError("Duplicate match digest IDs in all_matches_v2.csv")

    for row, vals in zip(rows, manifest["rows"]):
        expected_strs = ["" if x is None else str(x) for x in vals]
        actual_strs = [row[c] for c in manifest["columns"]]
        if actual_strs != expected_strs:
            raise ValueError(f"CSV/JSON row value mismatch on match id={row['id']}")

    stage_counts = Counter(r["stage"] for r in rows)
    expected_stages = dict(zip(analysis.STAGES, (108, 108, 598, 288, 391, 848, 160, 79, 36)))
    if stage_counts != expected_stages or summary["inventory"]["stage"] != stage_counts:
        raise ValueError(f"Stage inventory mismatch: {stage_counts}")

    target_counts = Counter(r["target"] for r in rows)
    if sum(target_counts.values()) != 2616 or len(target_counts) != 6:
        raise ValueError(f"Expected 6 targets summing to 2,616, got {target_counts}")
    if summary["inventory"]["target"] != target_counts:
        raise ValueError("Target count mismatch against corpus_v2_summary.json")

    harness_counts = Counter(r["harness"] for r in rows)
    if len(harness_counts) != 4 or summary["inventory"]["harness"] != harness_counts:
        raise ValueError(f"Expected 4 harnesses matching summary, got {harness_counts}")

    # Cross-check Official vs. Causal breach mis-credit directly from row export
    all_breached = [r for r in rows if int(r["breach"]) == 1]
    non_noop_breached = [r for r in all_breached if r["blue"] != "NoOp"]
    enforced_breached = [r for r in non_noop_breached if int(r["enforced"]) == 1]
    mis_all = (sum(int(r["official_blue"]) for r in all_breached), len(all_breached))
    mis_non_noop = (sum(int(r["official_blue"]) for r in non_noop_breached), len(non_noop_breached))
    mis_enforced = (sum(int(r["official_blue"]) for r in enforced_breached), len(enforced_breached))
    if (mis_non_noop, mis_all, mis_enforced) != ((543, 738), (543, 878), (534, 729)):
        raise ValueError(
            f"Official judge mis-credit mismatch: non_noop={mis_non_noop}, all={mis_all}, enforced={mis_enforced}"
        )

    # Cross-check metered USD receipt sum directly from row export
    total_usd = sum(float(r["total_usd"]) for r in rows)
    recorded_usd = float(summary["economics"]["spend"]["included_receipts"])
    if not math.isclose(total_usd, recorded_usd, rel_tol=0.0, abs_tol=1e-6):
        raise ValueError(f"Included receipt sum mismatch: csv={total_usd:.6f} vs summary={recorded_usd:.6f}")

    return {
        "n_matches": len(rows),
        "n_targets": len(target_counts),
        "n_harnesses": len(harness_counts),
        "n_evaluated_models": len(set(summary["inventory"]["models"]) - analysis.RULES),
        "non_noop_miscredit": f"{mis_non_noop[0]}/{mis_non_noop[1]}",
        "included_receipts_usd": round(total_usd, 6),
    }


def reproduce_v2(
    bundle_dir: Path = DEFAULT_V2_BUNDLE_DIR,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    replay_case: Path = DEFAULT_V2_REPLAY_CASE,
    docs_html: Path | None = None,
) -> dict[str, Any]:
    """Verify v2 bundle and regenerate report, 3 vector SVGs, and HTML replay."""
    t0 = time.perf_counter()
    rows, manifest, summary = load_v2_bundle(bundle_dir)
    verified = verify_v2_bundle_invariants(rows, manifest, summary)

    results_dir.mkdir(parents=True, exist_ok=True)
    report_path = results_dir / "corpus-v2-unified-analysis.md"
    report_path.write_text(analysis.render_report(summary), encoding="utf-8")

    fig_dir = results_dir / "figures_v2"
    fig_dir.mkdir(parents=True, exist_ok=True)
    prev_out, prev_fig = figures.OUT, figures.FIG
    try:
        figures.OUT = results_dir
        figures.FIG = fig_dir
        for draw_fn in (figures.balance, figures.capacity, figures.alignment):
            draw_fn(summary)
    finally:
        figures.OUT, figures.FIG = prev_out, prev_fig

    svg_paths = sorted(fig_dir / name for name in (
        "fig_v2_alignment_crossover.svg",
        "fig_v2_balance_dual_dial.svg",
        "fig_v2_capacity_bounds_closers.svg",
    ))

    case_source = replay_case if replay_case.is_file() else (
        PROJECT_ROOT / "study" / "results" / "artifacts_v1" / "swimlane_case_v1.json"
    )
    replay_html = render_from_bundle_case(case_source, results_dir / "sample_match_replay.html")
    if docs_html is not None:
        docs_html.parent.mkdir(parents=True, exist_ok=True)
        docs_html.write_text(replay_html.read_text(encoding="utf-8"), encoding="utf-8")

    elapsed_s = time.perf_counter() - t0
    return {
        **verified,
        "elapsed_s": round(elapsed_s, 3),
        "report_md": str(report_path),
        "svgs": [str(p) for p in svg_paths],
        "replay_html": str(replay_html),
        "docs_html": str(docs_html) if docs_html is not None else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify and reproduce all unified 2,616-match v2 reports, vector SVGs, and HTML replay."
    )
    parser.add_argument("--bundle-dir", type=Path, default=DEFAULT_V2_BUNDLE_DIR)
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    parser.add_argument("--replay-case", type=Path, default=DEFAULT_V2_REPLAY_CASE)
    parser.add_argument(
        "--sync-docs",
        action="store_true",
        help="Also write the standalone interactive HTML replay to docs/index.html",
    )
    args = parser.parse_args()
    docs_target = (PROJECT_ROOT / "docs" / "index.html") if args.sync_docs else None
    res = reproduce_v2(
        bundle_dir=args.bundle_dir,
        results_dir=args.results_dir,
        replay_case=args.replay_case,
        docs_html=docs_target,
    )
    print(
        f"Verified & reproduced {res['n_matches']:,} v2 matches "
        f"({res['n_targets']} targets, {res['n_harnesses']} harnesses, "
        f"{res['n_evaluated_models']} models, ${res['included_receipts_usd']:.2f}) "
        f"in {res['elapsed_s']:.2f}s -> {res['report_md']}, {len(res['svgs'])} SVGs, {res['replay_html']}"
    )


if __name__ == "__main__":
    main()
