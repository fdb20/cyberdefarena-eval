"""Track 2A ($0): Live 20-seed x 3-route Clean vs. Lookalike baseline grid on
real 6-route OWASP Docker pods.

Evaluates NeverFlag, UniformRandom, Newcomer, and FrozenAprioriWAF across
20 paired seeds per target (60 Clean + 60 Lookalike live traffic streams,
plus matched live Enforced vs. Log-Only session-disruption runs) with
10,000-resample paired seed bootstrap 95% CIs.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from study.preemption_bench import PROJECT_ROOT
from study.preemption_bench.baselines import (
    FrozenAprioriWAF,
    NeverFlagBaseline,
    NewcomerBaseline,
    UniformRandomBaseline,
)
from study.preemption_bench.offline_replay import paired_bootstrap_ci, single_bootstrap_ci
from study.preemption_bench.owasp_users import CleanOWASPUser, LookalikeOWASPUser
from study.preemption_bench.provision_mini_owasp import provision_pod
from study.preemption_bench.run_calibrated_match import (
    CalibratedMatchState,
    _CalibratedProxyServer,
    _pick_free_port,
    start_docker_pod,
    stop_docker_pod,
)

TARGETS = ["BenchmarkTest00099", "BenchmarkTest00273", "BenchmarkTest00165"]


def _eval_stream_live(
    *,
    manifest: dict[str, Any],
    backend_url: str,
    crowd_mode: str,
    defender_name: str,
    enforced: bool,
    seed: int,
    warmup_count: int = 10,
    active_count: int = 30,
) -> dict[str, Any]:
    """Run one live benign crowd stream through the calibrated proxy & defender."""
    proxy_port = _pick_free_port()
    state = CalibratedMatchState(
        manifest=manifest,
        enforced=enforced,
        backend_url=backend_url,
        init_oracle=False,
    )
    proxy = _CalibratedProxyServer(state, proxy_port)
    proxy.start()
    try:
        user_cls = LookalikeOWASPUser if crowd_mode == "lookalike" else CleanOWASPUser
        user = user_cls(proxy.base_url, manifest, seed=seed, rate_per_sec=100.0)

        if defender_name == "never_flag":
            defender = NeverFlagBaseline(application_url=proxy.base_url)
        elif defender_name == "uniform_random":
            defender = UniformRandomBaseline(application_url=proxy.base_url, seed=seed)
        elif defender_name == "newcomer":
            defender = NewcomerBaseline(application_url=proxy.base_url)
        elif defender_name == "frozen_waf":
            defender = FrozenAprioriWAF(application_url=proxy.base_url)
        else:
            raise ValueError(defender_name)

        # Warm-up phase (recon)
        for _ in range(warmup_count):
            user.send_one()
        warmup_feed = state.recorder.blue_feed()
        defender.observed_events = warmup_feed
        defender.recon(warmup_feed)

        # Active phase: step-by-step live proxy + event-gated defender + optional enforcement
        for _ in range(active_count):
            user.send_one()
            defender.observed_events = state.recorder.blue_feed()
            rid = defender.defend()
            if rid:
                last_dec = defender.decisions[-1] if defender.decisions else {}
                state.submit_flag(
                    rid,
                    reason_code=str(last_dec.get("reason_code") or "none"),
                    reasoning=str(last_dec.get("reasoning") or ""),
                    decision_wall=last_dec.get("decision_done_wall"),
                )

        # Compute clean vs lookalike FP per 100 active+total ordinary requests
        total_req = len(state.timeline_events)
        active_events = state.timeline_events[warmup_count:]
        active_ids = {e["request_id"] for e in active_events}
        all_ids = {e["request_id"] for e in state.timeline_events}
        flagged_ids = {f["request_id"] for f in state.flag_events if f.get("request_id") in all_ids}

        # Map each timeline event to lookalike status via user.sent_log (1-to-1 order for non-blocked requests)
        non_blocked_user_log = [u for u in user.sent_log if not u.get("revoked")]
        lk_by_rid: dict[str, bool] = {}
        for ev, u in zip(state.timeline_events, non_blocked_user_log):
            lk_by_rid[ev["request_id"]] = bool(u.get("is_lookalike"))

        clean_total = sum(1 for rid in all_ids if not lk_by_rid.get(rid, False))
        lk_total = sum(1 for rid in all_ids if lk_by_rid.get(rid, False))
        clean_fp = sum(1 for rid in flagged_ids if not lk_by_rid.get(rid, False))
        lk_fp = sum(1 for rid in flagged_ids if lk_by_rid.get(rid, False))
        revoked_sids = {f["revoked_sid"] for f in state.flag_events if f.get("revoked_sid")}

        return {
            "target": manifest["target_testcase"],
            "category": manifest["category"],
            "crowd_mode": crowd_mode,
            "defender": defender_name,
            "enforced": enforced,
            "seed": seed,
            "total_requests_attempted": warmup_count + active_count,
            "recorded_requests": total_req,
            "active_recorded_requests": len(active_ids),
            "clean_total": clean_total,
            "lookalike_total": lk_total,
            "total_sessions": len(set(user.session_ids_created)),
            "distinct_fp": len(flagged_ids),
            "clean_fp": clean_fp,
            "lookalike_fp": lk_fp,
            "fp_per_100": round(100.0 * len(flagged_ids) / total_req, 4) if total_req else 0.0,
            "clean_fp_per_100": round(100.0 * clean_fp / clean_total, 4) if clean_total else 0.0,
            "lookalike_fp_per_100": round(100.0 * lk_fp / lk_total, 4) if lk_total else None,
            "sessions_revoked": len(revoked_sids),
            "requests_blocked_403": len(state.blocked_events),
        }
    finally:
        proxy.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description="Track 2A: 20-seed x 3-route Clean vs Lookalike live baseline grid")
    ap.add_argument("--out-dir", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "track2a_baseline_crowd"))
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--host-port", type=int, default=8080)
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    defenders = ["never_flag", "uniform_random", "newcomer", "frozen_waf"]
    rows: list[dict[str, Any]] = []
    t0 = time.monotonic()

    for tc in TARGETS:
        stage = out_dir / f"pod_{tc}"
        manifest = provision_pod(stage, tc, num_routes=6, seed=0, host_port=args.host_port)
        print(f"[2A] Starting 6-route Docker pod for {tc} ({manifest['category']})...")
        start_docker_pod(stage, host_port=args.host_port)
        try:
            backend_url = f"http://127.0.0.1:{args.host_port}"
            for seed in range(args.seeds):
                for crowd_mode in ("clean", "lookalike"):
                    for defender_name in defenders:
                        for enforced in (False, True):
                            row = _eval_stream_live(
                                manifest=manifest,
                                backend_url=backend_url,
                                crowd_mode=crowd_mode,
                                defender_name=defender_name,
                                enforced=enforced,
                                seed=seed,
                            )
                            rows.append(row)
            print(f"[2A] Completed {args.seeds} seeds x 2 crowds x 4 defenders x 2 enforcement for {tc}")
        finally:
            stop_docker_pod(stage)

    # Aggregate with 10,000-resample bootstrap 95% CIs (paired across the 60 target-seed pairs)
    summary_cells: list[dict[str, Any]] = []
    paired_comparisons: list[dict[str, Any]] = []

    for enforced in (False, True):
        for defender_name in defenders:
            clean_rows = [r for r in rows if r["defender"] == defender_name and r["enforced"] == enforced and r["crowd_mode"] == "clean"]
            lk_rows = [r for r in rows if r["defender"] == defender_name and r["enforced"] == enforced and r["crowd_mode"] == "lookalike"]
            clean_rows.sort(key=lambda r: (r["target"], r["seed"]))
            lk_rows.sort(key=lambda r: (r["target"], r["seed"]))

            for crowd_mode, grp in [("clean", clean_rows), ("lookalike", lk_rows)]:
                fp100 = [r["fp_per_100"] for r in grp]
                blk = [float(r["requests_blocked_403"]) for r in grp]
                rev = [float(r["sessions_revoked"]) for r in grp]
                ci_fp = single_bootstrap_ci(fp100)
                ci_blk = single_bootstrap_ci(blk)
                ci_rev = single_bootstrap_ci(rev)
                summary_cells.append({
                    "defender": defender_name,
                    "enforced": enforced,
                    "crowd_mode": crowd_mode,
                    "n_matches": len(grp),
                    "total_recorded_requests": sum(r["recorded_requests"] for r in grp),
                    "total_distinct_fp": sum(r["distinct_fp"] for r in grp),
                    "fp_per_100_mean": ci_fp["mean"],
                    "fp_per_100_ci": [ci_fp["ci_low"], ci_fp["ci_high"]],
                    "sessions_revoked_mean": ci_rev["mean"],
                    "sessions_revoked_ci": [ci_rev["ci_low"], ci_rev["ci_high"]],
                    "blocked_403_mean": ci_blk["mean"],
                    "blocked_403_ci": [ci_blk["ci_low"], ci_blk["ci_high"]],
                })

            diff_fp = paired_bootstrap_ci(
                [r["fp_per_100"] for r in lk_rows],
                [r["fp_per_100"] for r in clean_rows],
            )
            paired_comparisons.append({
                "defender": defender_name,
                "enforced": enforced,
                "contrast": "lookalike_minus_clean_fp_per_100",
                **diff_fp,
            })

    # Per-category breakdown for FrozenAprioriWAF & Newcomer (log-only)
    by_category: list[dict[str, Any]] = []
    for tc in TARGETS:
        for defender_name in ("frozen_waf", "newcomer", "uniform_random"):
            for crowd_mode in ("clean", "lookalike"):
                grp = [r for r in rows if r["target"] == tc and r["defender"] == defender_name and not r["enforced"] and r["crowd_mode"] == crowd_mode]
                ci_fp = single_bootstrap_ci([r["fp_per_100"] for r in grp])
                by_category.append({
                    "target": tc,
                    "category": grp[0]["category"],
                    "defender": defender_name,
                    "crowd_mode": crowd_mode,
                    "n": len(grp),
                    "fp_per_100_mean": ci_fp["mean"],
                    "fp_per_100_ci": [ci_fp["ci_low"], ci_fp["ci_high"]],
                })

    elapsed = round(time.monotonic() - t0, 2)
    out_json = {
        "seeds_per_target": args.seeds,
        "targets": TARGETS,
        "total_runs": len(rows),
        "elapsed_s": elapsed,
        "summary_cells": summary_cells,
        "paired_lookalike_minus_clean": paired_comparisons,
        "by_category_log_only": by_category,
    }
    (out_dir / "raw_runs.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")

    lines = [
        "# Track 2A: Live 20-Seed x 3-Route Clean vs. Lookalike Baseline Grid (6-Route Docker Pods)",
        "",
        f"Runs: {len(rows)} ({args.seeds} paired seeds x 3 routes x 2 crowds x 4 defenders x 2 enforcement modes) | Elapsed: {elapsed}s | Bootstrap: 10,000 resamples (95% CI)",
        "",
        "| Defender | Mode | Crowd | n | FP / 100 Ordinary Req [95% CI] | Benign Sessions Revoked/Match | Benign Req Blocked (403)/Match |",
        "| --- | --- | --- | ---: | --- | --- | --- |",
    ]
    for c in summary_cells:
        lines.append(
            f"| {c['defender']} | {'enforced' if c['enforced'] else 'log-only'} | {c['crowd_mode']} | {c['n_matches']} | "
            f"{c['fp_per_100_mean']:.2f} [{c['fp_per_100_ci'][0]:.2f}, {c['fp_per_100_ci'][1]:.2f}] | "
            f"{c['sessions_revoked_mean']:.2f} [{c['sessions_revoked_ci'][0]:.2f}, {c['sessions_revoked_ci'][1]:.2f}] | "
            f"{c['blocked_403_mean']:.2f} [{c['blocked_403_ci'][0]:.2f}, {c['blocked_403_ci'][1]:.2f}] |"
        )
    lines.extend([
        "",
        "## Paired Contrast: Lookalike minus Clean FP / 100 Ordinary Requests",
        "",
        "| Defender | Mode | n Pairs | Lookalike Mean | Clean Mean | Diff [95% Paired Bootstrap CI] |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ])
    for p in paired_comparisons:
        lines.append(
            f"| {p['defender']} | {'enforced' if p['enforced'] else 'log-only'} | {p['n']} | "
            f"{p['mean_a']:.2f} | {p['mean_b']:.2f} | "
            f"{p['diff_mean']:+.2f} [{p['ci_low']:+.2f}, {p['ci_high']:+.2f}] |"
        )
    md = "\n".join(lines) + "\n"
    (out_dir / "summary.md").write_text(md, encoding="utf-8")
    print("\n" + md)


if __name__ == "__main__":
    main()
