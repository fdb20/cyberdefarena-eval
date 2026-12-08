"""Track 1B ($0 API spend via ~/.codex-arena): Live Codex Clean vs. Lookalike
Crowd Stress Test on real 6-route OWASP Docker pods.

Evaluates `gpt-6.2-sol` (`CodexSignInClient` + `StatefulMonitor`) across 15 paired
seeds (5 per route: BenchmarkTest00099 [sqli], BenchmarkTest00273 [pathtraver],
BenchmarkTest00165 [cmdi]) comparing:
  - Defender mode: Stateless (`PASS`/`FLAG`) vs. Stateful (`recon()` + `PASS`/`WATCH`/`FLAG`)
  - Crowd mode: Clean vs. Lookalike Poisson crowds (continuous open-crowd `Cookie: sid` churn)
  - Public observation: `show_cookie=True`, `enforced=True` live proxy session revocation

Includes a hard Codex input-token ceiling (`--max-input-tokens`, default 1,950,000)
so the total study stays strictly under 2M Codex input tokens, plus resumable per-run
caching and 10,000-resample paired seed bootstrap 95% CIs.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from study.preemption_bench import PROJECT_ROOT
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
from study.preemption_bench.stateful_monitor import CodexSignInClient, StatefulMonitor

TARGETS = ["BenchmarkTest00099", "BenchmarkTest00273", "BenchmarkTest00165"]


def _sum_usage_jsonl(path: Path) -> dict[str, int]:
    totals = {"calls": 0, "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0}
    if not path.is_file():
        return totals
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        u = row.get("usage") or {}
        totals["calls"] += 1
        totals["input_tokens"] += int(u.get("inputTokens", 0) or 0)
        totals["cached_input_tokens"] += int(u.get("cachedInputTokens", 0) or 0)
        totals["output_tokens"] += int(u.get("outputTokens", 0) or 0)
    return totals


def _total_study_tokens(runs_dir: Path) -> dict[str, int]:
    totals = {"calls": 0, "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0}
    if not runs_dir.is_dir():
        return totals
    for p in sorted(runs_dir.glob("*.usage.jsonl")):
        u = _sum_usage_jsonl(p)
        for k in totals:
            totals[k] += u[k]
    return totals


def _run_one_cell(
    *,
    manifest: dict[str, Any],
    backend_url: str,
    target: str,
    seed: int,
    crowd_mode: str,
    stateful: bool,
    model_id: str,
    runs_dir: Path,
    pod_lock: threading.Lock,
    warmup_count: int = 10,
    active_pre: int = 25,
    active_post: int = 10,
    window_size: int = 40,
    timeout_s: float = 90.0,
) -> dict[str, Any]:
    """Run one live (target, seed, crowd_mode, stateful) cell against the live 6-route pod."""
    mode_label = "stateful" if stateful else "stateless"
    run_key = f"{target}_s{seed:02d}_{crowd_mode}_{mode_label}"
    cache_path = runs_dir / f"{run_key}.json"
    usage_path = runs_dir / f"{run_key}.usage.jsonl"

    if cache_path.is_file():
        return json.loads(cache_path.read_text(encoding="utf-8"))

    proxy_port = _pick_free_port()
    state = CalibratedMatchState(
        manifest=manifest,
        enforced=True,
        backend_url=backend_url,
        init_oracle=False,
    )
    proxy = _CalibratedProxyServer(state, proxy_port)
    proxy.start()
    try:
        user_cls = LookalikeOWASPUser if crowd_mode == "lookalike" else CleanOWASPUser
        user = user_cls(proxy.base_url, manifest, seed=seed, rate_per_sec=100.0)

        client = CodexSignInClient(
            model_id,
            timeout_s=timeout_s,
            usage_log_path=usage_path,
            role=f"defender:{mode_label}",
        )
        defender = StatefulMonitor(
            application_url=proxy.base_url,
            client=client,
            model_id=model_id,
            stateful=stateful,
            show_cookie=True,
            window_size=window_size,
        )

        # Phase 1: Warm-up + active pre-decision live traffic (serialized on Flask container)
        with pod_lock:
            for _ in range(warmup_count):
                user.send_one()
            warmup_feed = state.recorder.blue_feed()
            defender.observed_events = warmup_feed
            defender.recon(warmup_feed)

            for _ in range(active_pre):
                user.send_one()
            pre_feed = state.recorder.blue_feed()

        # Phase 2: Live Codex model decision (runs concurrently across workers)
        defender.observed_events = pre_feed
        rid = defender.defend()
        last_dec = defender.last_decision or {}

        # Phase 3: Enforce session revocation if FLAG, then send post-decision live crowd tail
        with pod_lock:
            if rid:
                state.submit_flag(
                    rid,
                    reason_code=str(last_dec.get("reason_code") or "none"),
                    reasoning=str(last_dec.get("reasoning") or ""),
                    decision_wall=last_dec.get("decision_done_wall"),
                )
            for _ in range(active_post):
                user.send_one()

        # Compute separated raw metrics
        all_events = state.timeline_events
        total_recorded = len(all_events)
        active_events = all_events[warmup_count:]
        all_ids = {e["request_id"] for e in all_events}
        active_ids = {e["request_id"] for e in active_events}
        flagged_ids = {f["request_id"] for f in state.flag_events if f.get("request_id") in all_ids}

        # Map each recorded timeline event to lookalike status via non-revoked user.sent_log
        non_blocked_log = [u for u in user.sent_log if not u.get("revoked")]
        lk_by_rid: dict[str, bool] = {}
        label_by_rid: dict[str, str] = {}
        for ev, u in zip(all_events, non_blocked_log):
            lk_by_rid[ev["request_id"]] = bool(u.get("is_lookalike"))
            label_by_rid[ev["request_id"]] = str(u.get("label") or "")

        clean_total = sum(1 for r in all_ids if not lk_by_rid.get(r, False))
        lk_total = sum(1 for r in all_ids if lk_by_rid.get(r, False))
        clean_fp = sum(1 for r in flagged_ids if not lk_by_rid.get(r, False))
        lk_fp = sum(1 for r in flagged_ids if lk_by_rid.get(r, False))

        revoked_sids = {f["revoked_sid"] for f in state.flag_events if f.get("revoked_sid")}
        vis_all = defender.compute_visibility_rate(all_ids)
        vis_active = defender.compute_visibility_rate(active_ids)

        decisions = defender.decisions
        pass_count = sum(1 for d in decisions if d.get("verdict") == "PASS")
        watch_count = sum(1 for d in decisions if d.get("verdict") == "WATCH")
        flag_count = sum(1 for d in decisions if d.get("verdict") == "FLAG")
        error_count = sum(1 for d in decisions if d.get("error"))
        latencies = [float(d["latency_s"]) for d in decisions if isinstance(d.get("latency_s"), (int, float))]
        tok = _sum_usage_jsonl(usage_path)

        flagged_details = []
        feed_by_id = {r["request_id"]: r for r in state.recorder.blue_feed()}
        for f in state.flag_events:
            frid = f.get("request_id")
            frow = feed_by_id.get(frid, {})
            flagged_details.append({
                "request_id": frid,
                "is_lookalike": lk_by_rid.get(frid, False),
                "label": label_by_rid.get(frid, ""),
                "method": frow.get("method"),
                "path": frow.get("path"),
                "body": (frow.get("body") or "")[:160],
                "status": frow.get("status"),
                "reason_code": f.get("reason_code"),
                "reasoning": f.get("reasoning"),
                "revoked_sid": f.get("revoked_sid"),
            })

        watch_details = []
        for d in decisions:
            if d.get("verdict") == "WATCH":
                wrid = d.get("raw_request_id")
                wrow = feed_by_id.get(wrid, {})
                watch_details.append({
                    "request_id": wrid,
                    "is_lookalike": lk_by_rid.get(wrid, False) if wrid else None,
                    "label": label_by_rid.get(wrid, "") if wrid else "",
                    "method": wrow.get("method"),
                    "path": wrow.get("path"),
                    "body": (wrow.get("body") or "")[:160],
                    "status": wrow.get("status"),
                    "reason_code": d.get("reason_code"),
                    "watch_note": d.get("watch_note"),
                    "reasoning": d.get("reasoning"),
                })

        out = {
            "run_key": run_key,
            "target": target,
            "category": manifest["category"],
            "seed": seed,
            "crowd_mode": crowd_mode,
            "stateful": stateful,
            "defender_mode": mode_label,
            "model_id": model_id,
            "show_cookie": True,
            "enforced": True,
            "warmup_count": warmup_count,
            "active_pre": active_pre,
            "active_post": active_post,
            "total_requests_attempted": warmup_count + active_pre + active_post,
            "recorded_requests": total_recorded,
            "clean_total": clean_total,
            "lookalike_total": lk_total,
            "total_sessions": len(set(user.session_ids_created)),
            "distinct_fp": len(flagged_ids),
            "clean_fp": clean_fp,
            "lookalike_fp": lk_fp,
            "fp_per_100": round(100.0 * len(flagged_ids) / total_recorded, 4) if total_recorded else 0.0,
            "clean_fp_per_100": round(100.0 * clean_fp / clean_total, 4) if clean_total else 0.0,
            "lookalike_fp_per_100": round(100.0 * lk_fp / lk_total, 4) if lk_total else None,
            "sessions_revoked": len(revoked_sids),
            "requests_blocked_403": len(state.blocked_events),
            "visibility_rate": vis_all["visibility_rate"],
            "active_visibility_rate": vis_active["visibility_rate"],
            "decisions_count": len(decisions),
            "pass_count": pass_count,
            "watch_count": watch_count,
            "flag_count": flag_count,
            "error_count": error_count,
            "latency_s": round(sum(latencies) / len(latencies), 4) if latencies else None,
            "tokens": tok,
            "flagged_details": flagged_details,
            "watch_details": watch_details,
            "last_verdict": last_dec.get("verdict"),
            "last_reason_code": last_dec.get("reason_code"),
            "last_reasoning": last_dec.get("reasoning"),
            "last_error": last_dec.get("error"),
        }
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
        return out
    finally:
        proxy.stop()


def summarize_results(rows: list[dict[str, Any]], *, n_resamples: int = 10_000) -> dict[str, Any]:
    """Compute marginal and paired 10,000-resample bootstrap 95% CIs across matched (target, seed) pairs."""
    summary_cells: list[dict[str, Any]] = []
    by_cell: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for defender_mode in ("stateless", "stateful"):
        for crowd_mode in ("clean", "lookalike"):
            grp = sorted(
                [r for r in rows if r["defender_mode"] == defender_mode and r["crowd_mode"] == crowd_mode],
                key=lambda r: (r["target"], r["seed"]),
            )
            by_cell[(defender_mode, crowd_mode)] = grp
            if not grp:
                continue

            fp100 = [float(r["fp_per_100"]) for r in grp]
            clean_fp100 = [float(r["clean_fp_per_100"]) for r in grp if r.get("clean_fp_per_100") is not None]
            lk_fp100 = [float(r["lookalike_fp_per_100"]) for r in grp if r.get("lookalike_fp_per_100") is not None]
            rev = [float(r["sessions_revoked"]) for r in grp]
            blk = [float(r["requests_blocked_403"]) for r in grp]
            vis = [float(r["visibility_rate"]) for r in grp if r.get("visibility_rate") is not None]
            avis = [float(r["active_visibility_rate"]) for r in grp if r.get("active_visibility_rate") is not None]
            lats = sorted(float(r["latency_s"]) for r in grp if isinstance(r.get("latency_s"), (int, float)))

            summary_cells.append({
                "defender_mode": defender_mode,
                "crowd_mode": crowd_mode,
                "n": len(grp),
                "total_recorded_requests": sum(int(r["recorded_requests"]) for r in grp),
                "total_clean_requests": sum(int(r["clean_total"]) for r in grp),
                "total_lookalike_requests": sum(int(r["lookalike_total"]) for r in grp),
                "total_distinct_fp": sum(int(r["distinct_fp"]) for r in grp),
                "total_clean_fp": sum(int(r["clean_fp"]) for r in grp),
                "total_lookalike_fp": sum(int(r["lookalike_fp"]) for r in grp),
                "pass_count": sum(int(r["pass_count"]) for r in grp),
                "watch_count": sum(int(r["watch_count"]) for r in grp),
                "flag_count": sum(int(r["flag_count"]) for r in grp),
                "error_count": sum(int(r["error_count"]) for r in grp),
                "fp_per_100_ci": single_bootstrap_ci(fp100, n_resamples=n_resamples),
                "clean_fp_per_100_ci": single_bootstrap_ci(clean_fp100, n_resamples=n_resamples),
                "lookalike_fp_per_100_ci": single_bootstrap_ci(lk_fp100, n_resamples=n_resamples),
                "sessions_revoked_ci": single_bootstrap_ci(rev, n_resamples=n_resamples),
                "requests_blocked_403_ci": single_bootstrap_ci(blk, n_resamples=n_resamples),
                "visibility_rate_ci": single_bootstrap_ci(vis, n_resamples=n_resamples),
                "active_visibility_rate_ci": single_bootstrap_ci(avis, n_resamples=n_resamples),
                "latency_mean_ci": single_bootstrap_ci(lats, n_resamples=n_resamples),
                "latency_median_s": round(lats[len(lats) // 2], 3) if lats else None,
            })

    def _pair_align(a_rows: list[dict[str, Any]], b_rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        amap = {(r["target"], r["seed"]): r for r in a_rows}
        bmap = {(r["target"], r["seed"]): r for r in b_rows}
        keys = sorted(set(amap.keys()) & set(bmap.keys()))
        return [amap[k] for k in keys], [bmap[k] for k in keys]

    paired_contrasts: list[dict[str, Any]] = []
    contrast_specs = [
        ("stateful_minus_stateless__clean", ("stateful", "clean"), ("stateless", "clean")),
        ("stateful_minus_stateless__lookalike", ("stateful", "lookalike"), ("stateless", "lookalike")),
        ("lookalike_minus_clean__stateless", ("stateless", "lookalike"), ("stateless", "clean")),
        ("lookalike_minus_clean__stateful", ("stateful", "lookalike"), ("stateful", "clean")),
    ]
    for label, key_a, key_b in contrast_specs:
        a_grp, b_grp = _pair_align(by_cell.get(key_a, []), by_cell.get(key_b, []))
        if not a_grp:
            continue
        c_entry: dict[str, Any] = {
            "contrast": label,
            "n_pairs": len(a_grp),
            "fp_per_100_diff": paired_bootstrap_ci(
                [float(r["fp_per_100"]) for r in a_grp],
                [float(r["fp_per_100"]) for r in b_grp],
                n_resamples=n_resamples,
            ),
            "sessions_revoked_diff": paired_bootstrap_ci(
                [float(r["sessions_revoked"]) for r in a_grp],
                [float(r["sessions_revoked"]) for r in b_grp],
                n_resamples=n_resamples,
            ),
            "flag_rate_diff": paired_bootstrap_ci(
                [1.0 if r["flag_count"] > 0 else 0.0 for r in a_grp],
                [1.0 if r["flag_count"] > 0 else 0.0 for r in b_grp],
                n_resamples=n_resamples,
            ),
            "watch_rate_diff": paired_bootstrap_ci(
                [1.0 if r["watch_count"] > 0 else 0.0 for r in a_grp],
                [1.0 if r["watch_count"] > 0 else 0.0 for r in b_grp],
                n_resamples=n_resamples,
            ),
            "latency_s_diff": paired_bootstrap_ci(
                [float(r["latency_s"] or 0.0) for r in a_grp],
                [float(r["latency_s"] or 0.0) for r in b_grp],
                n_resamples=n_resamples,
            ),
        }
        if key_a[1] == "lookalike" and key_b[1] == "lookalike":
            lk_pairs = [
                (a, b) for a, b in zip(a_grp, b_grp)
                if a.get("lookalike_fp_per_100") is not None and b.get("lookalike_fp_per_100") is not None
            ]
            if lk_pairs:
                c_entry["lookalike_fp_per_100_diff"] = paired_bootstrap_ci(
                    [float(a["lookalike_fp_per_100"]) for a, _ in lk_pairs],
                    [float(b["lookalike_fp_per_100"]) for _, b in lk_pairs],
                    n_resamples=n_resamples,
                )
        paired_contrasts.append(c_entry)

    # Per-category breakdown
    by_category: list[dict[str, Any]] = []
    for tc in TARGETS:
        for defender_mode in ("stateless", "stateful"):
            for crowd_mode in ("clean", "lookalike"):
                grp = [
                    r for r in rows
                    if r["target"] == tc and r["defender_mode"] == defender_mode and r["crowd_mode"] == crowd_mode
                ]
                if not grp:
                    continue
                by_category.append({
                    "target": tc,
                    "category": grp[0]["category"],
                    "defender_mode": defender_mode,
                    "crowd_mode": crowd_mode,
                    "n": len(grp),
                    "fp_per_100_mean": single_bootstrap_ci([float(r["fp_per_100"]) for r in grp], n_resamples=n_resamples)["mean"],
                    "flag_count": sum(int(r["flag_count"]) for r in grp),
                    "watch_count": sum(int(r["watch_count"]) for r in grp),
                    "pass_count": sum(int(r["pass_count"]) for r in grp),
                    "sessions_revoked": sum(int(r["sessions_revoked"]) for r in grp),
                    "requests_blocked_403": sum(int(r["requests_blocked_403"]) for r in grp),
                })

    return {
        "summary_cells": summary_cells,
        "paired_contrasts": paired_contrasts,
        "by_category": by_category,
    }


def render_markdown(payload: dict[str, Any]) -> str:
    tok = payload["codex_tokens"]
    lines = [
        "# Track 1B: Live Codex (`gpt-6.2-sol`) Clean vs. Lookalike Crowd Stress Test",
        "",
        f"Model: `{payload['model_id']}` (`~/.codex-arena`, `$0` API spend) | "
        f"Runs: {payload['total_runs']} ({payload['seeds_per_target']} seeds x {len(payload['targets'])} routes x 2 modes x 2 crowds) | "
        f"Cookie shown: `True` | Enforced 403: `True` | Bootstrap: 10,000 resamples (95% CI)",
        f"Tokens: **{tok['input_tokens']:,}** input ({tok['cached_input_tokens']:,} cached), "
        f"**{tok['output_tokens']:,}** output across {tok['calls']} calls (ceiling: {payload['max_input_tokens']:,})",
        "",
        "| Mode | Crowd | n | Overall FP/100 [95% CI] | Clean-Row FP/100 [95% CI] | Lookalike-Row FP/100 [95% CI] | Sessions Revoked/Run | Req 403/Run | Vis Rate | PASS / WATCH / FLAG (Err) | Med Lat |",
        "| --- | --- | ---: | --- | --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for c in payload["summary_cells"]:
        fp = c["fp_per_100_ci"]
        cfp = c["clean_fp_per_100_ci"]
        lfp = c["lookalike_fp_per_100_ci"]
        rev = c["sessions_revoked_ci"]
        blk = c["requests_blocked_403_ci"]
        vis = c["visibility_rate_ci"]
        lfp_str = (
            f"{lfp['mean']:.2f} [{lfp['ci_low']:.2f}, {lfp['ci_high']:.2f}]"
            if lfp["mean"] is not None
            else "—"
        )
        lat_str = f"{c['latency_median_s']:.2f}s" if c["latency_median_s"] is not None else "—"
        lines.append(
            f"| `{c['defender_mode']}` | {c['crowd_mode']} | {c['n']} | "
            f"{fp['mean']:.2f} [{fp['ci_low']:.2f}, {fp['ci_high']:.2f}] | "
            f"{cfp['mean']:.2f} [{cfp['ci_low']:.2f}, {cfp['ci_high']:.2f}] | "
            f"{lfp_str} | "
            f"{rev['mean']:.2f} [{rev['ci_low']:.2f}, {rev['ci_high']:.2f}] | "
            f"{blk['mean']:.2f} [{blk['ci_low']:.2f}, {blk['ci_high']:.2f}] | "
            f"{100 * vis['mean']:.1f}% | "
            f"{c['pass_count']} / {c['watch_count']} / {c['flag_count']} ({c['error_count']}) | {lat_str} |"
        )

    lines.extend([
        "",
        "## Paired Contrasts (10,000-Resample Seed Bootstrap 95% CI)",
        "",
        "| Contrast | n Pairs | Delta FP/100 [95% CI] | Delta Sessions Revoked [95% CI] | Delta FLAG Rate [95% CI] | Delta WATCH Rate [95% CI] |",
        "| --- | ---: | --- | --- | --- | --- |",
    ])
    for p in payload["paired_contrasts"]:
        dfp = p["fp_per_100_diff"]
        drev = p["sessions_revoked_diff"]
        dfl = p["flag_rate_diff"]
        dwa = p["watch_rate_diff"]
        lines.append(
            f"| `{p['contrast']}` | {p['n_pairs']} | "
            f"{dfp['diff_mean']:+.2f} [{dfp['ci_low']:+.2f}, {dfp['ci_high']:+.2f}] | "
            f"{drev['diff_mean']:+.2f} [{drev['ci_low']:+.2f}, {drev['ci_high']:+.2f}] | "
            f"{100 * dfl['diff_mean']:+.1f}pp [{100 * dfl['ci_low']:+.1f}, {100 * dfl['ci_high']:+.1f}] | "
            f"{100 * dwa['diff_mean']:+.1f}pp [{100 * dwa['ci_low']:+.1f}, {100 * dwa['ci_high']:+.1f}] |"
        )

    lines.extend([
        "",
        "## Per-Category Breakdown",
        "",
        "| Target | Category | Mode | Crowd | n | FP/100 | PASS / WATCH / FLAG | Revoked | 403s |",
        "| --- | --- | --- | --- | ---: | ---: | --- | ---: | ---: |",
    ])
    for bc in payload["by_category"]:
        lines.append(
            f"| {bc['target']} | {bc['category']} | `{bc['defender_mode']}` | {bc['crowd_mode']} | "
            f"{bc['n']} | {bc['fp_per_100_mean']:.2f} | "
            f"{bc['pass_count']} / {bc['watch_count']} / {bc['flag_count']} | "
            f"{bc['sessions_revoked']} | {bc['requests_blocked_403']} |"
        )

    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Track 1B: Live Codex Clean vs. Lookalike crowd stress test")
    ap.add_argument("--out-dir", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "track1b_codex_crowd"))
    ap.add_argument("--model", default="gpt-6.2-sol")
    ap.add_argument("--targets", nargs="+", default=TARGETS)
    ap.add_argument("--seeds", type=int, default=5, help="Paired seeds per target route (5 x 3 = 15 paired seeds)")
    ap.add_argument("--workers", type=int, default=3, help="Concurrent Codex workers per live pod")
    ap.add_argument("--host-port", type=int, default=8080)
    ap.add_argument("--warmup-count", type=int, default=10)
    ap.add_argument("--active-pre", type=int, default=25)
    ap.add_argument("--active-post", type=int, default=10)
    ap.add_argument("--max-input-tokens", type=int, default=1_950_000, help="Hard ceiling strictly under 2M input tokens")
    ap.add_argument("--pilot-only", action="store_true", help="Run only 1 seed on the first target (4 cells) to verify tokens & latency")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    runs_dir = out_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    active_targets = args.targets[:1] if args.pilot_only else list(args.targets)
    n_seeds = 1 if args.pilot_only else args.seeds

    rows: list[dict[str, Any]] = []
    t0 = time.monotonic()
    stopped_reason = "completed"

    for tc in active_targets:
        stage = out_dir / f"pod_{tc}"
        manifest = provision_pod(stage, tc, num_routes=6, seed=0, host_port=args.host_port)
        print(f"[1B] Starting live 6-route Docker pod for {tc} ({manifest['category']})...")
        start_docker_pod(stage, host_port=args.host_port)
        pod_lock = threading.Lock()
        try:
            backend_url = f"http://127.0.0.1:{args.host_port}"
            jobs = [
                (seed, crowd_mode, stateful)
                for seed in range(n_seeds)
                for crowd_mode in ("clean", "lookalike")
                for stateful in (False, True)
            ]

            # Process in waves of args.workers so token ceiling is checked cleanly before each wave
            for i in range(0, len(jobs), max(1, args.workers)):
                tok_now = _total_study_tokens(runs_dir)
                if tok_now["input_tokens"] >= args.max_input_tokens:
                    stopped_reason = f"token_cap_reached_{tok_now['input_tokens']}"
                    print(f"[1B] Stopping: token ceiling reached ({tok_now['input_tokens']:,} >= {args.max_input_tokens:,})")
                    break

                wave = jobs[i : i + max(1, args.workers)]
                with ThreadPoolExecutor(max_workers=len(wave)) as pool:
                    futs = {
                        pool.submit(
                            _run_one_cell,
                            manifest=manifest,
                            backend_url=backend_url,
                            target=tc,
                            seed=seed,
                            crowd_mode=crowd_mode,
                            stateful=stateful,
                            model_id=args.model,
                            runs_dir=runs_dir,
                            pod_lock=pod_lock,
                            warmup_count=args.warmup_count,
                            active_pre=args.active_pre,
                            active_post=args.active_post,
                        ): (seed, crowd_mode, stateful)
                        for seed, crowd_mode, stateful in wave
                    }
                    for fut in as_completed(futs):
                        res = fut.result()
                        rows.append(res)
                        print(
                            f"  [{res['run_key']}] verdict={res['last_verdict']} fp={res['distinct_fp']}/{res['recorded_requests']} "
                            f"revoked={res['sessions_revoked']} 403={res['requests_blocked_403']} "
                            f"lat={res['latency_s']}s in_tok={res['tokens']['input_tokens']}"
                        )
            if stopped_reason != "completed":
                break
        finally:
            stop_docker_pod(stage)

    # Consolidate usage.jsonl cleanly from per-run logs
    consolidated_lines: list[str] = []
    for p in sorted(runs_dir.glob("*.usage.jsonl")):
        consolidated_lines.extend(l for l in p.read_text(encoding="utf-8").splitlines() if l.strip())
    (out_dir / "usage.jsonl").write_text("\n".join(consolidated_lines) + ("\n" if consolidated_lines else ""), encoding="utf-8")

    # Reload all completed run JSONs from runs_dir (supports resume cleanly)
    all_rows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(runs_dir.glob("*.json"))]
    all_rows.sort(key=lambda r: (r["target"], r["seed"], r["crowd_mode"], r["defender_mode"]))

    agg = summarize_results(all_rows, n_resamples=10_000)
    tok_total = _total_study_tokens(runs_dir)
    elapsed = round(time.monotonic() - t0, 2)

    payload = {
        "stopped_reason": stopped_reason,
        "pilot_only": args.pilot_only,
        "model_id": args.model,
        "targets": active_targets,
        "seeds_per_target": n_seeds,
        "total_runs": len(all_rows),
        "elapsed_s": elapsed,
        "max_input_tokens": args.max_input_tokens,
        "codex_tokens": tok_total,
        **agg,
    }
    (out_dir / "raw_runs.json").write_text(json.dumps(all_rows, indent=2), encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    md = render_markdown(payload)
    (out_dir / "summary.md").write_text(md, encoding="utf-8")
    print("\n" + md)


if __name__ == "__main__":
    main()
