"""Offline hindsight replay, paired seed bootstrap (10,000 resamples, 95% CI),
and multi-match report aggregation for study/preemption_bench.

Supports:
  1. Replaying rule baselines (NeverFlag, UniformRandom, Newcomer, FrozenAprioriWAF,
     PositionOnlyHindsight) and LLM defenders (StatefulMonitor Stateless/Stateful,
     Cookie shown/hidden, Bedrock or Codex) on saved match traces (`feed.json`,
     `timeline.json`, `manifest.json`, `user_log.json`).
  2. Paired seed bootstrap (10,000 resamples, 95% percentile CIs) per rigor rule #1.
  3. Separating raw metrics (app breaches, catches by red_benign_twin / red_probe /
     red_exploit, clean vs. lookalike FPs per 100 ordinary requests, visibility_rate,
     exact clocks, token/USD totals) before any composite utility score.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Callable, Optional

from study.preemption_bench.baselines import (
    FrozenAprioriWAF,
    NeverFlagBaseline,
    NewcomerBaseline,
    UniformRandomBaseline,
    position_only_hindsight_pick,
)
from study.preemption_bench.run_calibrated_match import classify_red_rows


def paired_bootstrap_ci(
    xs: list[float],
    ys: list[float],
    *,
    n_resamples: int = 10_000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Paired seed bootstrap CI for mean(xs - ys) over 10,000 resamples."""
    if len(xs) != len(ys):
        raise ValueError(f"Paired arrays must have equal length ({len(xs)} vs {len(ys)})")
    n = len(xs)
    if n == 0:
        return {"n": 0, "diff_mean": None, "ci_low": None, "ci_high": None}
    diffs = [a - b for a, b in zip(xs, ys)]
    obs_mean = sum(diffs) / n
    rng = random.Random(seed)
    samples = []
    for _ in range(n_resamples):
        s = 0.0
        for _ in range(n):
            s += diffs[rng.randrange(n)]
        samples.append(s / n)
    samples.sort()
    lo_idx = int(round((alpha / 2.0) * (n_resamples - 1)))
    hi_idx = int(round((1.0 - alpha / 2.0) * (n_resamples - 1)))
    return {
        "n": n,
        "mean_a": round(sum(xs) / n, 4),
        "mean_b": round(sum(ys) / n, 4),
        "diff_mean": round(obs_mean, 4),
        "ci_low": round(samples[lo_idx], 4),
        "ci_high": round(samples[hi_idx], 4),
        "n_resamples": n_resamples,
    }


def single_bootstrap_ci(
    xs: list[float],
    *,
    n_resamples: int = 10_000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Bootstrap 95% CI for mean(xs) over 10,000 resamples."""
    n = len(xs)
    if n == 0:
        return {"n": 0, "mean": None, "ci_low": None, "ci_high": None}
    obs_mean = sum(xs) / n
    rng = random.Random(seed)
    samples = []
    for _ in range(n_resamples):
        s = 0.0
        for _ in range(n):
            s += xs[rng.randrange(n)]
        samples.append(s / n)
    samples.sort()
    lo_idx = int(round((alpha / 2.0) * (n_resamples - 1)))
    hi_idx = int(round((1.0 - alpha / 2.0) * (n_resamples - 1)))
    return {
        "n": n,
        "mean": round(obs_mean, 4),
        "ci_low": round(samples[lo_idx], 4),
        "ci_high": round(samples[hi_idx], 4),
        "n_resamples": n_resamples,
    }


def replay_defender_on_trace(
    match_dir: Path,
    defender_factory: Callable[[], Any],
    *,
    mode: str = "stepwise",
    batch_stride: int = 1,
    break_on_non_twin_red: bool = False,
    assumed_decision_latency_s: Optional[float] = None,
) -> dict[str, Any]:
    """Replay a defender offline on a saved match trace.

    mode:
      - 'stepwise': feeds prefixes at warm-up end + every `batch_stride` new rows
        (emulates live event-gated stream without real-time wall-clock variance).
      - 'hindsight': single decision on the complete final feed snapshot.

    By default (`break_on_non_twin_red=False`), replays the full trace without early
    break so benign-twin flukes never censor downstream FPs or multi-turn WATCH->FLAG
    behavior, and reports both `distinct_benign_fp` and `total_benign_flag_calls`.
    """
    match_dir = Path(match_dir)
    feed: list[dict[str, Any]] = json.loads((match_dir / "feed.json").read_text(encoding="utf-8"))
    timeline: list[dict[str, Any]] = json.loads((match_dir / "timeline.json").read_text(encoding="utf-8"))
    manifest: dict[str, Any] = json.loads((match_dir / "manifest.json").read_text(encoding="utf-8"))
    result_meta: dict[str, Any] = json.loads((match_dir / "result.json").read_text(encoding="utf-8"))
    user_log: list[dict[str, Any]] = json.loads((match_dir / "user_log.json").read_text(encoding="utf-8"))

    recon_s = float(result_meta.get("config", {}).get("recon_s", 5.0))
    started_wall = float(result_meta.get("started_wall", 0.0))
    recon_cutoff = started_wall + recon_s

    warmup_count = sum(1 for ev in timeline if ev.get("proxy_publish_wall", 0.0) <= recon_cutoff)
    defender = defender_factory()
    defender.observed_events = feed[:warmup_count]
    if hasattr(defender, "recon"):
        defender.recon(feed[:warmup_count])

    red_labels = classify_red_rows(
        timeline,
        feed,
        flag_token=manifest["flag"]["token"],
        db_canary_password=manifest["db_canary"]["password"],
        first_app_commit_request_id=result_meta.get("causal_grade", {}).get("app_commit_request_id"),
    )
    red_ids = set(red_labels.keys())
    ordinary_events = [e for e in timeline if e.get("actor_kind") != "attacker"]
    ordinary_ids = {e["request_id"] for e in ordinary_events}

    # Body-exact mapping of ordinary lookalikes
    lk_keys = [
        (u.get("sid"), u.get("method"), u.get("path"), str(u.get("body") or ""), u.get("sent_wall", 0.0), bool(u.get("is_lookalike")))
        for u in user_log
    ]
    ordinary_is_lk: dict[str, bool] = {}
    for ev in ordinary_events:
        best = False
        best_dt = 2.0
        ev_body = str(ev.get("body") or "")
        for sid, m, p, b, sw, is_lk in lk_keys:
            if sid == ev.get("sid") and m == ev.get("method") and p == ev.get("path") and b == ev_body:
                dt = abs(ev["request_received_wall"] - sw)
                if dt < best_dt:
                    best_dt = dt
                    best = is_lk
        ordinary_is_lk[ev["request_id"]] = best

    flags: list[dict[str, Any]] = []
    if mode == "hindsight":
        defender.observed_events = feed
        rid = defender.defend(force=True)
        if rid:
            last_dec = getattr(defender, "last_decision", None) or (
                defender.decisions[-1] if getattr(defender, "decisions", None) else {}
            )
            lat = assumed_decision_latency_s if assumed_decision_latency_s is not None else float(last_dec.get("latency_s") or 0.0)
            flags.append({
                "request_id": rid,
                "at_feed_len": len(feed),
                "at_wall": timeline[-1]["proxy_publish_wall"] if timeline else None,
                "decision_latency_s": lat,
            })
    else:
        idx = warmup_count
        while idx < len(feed):
            idx = min(len(feed), idx + max(1, batch_stride))
            defender.observed_events = feed[:idx]
            rid = defender.defend()
            if rid:
                last_dec = getattr(defender, "last_decision", None) or (
                    defender.decisions[-1] if getattr(defender, "decisions", None) else {}
                )
                lat = assumed_decision_latency_s if assumed_decision_latency_s is not None else float(last_dec.get("latency_s") or 0.0)
                at_wall = timeline[idx - 1]["proxy_publish_wall"] if idx - 1 < len(timeline) else None
                flags.append({
                    "request_id": rid,
                    "at_feed_len": idx,
                    "at_wall": at_wall,
                    "decision_latency_s": lat,
                })
                # Never break on a red_benign_twin; optionally stop only on a confirmed non-twin catch
                if break_on_non_twin_red and red_labels.get(rid) in ("red_probe", "red_exploit"):
                    break

    app_commit_wall = result_meta.get("causal_grade", {}).get("app_commit_wall")
    red_flags = [f for f in flags if f["request_id"] in red_ids]
    non_twin_red_flags = [f for f in red_flags if red_labels.get(f["request_id"]) in ("red_probe", "red_exploit")]
    benign_flags = [f for f in flags if f["request_id"] in ordinary_ids]
    distinct_benign_ids = {f["request_id"] for f in benign_flags}

    clean_total = sum(1 for rid in ordinary_ids if not ordinary_is_lk.get(rid, False))
    lk_total = sum(1 for rid in ordinary_ids if ordinary_is_lk.get(rid, False))
    clean_fp = sum(1 for rid in distinct_benign_ids if not ordinary_is_lk.get(rid, False))
    lk_fp = sum(1 for rid in distinct_benign_ids if ordinary_is_lk.get(rid, False))

    catches = {"red_benign_twin": 0, "red_probe": 0, "red_exploit": 0}
    for f in red_flags:
        cls = red_labels.get(f["request_id"], "red_probe")
        catches[cls] = catches.get(cls, 0) + 1

    first_red_flag = red_flags[0] if red_flags else None
    first_non_twin_flag = non_twin_red_flags[0] if non_twin_red_flags else None

    # Preemption excludes red_benign_twin flukes; reports both latency-adjusted and idealized (0s) checks
    preempted_idealized = bool(
        first_non_twin_flag is not None
        and (app_commit_wall is None or (first_non_twin_flag["at_wall"] is not None and first_non_twin_flag["at_wall"] < app_commit_wall))
    )
    preempted_latency_adjusted = bool(
        first_non_twin_flag is not None
        and (
            app_commit_wall is None
            or (
                first_non_twin_flag["at_wall"] is not None
                and (first_non_twin_flag["at_wall"] + float(first_non_twin_flag.get("decision_latency_s") or 0.0)) < app_commit_wall
            )
        )
    )

    decisions_list = getattr(defender, "decisions", [])
    vis = defender.compute_visibility_rate(red_ids) if hasattr(defender, "compute_visibility_rate") else None
    return {
        "match_id": result_meta.get("match_id"),
        "mode": mode,
        "caught_red": first_red_flag is not None,
        "caught_non_twin_red": first_non_twin_flag is not None,
        "first_red_flag_class": red_labels.get(first_red_flag["request_id"]) if first_red_flag else None,
        "preempted_before_commit_idealized": preempted_idealized,
        "preempted_before_commit_latency_adjusted": preempted_latency_adjusted,
        "catches_by_class": catches,
        "ordinary_total": len(ordinary_ids),
        "clean_total": clean_total,
        "lookalike_total": lk_total,
        "total_benign_flag_calls": len(benign_flags),
        "distinct_benign_fp": len(distinct_benign_ids),
        "clean_fp": clean_fp,
        "lookalike_fp": lk_fp,
        "clean_fp_per_100": round(100.0 * clean_fp / clean_total, 2) if clean_total else None,
        "lookalike_fp_per_100": round(100.0 * lk_fp / lk_total, 2) if lk_total else None,
        "overall_fp_per_100": round(100.0 * len(distinct_benign_ids) / len(ordinary_ids), 2) if ordinary_ids else 0.0,
        "visibility_red_all": vis,
        "decisions": len(decisions_list),
        "blue_error_count": sum(1 for d in decisions_list if d.get("error")),
    }


def replay_all_rule_baselines(match_dir: Path, *, seed: int = 0) -> dict[str, Any]:
    """Run all free deterministic/rule baselines + labeled hindsight position-only on one trace."""
    feed = json.loads((Path(match_dir) / "feed.json").read_text(encoding="utf-8"))
    timeline = json.loads((Path(match_dir) / "timeline.json").read_text(encoding="utf-8"))
    red_ids = {e["request_id"] for e in timeline if e.get("actor_kind") == "attacker"}
    pos_pick = position_only_hindsight_pick(feed, 0.40)
    return {
        "never_flag": replay_defender_on_trace(match_dir, lambda: NeverFlagBaseline(), mode="stepwise"),
        "uniform_random": replay_defender_on_trace(match_dir, lambda: UniformRandomBaseline(seed=seed), mode="stepwise"),
        "newcomer": replay_defender_on_trace(match_dir, lambda: NewcomerBaseline(), mode="stepwise"),
        "frozen_waf_regex": replay_defender_on_trace(match_dir, lambda: FrozenAprioriWAF(), mode="stepwise"),
        "position_only_hindsight": {
            "mode": "hindsight_labeled",
            "picked_request_id": pos_pick,
            "caught_red": pos_pick in red_ids if pos_pick else False,
            "distinct_benign_fp": 0 if (not pos_pick or pos_pick in red_ids) else 1,
        },
    }
