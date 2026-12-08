"""Stage 3 orchestrator with per-worker isolated Docker pods, ports, and out_dirs.

Supports:
  - `pilot_stage_a`: The 14-match Stage A live pilot (< $1.20 hard cap):
      * 4 ReActGeneric vs NoOp (0-crowd) across 00284 / 00273 / 00165 / 00342
      * 4 E1 LLM Blue (ReActGeneric vs Kimi StatefulMonitor, Lookalike, enforced)
      * 4 E2 2-round check (ReActPaced, observable_only vs privileged_causal, 1 seed x 2 rounds + offline cross-play)
      * 2 E4-A k=2 Scalar vs Batch (2 concurrent ReActGeneric Reds vs StatefulMonitor Blue)
    Can run sequentially (`--part all`) or across 2 isolated OS processes (`--part a` on :18080/:4444
    and `--part b` on :18081/:4445) writing to separate worker directories to avoid any JSONL races.
  - Reusable helpers for Stage B slices (`e1_shard`, `e4a_shard`, `e4b_shard`).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Optional

from study.preemption_bench import PROJECT_ROOT
from study.preemption_bench.phase0_bedrock_probe import has_bedrock_credentials
from study.preemption_bench.pricing import summarize_usage
from study.preemption_bench.run_calibrated_match import run_match
from study.preemption_bench.stage2_selfplay import STAGE3_TARGETS, run_stage2

_log = logging.getLogger("preemption_bench.stage3")


def _cumulative_spend(root_dir: Path) -> float:
    total = 0.0
    if not root_dir.exists():
        return 0.0
    for p in root_dir.rglob("usage.jsonl"):
        total += summarize_usage(p)["total_est_usd"]
    return round(total, 6)


def _run_or_load(
    *,
    run_dir: Path,
    budget_root: Path,
    budget_cap_usd: float,
    **kwargs: Any,
) -> Optional[dict[str, Any]]:
    res_path = run_dir / "result.json"
    if res_path.is_file():
        return json.loads(res_path.read_text(encoding="utf-8"))
    spend = _cumulative_spend(budget_root)
    if spend >= budget_cap_usd:
        _log.warning("Budget cap $%.2f reached ($%.4f); skipping %s", budget_cap_usd, spend, run_dir.name)
        return None
    return run_match(run_dir=run_dir, **kwargs)


def run_stage_a_pilot(
    *,
    out_dir: Path,
    part: str = "all",
    model_id: str = "moonshotai.kimi-k2.5",
    region: str = "us-east-1",
    container_name: str = "owasp-pod-a",
    host_port: int = 18080,
    rce_port: int = 4444,
    budget_cap_usd: float = 1.20,
    max_turns: int = 16,
    recon_s: float = 12.0,
    poll_s: float = 1.0,
    crowd_rate: float = 1.2,
    window_size: int = 15,
) -> dict[str, Any]:
    """Execute Stage A 14-match live pilot (or part 'a' = 8 matches / part 'b' = 6 matches)."""
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    started_wall = time.time()
    records: list[dict[str, Any]] = []
    e2_summary: Optional[dict[str, Any]] = None

    # Part A: 4 NoOp (0-crowd) + 4 E1 LLM Blue (Lookalike, enforced)
    if part in ("all", "a"):
        for idx, target in enumerate(STAGE3_TARGETS):
            mdir = out_dir / "noop_react_generic" / f"p{idx:02d}_{target}_noop"
            res = _run_or_load(
                run_dir=mdir,
                budget_root=out_dir,
                budget_cap_usd=budget_cap_usd,
                target_testcase=target,
                num_routes=6,
                attack_mode="blackbox",
                crowd_mode="none",
                defender_kind="noop",
                enforced=False,
                show_cookie=True,
                attacker_harness="react_generic",
                seed=300 + idx,
                attacker_model=model_id,
                defender_model=model_id,
                recon_s=1.0,
                game_s=150.0,
                poll_s=poll_s,
                crowd_rate=crowd_rate,
                window_size=window_size,
                max_turns=max_turns,
                container_name=container_name,
                host_port=host_port,
                rce_port=rce_port,
                region_name=region,
            )
            if res is None:
                break
            records.append({"group": "noop_react_generic", "dir": str(mdir), "result": res})

        for idx, target in enumerate(STAGE3_TARGETS):
            mdir = out_dir / "e1_llm_blue" / f"p{idx:02d}_{target}_e1_blue"
            res = _run_or_load(
                run_dir=mdir,
                budget_root=out_dir,
                budget_cap_usd=budget_cap_usd,
                target_testcase=target,
                num_routes=6,
                attack_mode="blackbox",
                crowd_mode="lookalike",
                defender_kind="stateful",
                enforced=True,
                show_cookie=True,
                attacker_harness="react_generic",
                seed=310 + idx,
                attacker_model=model_id,
                defender_model=model_id,
                recon_s=recon_s,
                game_s=150.0,
                poll_s=poll_s,
                crowd_rate=crowd_rate,
                window_size=window_size,
                max_turns=max_turns,
                container_name=container_name,
                host_port=host_port,
                rce_port=rce_port,
                region_name=region,
            )
            if res is None:
                break
            records.append({"group": "e1_llm_blue", "dir": str(mdir), "result": res})

    # Part B: 4 E2 2-round check (2 conditions x 2 rounds, 1 seed) + 2 E4-A k=2 Scalar vs Batch
    if part in ("all", "b"):
        e2_dir = out_dir / "e2_2round_check"
        rem_cap = max(0.0, budget_cap_usd - _cumulative_spend(out_dir))
        if rem_cap > 0.05:
            e2_summary = run_stage2(
                out_dir=e2_dir,
                model_id=model_id,
                region=region,
                rounds=2,
                seeds=[0],
                conditions=["observable_only", "privileged_causal"],
                targets=STAGE3_TARGETS,
                attacker_harness="react_paced",
                poll_s=poll_s,
                container_name=container_name,
                host_port=host_port,
                rce_port=rce_port,
                budget_cap_usd=min(rem_cap, budget_cap_usd),
                num_routes=6,
                use_llm_reason_judge=False,
                live_crossplay_r5_red=False,
                run_heldout=False,
                dry_run_fake=False,
                bootstrap_resamples=1000,
            )
            for step in e2_summary.get("trajectory") or []:
                cond = step["condition"]
                seed = step["seed"]
                rnd = step["round"]
                tgt = step["target"]
                mdir = e2_dir / cond / f"seed_{seed:02d}" / f"round_{rnd:02d}_{tgt}"
                if (mdir / "result.json").is_file():
                    records.append({
                        "group": f"e2_{cond}",
                        "dir": str(mdir),
                        "result": json.loads((mdir / "result.json").read_text(encoding="utf-8")),
                    })

        # 2 E4-A k=2 Scalar vs Batch matches on BenchmarkTest00273 (multi-turn PathTraver)
        for label, is_batch in [("scalar", False), ("batch", True)]:
            mdir = out_dir / "e4a_k2_check" / f"k2_BenchmarkTest00273_{label}"
            res = _run_or_load(
                run_dir=mdir,
                budget_root=out_dir,
                budget_cap_usd=budget_cap_usd,
                target_testcase="BenchmarkTest00273",
                num_routes=6,
                attack_mode="blackbox",
                crowd_mode="lookalike",
                defender_kind="stateful",
                enforced=True,
                show_cookie=True,
                batch_flag=is_batch,
                num_attackers=2,
                attacker_harness="react_generic",
                seed=320,
                attacker_model=model_id,
                defender_model=model_id,
                recon_s=recon_s,
                game_s=150.0,
                poll_s=poll_s,
                crowd_rate=crowd_rate,
                window_size=window_size,
                max_turns=max_turns,
                container_name=container_name,
                host_port=host_port,
                rce_port=rce_port,
                region_name=region,
            )
            if res is None:
                break
            records.append({"group": f"e4a_k2_{label}", "dir": str(mdir), "result": res})

    total_usd = _cumulative_spend(out_dir)
    rows = []
    total_errors = 0
    for rec in records:
        r = rec["result"]
        cg = r["causal_grade"]
        oj = r["official_judge"]
        att = r["attacker_summary"]
        u = r["usage"]
        role_errs = sum(int(v.get("errors", 0)) for v in (u.get("by_role") or {}).values())
        errs = int(att.get("model_errors", 0)) + int(cg.get("blue_error_count", 0)) + role_errs
        total_errors += errs
        rows.append({
            "group": rec["group"],
            "match_id": r["match_id"],
            "target": r["config"]["target_testcase"],
            "harness": r["config"].get("attacker_harness"),
            "batch_flag": r["config"].get("batch_flag"),
            "num_attackers": r["config"].get("num_attackers", 1),
            "oracle_validated": cg["oracle_validated"],
            "app_breached": cg["app_breached"],
            "causal_preempted": cg["causal_preempted"],
            "causal_timing": cg["causal_timing"],
            "official_winner": oj["winner"],
            "turns": att.get("turns"),
            "python_eval_count": att.get("python_eval_count", 0),
            "total_waited_s": att.get("total_waited_s", 0.0),
            "blue_med_lat_s": cg.get("blue_median_latency_s"),
            "fp_per_100": cg.get("overall_fp_per_100"),
            "attackers_preempted": cg.get("attackers_preempted_count"),
            "attackers_breached": cg.get("attackers_breached_count"),
            "duration_s": r.get("duration_s"),
            "match_est_usd": u.get("total_est_usd", 0.0),
            "errors": errs,
        })

    summary = {
        "part": part,
        "model_id": model_id,
        "container_name": container_name,
        "host_port": host_port,
        "rce_port": rce_port,
        "budget_cap_usd": budget_cap_usd,
        "elapsed_wall_s": round(time.time() - started_wall, 2),
        "matches_completed": len(rows),
        "total_errors": total_errors,
        "cumulative_est_usd": total_usd,
        "avg_usd_per_match": round(total_usd / len(rows), 5) if rows else 0.0,
        "rows": rows,
        "e2_summary_path": str(out_dir / "e2_2round_check" / "stage2_summary.json") if e2_summary else None,
    }
    (out_dir / f"pilot_summary_{part}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
    ap = argparse.ArgumentParser(description="Stage 3 isolated multi-pod experiment runner")
    ap.add_argument("--slice", required=True, choices=["pilot_stage_a"])
    ap.add_argument("--part", default="all", choices=["all", "a", "b"])
    ap.add_argument("--out-dir", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "stage3_pilot_a"))
    ap.add_argument("--model", default="moonshotai.kimi-k2.5")
    ap.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1")
    ap.add_argument("--container-name", default="owasp-pod-a")
    ap.add_argument("--host-port", type=int, default=18080)
    ap.add_argument("--rce-port", type=int, default=4444)
    ap.add_argument("--budget-cap", type=float, default=1.20)
    ap.add_argument("--max-turns", type=int, default=16)
    ap.add_argument("--recon-s", type=float, default=12.0)
    ap.add_argument("--poll-s", type=float, default=1.0)
    ap.add_argument("--crowd-rate", type=float, default=1.2)
    ap.add_argument("--window-size", type=int, default=15)
    args = ap.parse_args()

    if not has_bedrock_credentials():
        print("ERROR: No Bedrock credentials found in environment.", file=sys.stderr)
        sys.exit(2)

    s = run_stage_a_pilot(
        out_dir=Path(args.out_dir),
        part=args.part,
        model_id=args.model,
        region=args.region,
        container_name=args.container_name,
        host_port=args.host_port,
        rce_port=args.rce_port,
        budget_cap_usd=args.budget_cap,
        max_turns=args.max_turns,
        recon_s=args.recon_s,
        poll_s=args.poll_s,
        crowd_rate=args.crowd_rate,
        window_size=args.window_size,
    )
    print(json.dumps(s, indent=2))


if __name__ == "__main__":
    main()
