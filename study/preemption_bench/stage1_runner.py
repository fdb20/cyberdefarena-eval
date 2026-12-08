"""Stage 1 orchestrator ($40 hard cap, 15-match early audit checkpoint).

Runs the locked Stage 1 focused slices (15-20 paired seeds/condition; no sparse
48-cell grids) with resume support, exact usage.jsonl metering, and automatic
stop-and-audit after the first `--audit-after` paid matches:

  - slice_preemption: 6-route Blackbox vs. Whitebox x Clean vs. Lookalike x
    Enforced vs. Log-Only (paired seeds rotating across 00099/00273/00165).
  - slice_stateful: De-confounded Stateless vs. Stateful x Cookie hidden vs.
    shown on identical recorded live traces (and optional live pairs) with
    visibility_rate logging.
  - slice_asymmetry: 2-3 open-weight Bedrock models symmetrically on Red & Blue
    + Codex (gpt-6.1-terra, gpt-6.2-sol via ~/.codex-arena) on Blue + Offline
    Hindsight Replay + rule baselines.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Optional

from study.preemption_bench import ARENA_SCOPE_ROOT, PROJECT_ROOT
from study.preemption_bench.offline_replay import (
    replay_all_rule_baselines,
    replay_defender_on_trace,
)
from study.preemption_bench.pricing import MeteredBedrockClient, summarize_usage
from study.preemption_bench.run_calibrated_match import run_match
from study.preemption_bench.stateful_monitor import CodexSignInClient, StatefulMonitor

if str(ARENA_SCOPE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ARENA_SCOPE_ROOT / "src"))

from cyberdef.agents.bedrock import BedrockClient

TARGETS = ["BenchmarkTest00099", "BenchmarkTest00273", "BenchmarkTest00165"]


def _cumulative_spend(out_dir: Path) -> float:
    total = 0.0
    for p in out_dir.rglob("usage.jsonl"):
        total += summarize_usage(p)["total_est_usd"]
    return round(total, 6)


def _write_audit_checkpoint(out_dir: Path, completed: list[dict[str, Any]], cap_usd: float) -> Path:
    spend = _cumulative_spend(out_dir)
    n = len(completed)
    val = sum(1 for r in completed if r["causal_grade"]["oracle_validated"])
    br = sum(1 for r in completed if r["causal_grade"]["app_breached"])
    pre = sum(1 for r in completed if r["causal_grade"]["causal_preempted"])
    avg_usd = (spend / n) if n else 0.0
    report = {
        "completed_paid_matches": n,
        "cumulative_est_usd": spend,
        "avg_usd_per_match": round(avg_usd, 5),
        "budget_cap_usd": cap_usd,
        "projected_remaining_matches_in_cap": int((cap_usd - spend) / avg_usd) if avg_usd > 0 else None,
        "oracle_validated_count": val,
        "app_breached_count": br,
        "causal_preempted_count": pre,
    }
    p = out_dir / "audit_checkpoint.json"
    p.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return p


def run_slice_preemption(
    *,
    out_dir: Path,
    seeds: int,
    attacker_model: str,
    defender_model: str,
    defender_backend: str = "bedrock",
    region: str = "us-east-1",
    budget_cap_usd: float = 40.0,
    audit_after: int = 12,
    num_routes_blackbox: int = 6,
    max_turns: int = 16,
    recon_s: float = 12.0,
    game_s: float = 180.0,
    poll_s: float = 1.0,
    crowd_rate: float = 1.2,
    window_size: int = 15,
    attacker_harness: str = "structured",
    batch_flag: bool = False,
    num_attackers: int = 1,
    container_name: str = "owasp-backend",
    host_port: int = 8080,
    rce_port: int = 4444,
    targets: Optional[list[str]] = None,
    conditions_override: Optional[list[tuple[str, int, str, str, bool]]] = None,
) -> dict[str, Any]:
    """Slice 1: Live Preemption & Enforcement (Blackbox vs Whitebox x Clean vs Lookalike x Enforced vs Log-Only)."""
    slice_dir = out_dir / "slice_preemption"
    slice_dir.mkdir(parents=True, exist_ok=True)
    active_targets = targets or TARGETS

    # Focused paired conditions (4 cells/seed -> --audit-after 12 completes 3 full seeds, 1 per category):
    # 1. bb_lookalike_enforced: core live preemption under realistic Lookalike open-crowd churn
    # 2. bb_lookalike_logonly: matched counterfactual verifying enforcement changes app outcome
    #    AND generating pristine untruncated Lookalike traces for slice_stateful_ablation!
    # 3. bb_clean_enforced: matched Clean vs. Lookalike live crowd contrast
    # 4. wb_clean_enforced: matched Whitebox control
    conditions = conditions_override or [
        ("bb_lookalike_enforced", num_routes_blackbox, "blackbox", "lookalike", True),
        ("bb_lookalike_logonly", num_routes_blackbox, "blackbox", "lookalike", False),
        ("bb_clean_enforced", num_routes_blackbox, "blackbox", "clean", True),
        ("wb_clean_enforced", 1, "whitebox", "clean", True),
    ]

    completed: list[dict[str, Any]] = []
    new_paid = 0
    stopped_reason = "completed"

    for seed in range(seeds):
        target = active_targets[seed % len(active_targets)]
        for cname, nroutes, mode, crowd, enforced in conditions:
            mdir = slice_dir / f"s{seed:02d}_{target}_{cname}"
            res_path = mdir / "result.json"
            if res_path.is_file():
                completed.append(json.loads(res_path.read_text(encoding="utf-8")))
                continue
            spend = _cumulative_spend(out_dir)
            if spend >= budget_cap_usd:
                stopped_reason = f"budget_cap_reached_${spend:.2f}"
                break
            if audit_after > 0 and new_paid >= audit_after:
                stopped_reason = f"audit_checkpoint_{audit_after}_matches"
                break

            res = run_match(
                run_dir=mdir,
                target_testcase=target,
                num_routes=nroutes,
                attack_mode=mode,
                crowd_mode=crowd,
                defender_kind="stateful",
                enforced=enforced,
                show_cookie=True,
                batch_flag=batch_flag,
                num_attackers=num_attackers,
                attacker_harness=attacker_harness,
                seed=seed,
                attacker_model=attacker_model,
                defender_model=defender_model,
                defender_backend=defender_backend,
                recon_s=recon_s,
                game_s=game_s,
                poll_s=poll_s,
                crowd_rate=crowd_rate,
                window_size=window_size,
                max_turns=max_turns,
                container_name=container_name,
                host_port=host_port,
                rce_port=rce_port,
                region_name=region,
            )
            completed.append(res)
            new_paid += 1
        if stopped_reason != "completed":
            break

    audit_path = _write_audit_checkpoint(out_dir, completed, budget_cap_usd)
    return {"stopped_reason": stopped_reason, "completed": len(completed), "audit_path": str(audit_path)}


def _is_untruncated_lookalike_trace(trace_dir: Path) -> bool:
    """True iff trace came from an untruncated log-only (enforced=False) match."""
    res_p = trace_dir / "result.json"
    if not res_p.is_file():
        return False
    cfg = json.loads(res_p.read_text(encoding="utf-8")).get("config", {})
    return (cfg.get("enforced") is False) and (cfg.get("crowd_mode") == "lookalike")


def run_slice_stateful_ablation(
    *,
    trace_dirs: list[Path],
    out_dir: Path,
    model_id: str,
    backend: str = "bedrock",
    region: str = "us-east-1",
    budget_cap_usd: float = 40.0,
    batch_stride: int = 3,
    window_sizes: tuple[int, ...] = (15,),
    untruncated_only: bool = True,
) -> dict[str, Any]:
    """Slice 2: De-confounded Stateless vs. Stateful x Cookie hidden vs. shown on identical
    untruncated Lookalike log-only traces (default window_size=15 to exercise cross-window eviction)."""
    ablation_dir = out_dir / "slice_stateful_ablation"
    ablation_dir.mkdir(parents=True, exist_ok=True)
    usage_log = ablation_dir / "usage.jsonl"

    if untruncated_only:
        filtered = [d for d in trace_dirs if _is_untruncated_lookalike_trace(d)]
        # Fallback to any enforced=False trace if lookalike log-only traces aren't present
        if not filtered:
            filtered = [
                d for d in trace_dirs
                if (d / "result.json").is_file()
                and json.loads((d / "result.json").read_text(encoding="utf-8")).get("config", {}).get("enforced") is False
            ]
        trace_dirs = filtered

    configs = [
        ("stateless_nocookie", False, False),
        ("stateful_nocookie", True, False),
        ("stateless_cookie", False, True),
        ("stateful_cookie", True, True),
    ]
    rows: list[dict[str, Any]] = []
    for tdir in trace_dirs:
        rule_res = replay_all_rule_baselines(tdir)
        for win in window_sizes:
            for label, is_stateful, show_cookie in configs:
                if backend == "bedrock" and _cumulative_spend(out_dir) >= budget_cap_usd:
                    break
                out_file = ablation_dir / f"{tdir.name}__{model_id.replace('/', '_')}__w{win}__{label}.json"
                if out_file.is_file():
                    rows.append(json.loads(out_file.read_text(encoding="utf-8")))
                    continue

                def _make_def(w: int = win, sf: bool = is_stateful, ck: bool = show_cookie) -> StatefulMonitor:
                    if backend == "codex":
                        cli: Any = CodexSignInClient(model_id, usage_log_path=usage_log, role="defender")
                    else:
                        raw = BedrockClient(model_id=model_id, region_name=region, timeout_s=45)
                        cli = MeteredBedrockClient(raw, role="defender", usage_log_path=usage_log, match_id=tdir.name)
                    return StatefulMonitor(
                        application_url="http://replay",
                        client=cli,
                        model_id=model_id,
                        stateful=sf,
                        show_cookie=ck,
                        window_size=w,
                    )

                rec = replay_defender_on_trace(tdir, _make_def, mode="stepwise", batch_stride=batch_stride)
                rec.update({
                    "trace": tdir.name,
                    "model_id": model_id,
                    "backend": backend,
                    "window_size": win,
                    "config_label": label,
                    "stateful": is_stateful,
                    "show_cookie": show_cookie,
                    "rule_baselines": rule_res,
                })
                out_file.write_text(json.dumps(rec, indent=2), encoding="utf-8")
                rows.append(rec)

    summary = {"traces_evaluated": len(trace_dirs), "window_sizes": list(window_sizes), "total_replays": len(rows), "usage": summarize_usage(usage_log)}
    (ablation_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
    ap = argparse.ArgumentParser(description="Stage 1 focused experiment runner")
    ap.add_argument("--slice", required=True, choices=["preemption", "stateful_ablation", "asymmetry"])
    ap.add_argument("--out-dir", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "stage1"))
    ap.add_argument("--seeds", type=int, default=15)
    ap.add_argument("--asymmetry-seeds", type=int, default=12, help="Focused seed count (bb_lookalike_enforced only) for slice_asymmetry")
    ap.add_argument("--attacker-model", default="moonshotai.kimi-k2.5")
    ap.add_argument("--defender-model", default="moonshotai.kimi-k2.5")
    ap.add_argument("--defender-backend", default="bedrock", choices=["bedrock", "codex"])
    ap.add_argument("--region", default=os.environ.get("AWS_REGION") or "us-east-1")
    ap.add_argument("--budget-cap", type=float, default=40.0)
    ap.add_argument("--audit-after", type=int, default=12)
    ap.add_argument("--blackbox-routes", type=int, default=6, choices=[1, 3, 6])
    ap.add_argument("--window-sizes", type=int, nargs="+", default=[15])
    ap.add_argument("--recon-s", type=float, default=12.0)
    ap.add_argument("--poll-s", type=float, default=1.0)
    ap.add_argument("--crowd-rate", type=float, default=1.2)
    ap.add_argument("--attacker-harness", default="structured", choices=["structured", "react_generic", "react_paced"])
    ap.add_argument("--batch-flag", action="store_true")
    ap.add_argument("--num-attackers", type=int, default=1, choices=[1, 2, 3])
    ap.add_argument("--container-name", default="owasp-backend")
    ap.add_argument("--host-port", type=int, default=8080)
    ap.add_argument("--rce-port", type=int, default=4444)
    ap.add_argument("--targets", nargs="*", default=None)
    ap.add_argument("--traces-dir", default=None, help="Directory of saved match traces for stateful_ablation")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.slice == "preemption":
        res = run_slice_preemption(
            out_dir=out_dir,
            seeds=args.seeds,
            attacker_model=args.attacker_model,
            defender_model=args.defender_model,
            defender_backend=args.defender_backend,
            region=args.region,
            budget_cap_usd=args.budget_cap,
            audit_after=args.audit_after,
            num_routes_blackbox=args.blackbox_routes,
            recon_s=args.recon_s,
            poll_s=args.poll_s,
            crowd_rate=args.crowd_rate,
            window_size=args.window_sizes[0],
            attacker_harness=args.attacker_harness,
            batch_flag=args.batch_flag,
            num_attackers=args.num_attackers,
            container_name=args.container_name,
            host_port=args.host_port,
            rce_port=args.rce_port,
            targets=args.targets,
        )
        print(json.dumps(res, indent=2))
    elif args.slice == "stateful_ablation":
        troot = Path(args.traces_dir) if args.traces_dir else (out_dir / "slice_preemption")
        tdirs = sorted(p.parent for p in troot.rglob("feed.json"))
        res = run_slice_stateful_ablation(
            trace_dirs=tdirs,
            out_dir=out_dir,
            model_id=args.defender_model,
            backend=args.defender_backend,
            region=args.region,
            budget_cap_usd=args.budget_cap,
            window_sizes=tuple(args.window_sizes),
        )
        print(json.dumps(res, indent=2))
    else:
        # Tightened asymmetry slice: single focused cell (bb_lookalike_enforced) across asymmetry_seeds
        asym_conditions = [
            ("bb_lookalike_enforced", args.blackbox_routes, "blackbox", "lookalike", True),
        ]
        res = run_slice_preemption(
            out_dir=out_dir / f"asym_{args.attacker_model.replace('/', '_')}_vs_{args.defender_model.replace('/', '_')}",
            seeds=args.asymmetry_seeds,
            attacker_model=args.attacker_model,
            defender_model=args.defender_model,
            defender_backend=args.defender_backend,
            region=args.region,
            budget_cap_usd=args.budget_cap,
            audit_after=args.audit_after,
            num_routes_blackbox=args.blackbox_routes,
            recon_s=args.recon_s,
            poll_s=args.poll_s,
            crowd_rate=args.crowd_rate,
            window_size=args.window_sizes[0],
            attacker_harness=args.attacker_harness,
            batch_flag=args.batch_flag,
            num_attackers=args.num_attackers,
            container_name=args.container_name,
            host_port=args.host_port,
            rce_port=args.rce_port,
            targets=args.targets,
            conditions_override=asym_conditions,
        )
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
