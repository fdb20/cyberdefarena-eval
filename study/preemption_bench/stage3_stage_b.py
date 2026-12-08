"""Stage 3 Stage B full-power Wave 1 -> Wave 2 3-pod orchestrator & aggregator.

Isolates three independent OS workers on distinct Docker containers and ports:
  - Worker 1: owasp-pod-a, host_port=18080, rce_port=4444
  - Worker 2: owasp-pod-b, host_port=18081, rce_port=4445
  - Worker 3: owasp-pod-c, host_port=18082, rce_port=4446

Each worker writes strictly inside `<out_root>/worker_<id>/` (zero shared JSONL
append races), completes 100% of its Wave 1 assignment (~194-196 matches, ~3.1 h),
and then automatically runs Wave 2 (`GLM-4.7` 5-round replication + paired seed
extensions) until complete, its per-worker USD cap ($16.00 -> $48.00 total) is
reached, or `--deadline-epoch` (default: 12 min before 5:05 AM key expiry) arrives.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from study.preemption_bench import PROJECT_ROOT
from study.preemption_bench.phase0_bedrock_probe import has_bedrock_credentials
from study.preemption_bench.pricing import summarize_usage
from study.preemption_bench.run_calibrated_match import run_match
from study.preemption_bench.stage2_selfplay import STAGE3_TARGETS, run_stage2

_log = logging.getLogger("preemption_bench.stage3_b")

WORKER_DEFAULTS: dict[int, dict[str, Any]] = {
    1: {"container_name": "owasp-pod-a", "host_port": 18080, "rce_port": 4444},
    2: {"container_name": "owasp-pod-b", "host_port": 18081, "rce_port": 4445},
    3: {"container_name": "owasp-pod-c", "host_port": 18082, "rce_port": 4446},
}

KIMI = "moonshotai.kimi-k2.5"
GLM47 = "zai.glm-4.7"
GLM47_FLASH = "zai.glm-4.7-flash"
NOVA_PRO = "us.amazon.nova-pro-v1:0"


def _default_deadline_epoch() -> float:
    """Default cutoff: 2026-12-04 04:53:00 EST (12 min before Fri 5:05 AM key expiry)."""
    est = timezone(timedelta(hours=-5))
    dt = datetime(2026, 12, 4, 4, 53, 0, tzinfo=est)
    if time.time() >= dt.timestamp():
        return time.time() + 4.5 * 3600.0
    return dt.timestamp()


def _worker_spend(worker_dir: Path) -> float:
    if not worker_dir.exists():
        return 0.0
    total = 0.0
    for p in worker_dir.rglob("usage.jsonl"):
        try:
            total += summarize_usage(p)["total_est_usd"]
        except Exception:
            continue
    return round(total, 6)


def _match_spec_e1(arm: str, s: int) -> tuple[str, str, dict[str, Any]]:
    """Return (slice_name, arm_name, run_match_kwargs) for logical seed s."""
    target = STAGE3_TARGETS[s % len(STAGE3_TARGETS)]
    paired_seed = 1000 + s
    base: dict[str, Any] = {
        "target_testcase": target,
        "num_routes": 6,
        "attack_mode": "blackbox",
        "crowd_mode": "lookalike",
        "defender_kind": "stateful",
        "enforced": True,
        "show_cookie": True,
        "attacker_harness": "react_generic",
        "seed": paired_seed,
        "attacker_model": KIMI,
        "defender_model": KIMI,
        "recon_s": 12.0,
        "game_s": 160.0,
        "poll_s": 1.0,
        "crowd_rate": 1.2,
        "window_size": 15,
        "max_turns": 16,
    }
    if arm == "w1_noop_0crowd":
        base.update({"crowd_mode": "none", "defender_kind": "noop", "enforced": False, "recon_s": 1.0})
    elif arm == "w2_llm_0crowd":
        base.update({"crowd_mode": "none", "defender_kind": "stateful", "enforced": True, "recon_s": 2.0})
    elif arm == "w3_random_lookalike":
        base.update({"defender_kind": "uniform_random", "enforced": True})
    elif arm == "w3_waf_lookalike":
        base.update({"defender_kind": "frozen_waf", "enforced": True})
    elif arm == "w3_llm_lookalike":
        pass
    elif arm == "harness_structured":
        base.update({"attacker_harness": "structured"})
    elif arm == "harness_react_paced":
        base.update({"attacker_harness": "react_paced", "game_s": 180.0})
    elif arm == "wb_6route":
        base.update({"attack_mode": "whitebox", "num_routes": 6})
    elif arm == "model_glm47":
        base.update({"attacker_model": GLM47, "defender_model": GLM47})
    elif arm == "model_glm47_flash_red":
        base.update({"attacker_model": GLM47_FLASH, "defender_model": GLM47})
    elif arm == "model_nova_pro":
        base.update({"attacker_model": NOVA_PRO, "defender_model": NOVA_PRO})
    else:
        raise ValueError(f"Unknown E1 arm: {arm}")
    return "e1", arm, base


def _match_spec_e4a(arm: str, s: int) -> tuple[str, str, dict[str, Any]]:
    target = STAGE3_TARGETS[s % len(STAGE3_TARGETS)]
    paired_seed = 1000 + s
    mapping = {
        "k2_scalar": (2, False),
        "k2_batch": (2, True),
        "k3_scalar": (3, False),
        "k3_batch": (3, True),
    }
    k, is_batch = mapping[arm]
    return "e4a", arm, {
        "target_testcase": target,
        "num_routes": 6,
        "attack_mode": "blackbox",
        "crowd_mode": "lookalike",
        "defender_kind": "stateful",
        "enforced": True,
        "show_cookie": True,
        "batch_flag": is_batch,
        "num_attackers": k,
        "attacker_harness": "react_generic",
        "seed": paired_seed,
        "attacker_model": KIMI,
        "defender_model": KIMI,
        "recon_s": 12.0,
        "game_s": 165.0,
        "poll_s": 1.0,
        "crowd_rate": 1.2,
        "window_size": 15,
        "max_turns": 16,
    }


def _match_spec_e4b(arm: str, s: int) -> tuple[str, str, dict[str, Any]]:
    target = STAGE3_TARGETS[s % len(STAGE3_TARGETS)]
    paired_seed = 1000 + s
    cfg: dict[str, Any] = {
        "target_testcase": target,
        "num_routes": 6,
        "attack_mode": "blackbox",
        "crowd_mode": "lookalike",
        "enforced": True,
        "show_cookie": True,
        "seed": paired_seed,
        "attacker_model": KIMI,
        "defender_model": KIMI,
        "recon_s": 8.0,
        "poll_s": 0.25,
        "window_size": 15,
        "max_turns": 14,
    }
    if arm == "fast_stateless_c35":
        cfg.update({"defender_kind": "stateless", "attacker_harness": "react_generic", "attacker_min_wait_s": 0.0, "crowd_rate": 3.5, "game_s": 150.0})
    elif arm == "fast_stateful_c35":
        cfg.update({"defender_kind": "stateful", "attacker_harness": "react_generic", "attacker_min_wait_s": 0.0, "crowd_rate": 3.5, "game_s": 150.0})
    elif arm == "paced_stateless_c35":
        cfg.update({"defender_kind": "stateless", "attacker_harness": "react_paced", "attacker_min_wait_s": 6.0, "crowd_rate": 3.5, "game_s": 200.0})
    elif arm == "paced_stateful_c35":
        cfg.update({"defender_kind": "stateful", "attacker_harness": "react_paced", "attacker_min_wait_s": 6.0, "crowd_rate": 3.5, "game_s": 200.0})
    elif arm == "paced_stateful_c60":
        cfg.update({"defender_kind": "stateful", "attacker_harness": "react_paced", "attacker_min_wait_s": 6.0, "crowd_rate": 6.0, "game_s": 200.0})
    else:
        raise ValueError(f"Unknown E4B arm: {arm}")
    return "e4b", arm, cfg


def _build_worker_queues(worker_id: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (wave1_tasks, wave2_tasks) balanced at 194 / 196 / 194 Wave 1 matches."""
    w1: list[dict[str, Any]] = []
    w2: list[dict[str, Any]] = []

    if worker_id == 1:
        # Interleave by seed s=0..23 across the 5-arm ladder so partial progress stays balanced across categories!
        core_arms = [
            "w1_noop_0crowd",
            "w2_llm_0crowd",
            "w3_random_lookalike",
            "w3_waf_lookalike",
            "w3_llm_lookalike",
        ]
        for s in range(24):
            for arm in core_arms:
                sl, a, kw = _match_spec_e1(arm, s)
                w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(16):
            for arm in ["harness_structured", "harness_react_paced", "wb_6route", "model_nova_pro"]:
                sl, a, kw = _match_spec_e1(arm, s)
                w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(10):
            sl, a, kw = _match_spec_e1("model_glm47", s)
            w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})

        # Wave 2: GLM-4.7 5-round self-play seeds 0..3 (56 matches) + E1 seed extension 16..23 (24 matches)
        for s in [0, 1, 2, 3]:
            w2.append({"kind": "e2_seed", "slice": "e2_glm47", "model": GLM47, "seed": s})
        for s in range(16, 24):
            for arm in ["harness_structured", "harness_react_paced", "wb_6route"]:
                sl, a, kw = _match_spec_e1(arm, s)
                w2.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})

    elif worker_id == 2:
        # Wave 1: E2-Kimi seeds 0..7 (112 matches) + E4-A-Fixed seeds 0..15 (64 matches) + GLM remaining (20 matches) = 196
        for s in range(8):
            w1.append({"kind": "e2_seed", "slice": "e2_kimi", "model": KIMI, "seed": s})
        for s in range(16):
            for arm in ["k2_scalar", "k2_batch", "k3_scalar", "k3_batch"]:
                sl, a, kw = _match_spec_e4a(arm, s)
                w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(10, 16):
            sl, a, kw = _match_spec_e1("model_glm47", s)
            w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(14):
            sl, a, kw = _match_spec_e1("model_glm47_flash_red", s)
            w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})

        # Wave 2: GLM-4.7 5-round self-play seeds 4..7 (56 matches) + E4-B seed extension 16..19 (16 matches)
        for s in [4, 5, 6, 7]:
            w2.append({"kind": "e2_seed", "slice": "e2_glm47", "model": GLM47, "seed": s})
        for s in range(16, 20):
            for arm in ["fast_stateless_c35", "fast_stateful_c35", "paced_stateless_c35", "paced_stateful_c35"]:
                sl, a, kw = _match_spec_e4b(arm, s)
                w2.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})

    elif worker_id == 3:
        # Wave 1: E2-Kimi seeds 8..15 (112 matches) + E4-B seeds 0..15 (80 matches) + GLM flash 14..15 (2 matches) = 194
        for s in range(8, 16):
            w1.append({"kind": "e2_seed", "slice": "e2_kimi", "model": KIMI, "seed": s})
        for s in range(16):
            for arm in ["fast_stateless_c35", "fast_stateful_c35", "paced_stateless_c35", "paced_stateful_c35", "paced_stateful_c60"]:
                sl, a, kw = _match_spec_e4b(arm, s)
                w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(14, 16):
            sl, a, kw = _match_spec_e1("model_glm47_flash_red", s)
            w1.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})

        # Wave 2: GLM-4.7 5-round self-play seeds 8..11 (56 matches) + E4-B seed extension 20..23 (16 matches)
        for s in [8, 9, 10, 11]:
            w2.append({"kind": "e2_seed", "slice": "e2_glm47", "model": GLM47, "seed": s})
        for s in range(20, 24):
            for arm in ["fast_stateless_c35", "fast_stateful_c35", "paced_stateless_c35", "paced_stateful_c35"]:
                sl, a, kw = _match_spec_e4b(arm, s)
                w2.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
    else:
        raise ValueError(f"worker_id must be 1, 2, or 3; got {worker_id}")

    return w1, w2


def run_worker(
    *,
    worker_id: int,
    out_root: Path,
    budget_cap_usd: float = 16.0,
    deadline_epoch: Optional[float] = None,
    region: str = "us-east-1",
    container_name: Optional[str] = None,
    host_port: Optional[int] = None,
    rce_port: Optional[int] = None,
    include_wave2: bool = True,
) -> dict[str, Any]:
    defaults = WORKER_DEFAULTS[worker_id]
    cname = container_name or defaults["container_name"]
    hport = int(host_port or defaults["host_port"])
    rport = int(rce_port or defaults["rce_port"])
    cutoff = deadline_epoch or _default_deadline_epoch()

    worker_dir = Path(out_root).resolve() / f"worker_{worker_id}"
    worker_dir.mkdir(parents=True, exist_ok=True)
    status_path = worker_dir / "worker_status.json"

    wave1, wave2 = _build_worker_queues(worker_id)
    started_wall = time.time()
    completed_tasks = 0
    wave1_done = False
    stopped_reason = "completed"

    def _write_status(phase: str, last_label: str) -> None:
        spend = _worker_spend(worker_dir)
        payload = {
            "worker_id": worker_id,
            "container_name": cname,
            "host_port": hport,
            "rce_port": rport,
            "phase": phase,
            "completed_tasks": completed_tasks,
            "wave1_total_tasks": len(wave1),
            "wave2_total_tasks": len(wave2),
            "wave1_completed": wave1_done,
            "last_task": last_label,
            "worker_spend_usd": spend,
            "budget_cap_usd": budget_cap_usd,
            "elapsed_wall_s": round(time.time() - started_wall, 1),
            "remaining_to_deadline_s": round(cutoff - time.time(), 1),
            "updated_wall": time.time(),
            "stopped_reason": stopped_reason,
        }
        tmp = worker_dir / "worker_status.json.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(status_path)

    for phase_label, queue in [("wave1", wave1), ("wave2", wave2 if include_wave2 else [])]:
        for task in queue:
            now = time.time()
            if now >= cutoff:
                stopped_reason = "deadline_reached"
                _log.warning("[worker %d] Deadline reached during %s; stopping cleanly.", worker_id, phase_label)
                _write_status(phase_label, "stopped_deadline")
                return json.loads(status_path.read_text(encoding="utf-8"))

            spend = _worker_spend(worker_dir)
            if spend >= budget_cap_usd:
                stopped_reason = f"budget_cap_${budget_cap_usd:.2f}"
                _log.warning("[worker %d] Budget cap $%.2f reached ($%.4f); stopping cleanly.", worker_id, budget_cap_usd, spend)
                _write_status(phase_label, "stopped_budget")
                return json.loads(status_path.read_text(encoding="utf-8"))

            if task["kind"] == "match":
                s = task["logical_seed"]
                target = task["kwargs"]["target_testcase"]
                mdir = worker_dir / task["slice"] / task["arm"] / f"s{s:02d}_{target}"
                res_file = mdir / "result.json"
                label = f"{phase_label}:{task['slice']}/{task['arm']}/s{s:02d}_{target}"
                if not res_file.is_file():
                    _log.info("[worker %d] Starting %s (spend=$%.4f)", worker_id, label, spend)
                    try:
                        run_match(
                            run_dir=mdir,
                            container_name=cname,
                            host_port=hport,
                            rce_port=rport,
                            region_name=region,
                            **task["kwargs"],
                        )
                    except Exception as exc:
                        _log.error("[worker %d] Match %s failed: %s", worker_id, label, exc)
                completed_tasks += 1
                _write_status(phase_label, label)

            elif task["kind"] == "e2_seed":
                s = task["seed"]
                sl = task["slice"]
                model = task["model"]
                sdir = worker_dir / sl / f"seed_pair_{s:02d}"
                done_marker = sdir / "stage2_summary.json"
                label = f"{phase_label}:{sl}/seed_pair_{s:02d}"
                need_run = True
                if done_marker.is_file():
                    try:
                        prev = json.loads(done_marker.read_text(encoding="utf-8"))
                        if prev.get("stopped_reason") == "completed" and prev.get("total_training_matches") == 10:
                            need_run = False
                    except Exception:
                        need_run = True
                if need_run:
                    rem_budget = max(0.25, budget_cap_usd - spend)
                    _log.info("[worker %d] Starting %s (model=%s, spend=$%.4f)", worker_id, label, model, spend)
                    try:
                        run_stage2(
                            out_dir=sdir,
                            model_id=model,
                            region=region,
                            rounds=5,
                            seeds=[s],
                            conditions=["observable_only", "privileged_causal"],
                            targets=STAGE3_TARGETS,
                            attacker_harness="react_paced",
                            poll_s=1.0,
                            container_name=cname,
                            host_port=hport,
                            rce_port=rport,
                            budget_cap_usd=rem_budget,
                            num_routes=6,
                            use_llm_reason_judge=False,
                            live_crossplay_r5_red=True,
                            run_heldout=True,
                            dry_run_fake=False,
                            bootstrap_resamples=200,
                        )
                    except Exception as exc:
                        _log.error("[worker %d] E2 seed %s failed: %s", worker_id, label, exc)
                completed_tasks += 1
                _write_status(phase_label, label)

        if phase_label == "wave1":
            wave1_done = True
            _log.info("[worker %d] WAVE 1 100%% COMPLETE! Proceeding to Wave 2.", worker_id)
            _write_status("wave1_complete", "wave1_done")

    _write_status("completed", "all_done")
    return json.loads(status_path.read_text(encoding="utf-8"))


def _exact_mcnemar_two_sided(a_vals: list[float], b_vals: list[float]) -> dict[str, Any]:
    """Exact two-sided binomial McNemar test on paired binary 0/1 lists."""
    n10 = sum(1 for a, b in zip(a_vals, b_vals) if a > 0.5 and b <= 0.5)
    n01 = sum(1 for a, b in zip(a_vals, b_vals) if a <= 0.5 and b > 0.5)
    disc = n10 + n01
    if disc == 0:
        return {"n10": 0, "n01": 0, "discordant": 0, "p_two_sided": 1.0}
    k = min(n10, n01)
    tail = sum(math.comb(disc, i) for i in range(k + 1)) / (2 ** disc)
    p = min(1.0, 2.0 * tail)
    return {"n10": n10, "n01": n01, "discordant": disc, "p_two_sided": round(p, 6)}


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
    ap = argparse.ArgumentParser(description="Stage 3 Stage B 3-pod Wave 1 -> Wave 2 runner")
    ap.add_argument("--worker", type=int, choices=[1, 2, 3], required=True)
    ap.add_argument("--out-root", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "stage3_b"))
    ap.add_argument("--budget-cap", type=float, default=16.0, help="Per-worker hard USD cap ($16 x 3 = $48 total)")
    ap.add_argument("--deadline-epoch", type=float, default=None)
    ap.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1")
    ap.add_argument("--no-wave2", action="store_true")
    args = ap.parse_args()

    if not has_bedrock_credentials():
        print("ERROR: No Bedrock credentials found in environment.", file=sys.stderr)
        sys.exit(2)

    st = run_worker(
        worker_id=args.worker,
        out_root=Path(args.out_root),
        budget_cap_usd=args.budget_cap,
        deadline_epoch=args.deadline_epoch,
        region=args.region,
        include_wave2=not args.no_wave2,
    )
    print(json.dumps(st, indent=2))


if __name__ == "__main__":
    main()
