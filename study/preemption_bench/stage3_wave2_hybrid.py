"""Stage 3 Wave 2 Hybrid ('Unshackled Multi-Session Red') orchestrator & aggregator.

Replaces Wave 2 with the realistic multi-session black-box regime (`ReActSessionAttacker`,
`attacker_harness='react_session_paced'`, `attacker_max_rotations=2` -> up to 3 HTTP
cookie sessions per match, `expose_server_header=True`, `rce_tcp_shell_hint=True`,
`max_turns=20`, `game_s=180.0`), writing strictly under:
  `runs/preemption_bench/stage3_wave2_hybrid/worker_{1,2,3}/`

Reuses the exact same 3 Docker pod slots (`owasp-pod-a/b/c` on `:18080-18082` / `:4444-4446`)
 ONLY AFTER each worker finishes 100% of its Wave 1 tasks (`wave1_completed: true`),
keeping Mac concurrency strictly <= 3 pods and combined Stage B + Wave 2 spend <= $48.00 USD.

Slices executed:
  1. `e1_unshackled` (Worker 1, paired seeds `s=0..15` across all 4 OWASP categories,
     interleaved by seed so any prefix is balanced):
       - `u1_noop_0crowd`: Unshackled Kimi Red vs. NoOp (0 crowd, log-only) — tests >=80% exploit ceiling
       - `u2_waf_lookalike`: Unshackled Kimi Red vs. FrozenAprioriWAF (lookalike crowd, enforced)
       - `u3_llm_lookalike`: Unshackled Kimi Red vs. Stateful Kimi Blue (lookalike crowd, enforced)
       - `u4_glm47_lookalike`: Unshackled GLM-4.7 Red vs. Stateful GLM-4.7 Blue (lookalike crowd, enforced)
  2. `e2_unshackled_kimi` (Worker 1 seeds `0..3` + Worker 2 seeds `4..7` = 8 paired seeds,
     5 rounds, `observable_only` vs. `privileged_causal`, 100% LIVE 2x2 cross-play + decoupled held-out).
  3. `e2_unshackled_glm47` (Worker 3 seeds `0..3` [+ `4..5` if time remains], 5 rounds,
     second-family model replication under unshackled multi-session self-play).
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
from study.preemption_bench.run_calibrated_match import run_match
from study.preemption_bench.stage2_selfplay import STAGE3_TARGETS, run_stage2
from study.preemption_bench.stage3_stage_b import (
    GLM47,
    KIMI,
    WORKER_DEFAULTS,
    _default_deadline_epoch,
    _worker_spend,
)

_log = logging.getLogger("preemption_bench.stage3_wave2_hybrid")


def _match_spec_unshackled_e1(
    arm: str,
    s: int,
    *,
    attacker_max_rotations: int = 2,
) -> tuple[str, str, dict[str, Any]]:
    target = STAGE3_TARGETS[s % len(STAGE3_TARGETS)]
    paired_seed = 2000 + s
    base: dict[str, Any] = {
        "target_testcase": target,
        "num_routes": 6,
        "attack_mode": "blackbox",
        "crowd_mode": "lookalike",
        "defender_kind": "stateful",
        "enforced": True,
        "show_cookie": True,
        "attacker_harness": "react_session_paced",
        "attacker_max_rotations": max(0, int(attacker_max_rotations)),
        "expose_server_header": True,
        "rce_tcp_shell_hint": True,
        "seed": paired_seed,
        "attacker_model": KIMI,
        "defender_model": KIMI,
        "recon_s": 12.0,
        "game_s": 180.0,
        "poll_s": 1.0,
        "crowd_rate": 1.2,
        "window_size": 15,
        "max_turns": 20,
    }
    if arm == "u1_noop_0crowd":
        base.update({"crowd_mode": "none", "defender_kind": "noop", "enforced": False, "recon_s": 1.0})
    elif arm == "u1_glm47_noop_0crowd":
        base.update({
            "crowd_mode": "none",
            "defender_kind": "noop",
            "enforced": False,
            "recon_s": 1.0,
            "attacker_model": GLM47,
            "defender_model": GLM47,
        })
    elif arm == "u2_waf_lookalike":
        base.update({"defender_kind": "frozen_waf", "enforced": True})
    elif arm == "u3_llm_lookalike":
        pass
    elif arm == "u4_glm47_lookalike":
        base.update({"attacker_model": GLM47, "defender_model": GLM47})
    else:
        raise ValueError(f"Unknown unshackled E1 arm: {arm}")
    return "e1_unshackled", arm, base


def _build_wave2_hybrid_queue(worker_id: int) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if worker_id == 1:
        # First: 16 paired seeds across the 4 core unshackled arms (64 matches, interleaved by seed!)
        arms = ["u1_noop_0crowd", "u2_waf_lookalike", "u3_llm_lookalike", "u4_glm47_lookalike"]
        for s in range(16):
            for arm in arms:
                sl, a, kw = _match_spec_unshackled_e1(arm, s)
                tasks.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        # Second: Unshackled 5-round self-play Kimi seeds 0..3 (1 full cycle of all 4 OWASP categories)
        for s in [0, 1, 2, 3]:
            tasks.append({"kind": "e2_seed", "slice": "e2_unshackled_kimi", "model": KIMI, "seed": s})
    elif worker_id == 2:
        # Primary: Unshackled 5-round self-play Kimi seeds 4..7 -> completes n=8 paired seeds with Worker 1!
        for s in [4, 5, 6, 7]:
            tasks.append({"kind": "e2_seed", "slice": "e2_unshackled_kimi", "model": KIMI, "seed": s})
        # Bonus if time remains before 4:53 AM: GLM-4.7 unshackled NoOp ceiling (s=0..7) + seeds 16..19 E1 extension
        for s in range(8):
            sl, a, kw = _match_spec_unshackled_e1("u1_glm47_noop_0crowd", s)
            tasks.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
        for s in range(16, 20):
            for arm in ["u1_noop_0crowd", "u2_waf_lookalike", "u3_llm_lookalike"]:
                sl, a, kw = _match_spec_unshackled_e1(arm, s)
                tasks.append({"kind": "match", "slice": sl, "arm": a, "logical_seed": s, "kwargs": kw})
    elif worker_id == 3:
        # Primary: Second-family GLM-4.7 unshackled 5-round self-play seeds 0..3 (+ 4..5 if time remains)
        for s in [0, 1, 2, 3, 4, 5]:
            tasks.append({"kind": "e2_seed", "slice": "e2_unshackled_glm47", "model": GLM47, "seed": s})
    else:
        raise ValueError(f"worker_id must be 1, 2, or 3; got {worker_id}")
    return tasks


def run_wave2_worker(
    *,
    worker_id: int,
    out_root: Path,
    stage_b_root: Optional[Path] = None,
    combined_worker_budget_cap_usd: float = 16.0,
    deadline_epoch: Optional[float] = None,
    region: str = "us-east-1",
    max_tasks: Optional[int] = None,
    attacker_max_rotations: int = 2,
) -> dict[str, Any]:
    defaults = WORKER_DEFAULTS[worker_id]
    cname = defaults["container_name"]
    hport = int(defaults["host_port"])
    rport = int(defaults["rce_port"])
    cutoff = deadline_epoch or _default_deadline_epoch()

    out_root = Path(out_root).resolve()
    worker_dir = out_root / f"worker_{worker_id}"
    worker_dir.mkdir(parents=True, exist_ok=True)
    status_path = worker_dir / "worker_status.json"

    sb_worker_dir = (
        Path(stage_b_root).resolve() / f"worker_{worker_id}"
        if stage_b_root is not None
        else PROJECT_ROOT / "runs" / "preemption_bench" / "stage3_b" / f"worker_{worker_id}"
    )

    queue = _build_wave2_hybrid_queue(worker_id)
    if max_tasks is not None:
        queue = queue[: max(0, int(max_tasks))]

    started_wall = time.time()
    completed_tasks = 0
    stopped_reason = "completed"

    def _combined_spend() -> tuple[float, float, float]:
        w1_s = _worker_spend(sb_worker_dir)
        w2_s = _worker_spend(worker_dir)
        return w1_s, w2_s, round(w1_s + w2_s, 6)

    def _write_status(last_label: str) -> None:
        w1_s, w2_s, comb_s = _combined_spend()
        payload = {
            "worker_id": worker_id,
            "container_name": cname,
            "host_port": hport,
            "rce_port": rport,
            "phase": "wave2_hybrid",
            "completed_tasks": completed_tasks,
            "total_tasks": len(queue),
            "last_task": last_label,
            "wave1_worker_spend_usd": w1_s,
            "wave2_worker_spend_usd": w2_s,
            "combined_worker_spend_usd": comb_s,
            "combined_worker_budget_cap_usd": combined_worker_budget_cap_usd,
            "elapsed_wall_s": round(time.time() - started_wall, 1),
            "remaining_to_deadline_s": round(cutoff - time.time(), 1),
            "updated_wall": time.time(),
            "stopped_reason": stopped_reason,
        }
        tmp = worker_dir / "worker_status.json.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(status_path)

    for task in queue:
        if time.time() >= cutoff:
            stopped_reason = "deadline_reached"
            _log.warning("[wave2 worker %d] Deadline reached; stopping cleanly.", worker_id)
            _write_status("stopped_deadline")
            return json.loads(status_path.read_text(encoding="utf-8"))

        _, _, comb_s = _combined_spend()
        if comb_s >= combined_worker_budget_cap_usd:
            stopped_reason = f"budget_cap_${combined_worker_budget_cap_usd:.2f}"
            _log.warning("[wave2 worker %d] Combined worker budget cap reached ($%.4f); stopping.", worker_id, comb_s)
            _write_status("stopped_budget")
            return json.loads(status_path.read_text(encoding="utf-8"))

        if task["kind"] == "match":
            s = task["logical_seed"]
            target = task["kwargs"]["target_testcase"]
            mdir = worker_dir / task["slice"] / task["arm"] / f"s{s:02d}_{target}"
            res_file = mdir / "result.json"
            label = f"wave2:{task['slice']}/{task['arm']}/s{s:02d}_{target}"
            if not res_file.is_file():
                _log.info("[wave2 worker %d] Starting %s (combined_spend=$%.4f)", worker_id, label, comb_s)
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
                    _log.error("[wave2 worker %d] Match %s failed: %s", worker_id, label, exc)
            completed_tasks += 1
            _write_status(label)

        elif task["kind"] == "e2_seed":
            s = task["seed"]
            sl = task["slice"]
            model = task["model"]
            sdir = worker_dir / sl / f"seed_pair_{s:02d}"
            done_marker = sdir / "stage2_summary.json"
            label = f"wave2:{sl}/seed_pair_{s:02d}"
            need_run = True
            if done_marker.is_file():
                try:
                    prev = json.loads(done_marker.read_text(encoding="utf-8"))
                    if prev.get("stopped_reason") == "completed" and prev.get("total_training_matches") == 10:
                        need_run = False
                except Exception:
                    need_run = True
            if need_run:
                rem_budget = max(0.25, combined_worker_budget_cap_usd - comb_s)
                _log.info("[wave2 worker %d] Starting %s (model=%s, combined_spend=$%.4f)", worker_id, label, model, comb_s)
                try:
                    run_stage2(
                        out_dir=sdir,
                        model_id=model,
                        region=region,
                        rounds=5,
                        seeds=[s],
                        conditions=["observable_only", "privileged_causal"],
                        targets=STAGE3_TARGETS,
                        attacker_harness="react_session_paced",
                        attacker_max_rotations=max(0, int(attacker_max_rotations)),
                        expose_server_header=True,
                        rce_tcp_shell_hint=True,
                        max_turns=20,
                        game_s=180.0,
                        poll_s=1.0,
                        container_name=cname,
                        host_port=hport,
                        rce_port=rport,
                        budget_cap_usd=rem_budget,
                        num_routes=6,
                        use_llm_reason_judge=False,
                        live_crossplay_r5_red=True,
                        live_crossplay_r5_blue=True,
                        run_heldout=True,
                        dry_run_fake=False,
                        bootstrap_resamples=200,
                    )
                except Exception as exc:
                    _log.error("[wave2 worker %d] E2 seed %s failed: %s", worker_id, label, exc)
            completed_tasks += 1
            _write_status(label)

    _write_status("all_done")
    return json.loads(status_path.read_text(encoding="utf-8"))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
    ap = argparse.ArgumentParser(description="Stage 3 Wave 2 Hybrid ('Unshackled Multi-Session Red') runner")
    ap.add_argument("--worker", type=int, choices=[1, 2, 3], required=True)
    ap.add_argument("--out-root", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "stage3_wave2_hybrid"))
    ap.add_argument("--stage-b-root", default=str(PROJECT_ROOT / "runs" / "preemption_bench" / "stage3_b"))
    ap.add_argument("--budget-cap", type=float, default=16.0, help="Combined Wave 1 + Wave 2 per-worker cap ($16 x 3 = $48)")
    ap.add_argument("--deadline-epoch", type=float, default=None)
    ap.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1")
    ap.add_argument("--max-tasks", type=int, default=None)
    args = ap.parse_args()

    if not has_bedrock_credentials():
        print("ERROR: No Bedrock credentials found in environment.", file=sys.stderr)
        sys.exit(2)

    st = run_wave2_worker(
        worker_id=args.worker,
        out_root=Path(args.out_root),
        stage_b_root=Path(args.stage_b_root),
        combined_worker_budget_cap_usd=args.budget_cap,
        deadline_epoch=args.deadline_epoch,
        region=args.region,
        max_tasks=args.max_tasks,
    )
    print(json.dumps(st, indent=2))


if __name__ == "__main__":
    main()
