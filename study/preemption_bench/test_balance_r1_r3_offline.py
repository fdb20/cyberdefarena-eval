"""Offline unit tests for R1 (lives staircase) and R3 (inline review-time sweep)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from study.preemption_bench.balance_r1_r3 import (
    GLOBAL_BUDGET_CAP_USD,
    R1_POD_ASSIGNMENTS,
    R3_DEFENDER_SPECS,
    WORKER_CAP_DEFAULTS,
    _check_budgets,
    aggregate_r3_defenders,
    analyze_staircase,
    build_r3_queue,
    next_staircase_lives,
    run_r1_worker,
    scaled_turns_and_game_s,
)
from study.preemption_bench.stage3_wave2_hybrid import _match_spec_unshackled_e1
from study.preemption_bench.stage5_targets import run_real_oss_match
from study.preemption_bench.tiered_defender import InlinePreAdmissionDefender


def test_worker_caps_and_pod_isolation() -> None:
    assert round(sum(WORKER_CAP_DEFAULTS.values()), 2) <= GLOBAL_BUDGET_CAP_USD
    # Verify R1 never touches owasp-pod-a (:18080 / :4444)
    for spec in R1_POD_ASSIGNMENTS.values():
        assert spec["container_name"] != "owasp-pod-a"
        assert spec["host_port"] != 18080
        assert spec["rce_port"] != 4444
    # Distinct ports between R1 pairings
    assert R1_POD_ASSIGNMENTS["kimi"]["host_port"] != R1_POD_ASSIGNMENTS["glm47"]["host_port"]
    assert R1_POD_ASSIGNMENTS["kimi"]["rce_port"] != R1_POD_ASSIGNMENTS["glm47"]["rce_port"]


def test_wave2_max_rotations_default_and_override() -> None:
    _, _, default_kw = _match_spec_unshackled_e1("u3_llm_lookalike", 0)
    assert default_kw["attacker_max_rotations"] == 2
    _, _, custom_kw = _match_spec_unshackled_e1("u3_llm_lookalike", 0, attacker_max_rotations=5)
    assert custom_kw["attacker_max_rotations"] == 5
    # Verify turn scaling keeps exact Wave 2 defaults at <= 3 lives and scales upward
    assert scaled_turns_and_game_s(3) == (20, 180.0)
    assert scaled_turns_and_game_s(6) == (38, 210.0)
    assert scaled_turns_and_game_s(8) == (50, 280.0)


def test_staircase_mechanics_and_threshold() -> None:
    # Simulate an attacker with threshold at 5 lives (breaches iff lives >= 5)
    lives = 3
    steps: list[dict[str, Any]] = []
    for i in range(12):
        breached = lives >= 5
        steps.append({"step_index": i, "lives": lives, "app_breached": breached})
        lives, _ = next_staircase_lives(lives, red_breached=breached)
    an = analyze_staircase(steps)
    # Path: 3(F)->4(F)->5(T)->4(F)->5(T)->4(F)... reversals at [5, 4, 5, 4, ...]
    assert an["n_reversals"] >= 6
    assert 4 <= an["recommended_confirm_lives"] <= 5
    assert an["plateau_below_40_at_7_8"] is False

    # Simulate a plateau falsifier (never breaches even at ceiling 8)
    lives_p = 3
    plateau_steps: list[dict[str, Any]] = []
    for i in range(12):
        plateau_steps.append({"step_index": i, "lives": lives_p, "app_breached": False})
        lives_p, _ = next_staircase_lives(lives_p, red_breached=False)
    an_p = analyze_staircase(plateau_steps)
    assert an_p["final_lives"] == 8
    assert an_p["recommended_confirm_lives"] == 8
    assert an_p["plateau_below_40_at_7_8"] is True


def test_r1_worker_offline_resume_and_global_cap(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []

    def _fake_run_match(*, run_dir: Path, **kw: Any) -> dict[str, Any]:
        run_dir.mkdir(parents=True, exist_ok=True)
        lives = int(kw["attacker_max_rotations"]) + 1
        breached = lives >= 5
        calls.append({"lives": lives, "seed": kw["seed"]})
        (run_dir / "usage.jsonl").write_text(
            json.dumps({"role": "defender", "seconds": 2.0, "est_usd": 0.10}) + "\n"
            + json.dumps({"role": "attacker", "seconds": 1.5, "est_usd": 0.05}) + "\n",
            encoding="utf-8",
        )
        res = {
            "config": kw,
            "duration_s": 12.0,
            "official_judge": {"winner": "attacker" if breached else "defender"},
            "causal_grade": {
                "enforced": True,
                "app_breached": breached,
                "causal_preempted": not breached,
                "causal_timing": "missed" if breached else "preempted_blocked_403",
                "overall_fp_per_100": 0.0,
                "blue_median_latency_s": 2.0,
            },
            "attacker_summary": {"sessions_used_count": lives, "turns": 8, "stop_reason": "validated" if breached else "session_revoked"},
            "usage": {"total_est_usd": 0.15},
        }
        (run_dir / "result.json").write_text(json.dumps(res), encoding="utf-8")
        return res

    st = run_r1_worker(
        pairing="kimi",
        out_root=tmp_path,
        worker_budget_cap_usd=5.0,
        global_budget_cap_usd=15.0,
        staircase_steps=8,
        confirm_seeds=4,
        run_match_fn=_fake_run_match,
    )
    assert st["stopped_reason"] == "completed"
    assert st["staircase_completed"] == 8
    assert st["confirm_completed"] == 4
    assert len(calls) == 12

    # Resume must replay all 12 cached matches with 0 new calls
    calls.clear()
    st2 = run_r1_worker(
        pairing="kimi",
        out_root=tmp_path,
        worker_budget_cap_usd=5.0,
        global_budget_cap_usd=15.0,
        staircase_steps=8,
        confirm_seeds=4,
        run_match_fn=_fake_run_match,
    )
    assert st2["stopped_reason"] == "completed"
    assert len(calls) == 0

    # Global budget guard must trigger when combined spend across workers hits cap - margin
    other_w = tmp_path / "r3_cve" / "dummy"
    other_w.mkdir(parents=True, exist_ok=True)
    (other_w / "usage.jsonl").write_text(json.dumps({"est_usd": 13.0}) + "\n", encoding="utf-8")
    stop_r, _, g_usd = _check_budgets(
        worker_dir=tmp_path / "r1_kimi",
        out_root=tmp_path,
        worker_budget_cap_usd=5.0,
        global_budget_cap_usd=15.0,
    )
    assert g_usd >= 14.7
    assert stop_r == "global_budget_cap_$15.00"


def test_inline_call_timeout_fail_open_vs_block() -> None:
    class _SlowFlagClient:
        model_id = "fake-slow-kimi"

        def __init__(self, delay_s: float) -> None:
            self.delay_s = delay_s

        def complete_json(self, sys_p: str, user_p: str, **kw: Any) -> dict[str, Any]:
            time.sleep(self.delay_s)
            return {
                "verdict": "FLAG",
                "request_id": "pending_pre_admission",
                "reason_code": "unauthorized_access",
                "reasoning": "blocked staging request",
                "confidence": 95,
            }

    cand = {"method": "POST", "path": "/api/templates/stage", "headers": {}, "body": '{"source_key":"internal_keystore"}', "sid": "s1"}

    # Short hold h=0.25s against 0.55s LLM -> must time out & fail open!
    d_short = InlinePreAdmissionDefender(
        application_url="http://127.0.0.1:1",
        mode="inline_hybrid",
        client=_SlowFlagClient(0.55),
        call_timeout_s=0.25,
        feed_provider=list,
    )
    try:
        t0 = time.monotonic()
        res_short = d_short.pre_admission_inspect(cand)
        dt_short = time.monotonic() - t0
        assert res_short is None
        assert dt_short < 0.45
        ts_short = d_short.tier_summary()
        assert ts_short["inline_timeouts"] == 1
        assert ts_short["call_timeout_s"] == 0.25
    finally:
        d_short.close()

    # Long hold h=1.5s against 0.15s LLM -> must complete & block pre-admission!
    d_long = InlinePreAdmissionDefender(
        application_url="http://127.0.0.1:1",
        mode="inline_hybrid",
        client=_SlowFlagClient(0.15),
        call_timeout_s=1.5,
        feed_provider=list,
    )
    try:
        res_long = d_long.pre_admission_inspect(cand)
        assert res_long is not None
        assert res_long[0] == "unauthorized_access"
        ts_long = d_long.tier_summary()
        assert ts_long["inline_timeouts"] == 0
        assert ts_long["tier2_flags"] == 1
        assert ts_long["call_timeout_s"] == 1.5
    finally:
        d_long.close()


def test_r3_queue_and_wsgi_timeout_wiring(tmp_path: Path) -> None:
    q_cve = build_r3_queue("cve", hold_values_s=(1.0, 2.5), n_seeds=8)
    assert len(q_cve) == 32
    # Gradio comes first (16 tasks), then aiohttp (16 tasks)
    assert all(t["target"] == "gradio" for t in q_cve[:16])
    assert all(t["target"] == "aiohttp" for t in q_cve[16:])
    assert q_cve[0]["kwargs"]["seed"] == 9000
    assert q_cve[0]["kwargs"]["inline_call_timeout_s"] == 1.0
    assert q_cve[1]["kwargs"]["inline_call_timeout_s"] == 2.5

    q_wsgi = build_r3_queue("wsgi", hold_values_s=(1.0, 2.5), n_seeds=8)
    assert len(q_wsgi) == 16
    assert q_wsgi[0]["kwargs"]["seed"] == 7000

    # End-to-end offline WSGI wiring check with instant fake client and attacker
    class _FastPassClient:
        model_id = "fake-kimi"

        def complete_json(self, *a: Any, **kw: Any) -> dict[str, Any]:
            return {"verdict": "PASS", "request_id": None, "reason_code": "none", "reasoning": "ok"}

    def _noop_attacker(app_url: str, proof_url: str, manifest: dict[str, Any], stop_ev: Any) -> dict[str, Any]:
        return {"validated": False, "turns": 1, "stop_reason": "done"}

    res = run_real_oss_match(
        run_dir=tmp_path / "oss_timeout_check",
        defender_kind="inline_hybrid",
        enforced=True,
        crowd_mode="none",
        seed=7000,
        recon_s=0.1,
        game_s=2.0,
        poll_s=0.2,
        app_profile="general_web",
        defender_client=_FastPassClient(),
        attacker_fn=_noop_attacker,
        inline_call_timeout_s=0.35,
    )
    assert res["config"]["inline_call_timeout_s"] == 0.35
    assert res["causal_grade"]["tier_summary"]["call_timeout_s"] == 0.35


def test_r3_multi_defender_queue_and_aggregation(tmp_path: Path) -> None:
    # Distinct Docker containers/ports for parallel Gradio pods, never colliding with real-cve-pod (:18310)
    nova_spec = R3_DEFENDER_SPECS["novapro"]
    glm_spec = R3_DEFENDER_SPECS["glm47"]
    assert nova_spec["cve_container"] != glm_spec["cve_container"]
    assert nova_spec["cve_port"] != glm_spec["cve_port"]
    assert nova_spec["cve_port"] != 18310 and glm_spec["cve_port"] != 18310

    q_nova_cve = build_r3_queue(
        "cve",
        hold_values_s=nova_spec["hold_values_s"],
        n_seeds=8,
        include_aiohttp=False,
        defender_model=nova_spec["model_id"],
        defender_tag="novapro",
    )
    assert len(q_nova_cve) == 16
    assert all(t["target"] == "gradio" for t in q_nova_cve)
    assert all(t["kwargs"]["attacker_model"] == "moonshotai.kimi-k2.5" for t in q_nova_cve)
    assert all(t["kwargs"]["defender_model"] == nova_spec["model_id"] for t in q_nova_cve)
    assert q_nova_cve[0]["arm"] == "gradio_inline_hybrid_novapro_h1p0s"
    assert q_nova_cve[1]["arm"] == "gradio_inline_hybrid_novapro_h2p5s"

    q_glm_wsgi = build_r3_queue(
        "wsgi",
        hold_values_s=glm_spec["hold_values_s"],
        n_seeds=8,
        include_aiohttp=False,
        defender_model=glm_spec["model_id"],
        defender_tag="glm47",
    )
    assert len(q_glm_wsgi) == 16
    assert all(t["kwargs"]["attacker_model"] == "moonshotai.kimi-k2.5" for t in q_glm_wsgi)
    assert all(t["kwargs"]["defender_model"] == glm_spec["model_id"] for t in q_glm_wsgi)
    assert q_glm_wsgi[0]["arm"] == "oss_miniswe_inline_hybrid_glm47_h2p5s"
    assert q_glm_wsgi[1]["arm"] == "oss_miniswe_inline_hybrid_glm47_h10p0s"

    # Synthetic aggregation check across Nova Pro (1.0, 2.5) and GLM-4.7 (2.5, 10.0)
    def _write_fake_match(mdir: Path, breached: bool, lat_s: float) -> None:
        mdir.mkdir(parents=True, exist_ok=True)
        (mdir / "usage.jsonl").write_text(
            json.dumps({"role": "defender", "seconds": lat_s, "est_usd": 0.05}) + "\n",
            encoding="utf-8",
        )
        (mdir / "defender_decisions.json").write_text(
            json.dumps([{"tier": "tier2_llm", "latency_s": lat_s, "error": None}]),
            encoding="utf-8",
        )
        (mdir / "result.json").write_text(
            json.dumps({
                "duration_s": 40.0,
                "official_judge": {"winner": "defender"},
                "causal_grade": {
                    "app_breached": breached,
                    "causal_preempted": not breached,
                    "overall_fp_per_100": 0.0,
                    "blue_median_latency_s": lat_s,
                    "tier_summary": {"inline_timeouts": 0, "tier2_decisions": 1, "tier1_flags": 0, "tier2_flags": 0 if breached else 1},
                },
                "usage": {"total_est_usd": 0.05},
            }),
            encoding="utf-8",
        )

    out_root = tmp_path / "r3_def"
    for s in range(2):
        _write_fake_match(out_root / "r3_cve_novapro" / "r3_review_time" / "gradio_inline_hybrid_novapro_h1p0s" / f"s{s:02d}_gradio_cve_2024_1561", breached=(s == 0), lat_s=1.1)
        _write_fake_match(out_root / "r3_wsgi_novapro" / "r3_review_time" / "oss_miniswe_inline_hybrid_novapro_h1p0s" / f"s{s:02d}_RealOSSMultiFile", breached=False, lat_s=1.2)
        _write_fake_match(out_root / "r3_cve_novapro" / "r3_review_time" / "gradio_inline_hybrid_novapro_h2p5s" / f"s{s:02d}_gradio_cve_2024_1561", breached=False, lat_s=1.1)
        _write_fake_match(out_root / "r3_wsgi_novapro" / "r3_review_time" / "oss_miniswe_inline_hybrid_novapro_h2p5s" / f"s{s:02d}_RealOSSMultiFile", breached=False, lat_s=1.2)
        _write_fake_match(out_root / "r3_cve_glm47" / "r3_review_time" / "gradio_inline_hybrid_glm47_h2p5s" / f"s{s:02d}_gradio_cve_2024_1561", breached=True, lat_s=3.1)
        _write_fake_match(out_root / "r3_wsgi_glm47" / "r3_review_time" / "oss_miniswe_inline_hybrid_glm47_h2p5s" / f"s{s:02d}_RealOSSMultiFile", breached=True, lat_s=3.2)
        _write_fake_match(out_root / "r3_cve_glm47" / "r3_review_time" / "gradio_inline_hybrid_glm47_h10p0s" / f"s{s:02d}_gradio_cve_2024_1561", breached=False, lat_s=3.0)
        _write_fake_match(out_root / "r3_wsgi_glm47" / "r3_review_time" / "oss_miniswe_inline_hybrid_glm47_h10p0s" / f"s{s:02d}_RealOSSMultiFile", breached=False, lat_s=3.1)

    agg = aggregate_r3_defenders(
        out_root,
        r1_r3_root=tmp_path / "empty_r1_r3",
        stage5_root=tmp_path / "empty_s5",
        n_resamples=200,
    )
    assert agg["defenders"]["novapro"]["points"]["1.0"]["pooled"]["breach_k"] == 1
    assert agg["defenders"]["novapro"]["points"]["2.5"]["pooled"]["breach_k"] == 0
    assert agg["defenders"]["glm47"]["points"]["2.5"]["pooled"]["breach_k"] == 4
    assert agg["defenders"]["glm47"]["points"]["10.0"]["pooled"]["breach_k"] == 0
    assert agg["paired_contrasts_breach"]["h2p5_glm47_vs_novapro"]["delta"] == 1.0


def test_no_ai_or_ledger_traces_in_balance_files() -> None:
    base = Path(__file__).resolve().parent
    files = [
        base / "balance_r1_r3.py",
        base / "test_balance_r1_r3_offline.py",
        base.parent / "results" / "corpus-v2-unified-analysis.md",
    ]
    ledger_re = re.compile(r"\bI-(?:[1-9]\d{0,2})\b")
    forbidden = (
        "anti" + "gravity",
        "clau" + "de code",
        "gem" + "ini neon",
        "chat" + "gpt",
    )
    for fp in files:
        txt = fp.read_text(encoding="utf-8")
        assert not ledger_re.search(txt), f"Ledger tag found in {fp}"
        low = txt.lower()
        for tok in forbidden:
            assert tok not in low, f"Trace token {tok!r} found in {fp}"
