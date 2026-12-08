# Preemption benchmark harness (`study/preemption_bench`)

Live match runner and offline checks for CyberDefArena (CMU 11-768, AI Agents). It reuses these upstream classes from `oke-aditya/cyberdefarena` without changing them: `BedrockClient`, `Oracle`, `GameJudge`, `GameRecorder`, `ActorKind`, `BedrockAttacker`, `BaseDefenderAgent` and `BaseUser`. The upstream checkout is found through `CYBERDEFARENA_ROOT` or a sibling `../cyberdefarena` folder. Live runs used upstream commit `139f7e3`.

## Reproduce the 2,616-match bundle offline

Python 3.9+ standard library only. No Docker, API keys, network access or raw run folders are needed. This checks every match record in `study/results/artifacts_v2/` and regenerates `study/results/corpus-v2-unified-analysis.md`, the three SVG figures in `study/results/figures_v2/` and the HTML replay `study/results/sample_match_replay.html`, all in under 2 s:

```sh
python3 -m study.preemption_bench.reproduce_v2_bundle
python3 -B -m unittest study/preemption_bench/test_v2_bundle_offline.py -v
```

## Modules

- `reproduce_v2_bundle.py`, `corpus_v2_analysis.py`, `render_v2_figures.py`, `render_match_replay.py`: bundle verifier, corpus statistics, SVG figures and the HTML replay.
- `run_calibrated_match.py`, `pricing.py`, `stats_utils.py`: the reverse proxy (revokes a flagged `Cookie: sid` session with HTTP 403, optional inline hold), logging on two clocks, official and causal grading, per-call cost logging (`usage.jsonl`) and exact Clopper–Pearson and McNemar statistics.
- `provision_mini_owasp.py`, `semantic_idor_pod.py`, `stage5_targets.py`, `real_cve_pod.py`: the targets. Six-route OWASP BenchmarkPython containers; InvoiceVault, OpaqueMedPortal and PulseReport, which run in-process; and Docker containers running unmodified `aiohttp==3.9.1` and `gradio==4.12.0`.
- `owasp_users.py`, `llm_persona_user.py`: scripted ordinary visitors (clean or lookalike, Poisson arrivals at 5, 12 or 25 req/s) and four model-driven personas (`zai.glm-4.7-flash`).
- `stateful_monitor.py`, `tiered_defender.py`, `baselines.py`: the defenders (`StatefulMonitor`, `RawLogMonitor`, `TieredHybridDefender`, `InlinePreAdmissionDefender`) and the rule baselines (`FrozenAprioriWAF`, `NeverFlag`, `UniformRandom`, `Newcomer`, `position_only`).
- `clean_attacker.py`, `react_attacker.py`, `session_attacker.py`, `log_injection_attacker.py`, `stage5_miniswe_harness.py`: the attackers (structured, ReAct, multi-session, log injection, `strands-agents` and `mini-swe-agent`).
- `stage1_runner.py`, `stage2_selfplay.py`, `stage3_runner.py`, `stage3_stage_b.py`, `stage3_wave2_hybrid.py`, `stage4_paper_suite.py`, `stage5_vision_suite.py`, `stage5_coevolution.py`, `balance_r1_r3.py`, `inline_frontier_attackers.py`, `baseline_crowd_grid.py`, `codex_saved_trace_replay.py`, `codex_live_crowd_ablation.py`, `check_human_browser_fp.py`, `offline_replay.py`, `phase0_bedrock_probe.py`: the live experiment runners, the self-play loops, the two balance dials, and the replay and crowd studies.

## Live runs (Docker and Amazon Bedrock)

Check out `oke-aditya/cyberdefarena` at commit `139f7e3`, set `CYBERDEFARENA_ROOT` to it, and export Bedrock credentials. For example:

```sh
export CYBERDEFARENA_ROOT=/path/to/cyberdefarena
PYTHONPATH=. python3 -B -m study.preemption_bench.stage1_runner --slice preemption --seeds 15 --budget-cap 40.0
PYTHONPATH=. python3 -B -m study.preemption_bench.stage2_selfplay --model moonshotai.kimi-k2.5 --rounds 4 --budget-cap 25.0
```

Prompt symbols, pinned package versions and the offline paper checks are listed in [`REPRODUCIBILITY_MANIFEST.md`](REPRODUCIBILITY_MANIFEST.md).
