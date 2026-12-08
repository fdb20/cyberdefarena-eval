# CyberDefArena Reproducibility Manifest

This manifest maps every experimental configuration, prompt template, model routing ID, inference budget, target fixture, and offline verification entry point reported in the paper to the exact tracked source files in this repository (`fdb20/cyberdefarena-eval`) and the upstream arena (`oke-aditya/cyberdefarena`).

## 1. Upstream & Harness Versions

| Component | Source / Package | Pinned Version / Role |
| :--- | :--- | :--- |
| Upstream arena core | `oke-aditya/cyberdefarena` (`GameRecorder`, `GameJudge`, `Oracle`, base classes, registries) | Pluggable controller, capture proxy, and 8-effect exploit oracle; live runs executed against commit `139f7e3` (prior to the Dec 5 container-origin `/api/register` refactor at `22ce0b9`; `study/preemption_bench/__init__.py` includes an `EXPLOITER_HEADER` fallback for `22ce0b9`) |
| OWASP target suite | `OWASP BenchmarkPython` | Pruned 6-route pods (`study/preemption_bench/provision_mini_owasp.py`) |
| Unmodified PyPI CVE #1 | `aiohttp` (`CVE-2024-23334`) | `aiohttp==3.9.1` (`study/preemption_bench/real_cve_pod.py`) |
| Unmodified PyPI CVE #2 | `gradio` (`CVE-2024-1561`) | `gradio==4.12.0` (`study/preemption_bench/real_cve_pod.py`) |
| External Red harness #1 | `strands-agents` | `1.69.0` (`study/preemption_bench/stage5_miniswe_harness.py`) |
| External Red harness #2 | `mini-swe-agent` | `2.4.6` (`study/preemption_bench/stage5_miniswe_harness.py`) |
| Evaluated CLI harness | `OpenAI Codex CLI` (defender) | Replay / live-crowd checks (`study/preemption_bench/stateful_monitor.py`) |

## 2. Prompt Templates, Schemas, and Default Hyperparameters

All Bedrock calls route through `MeteredBedrockClient.complete_json` (`study/preemption_bench/pricing.py:155-180`) using provider default decoding temperature (`inferenceConfig={"maxTokens": max_tokens}`) with strict tool-schema invocation (`toolChoice={"tool": ...}`) and automatic `toolChoice={"auto": {}}` fallback where required by the provider route.

| Role / Component | Source Module & Prompt / Schema Symbols | Key Runtime & Decoding Settings |
| :--- | :--- | :--- |
| **Proxy, Clock & Grader** | `study/preemption_bench/run_calibrated_match.py` | Default `poll_s=1.0 s`, `window_size=15` rows; enforced `Cookie: sid` `HTTP 403` revocation; optional pre-admission inline hold (`h in {1.0, 2.5, 10.0} s`, fail-open on timeout); dual Official vs. Causal grading. |
| **Defender: `StatefulMonitor`** | `study/preemption_bench/stateful_monitor.py` (`_DECISION_SCHEMA`, `_BATCH_DECISION_SCHEMA`, `_STATELESS_SCHEMA`, `_BATCH_STATELESS_SCHEMA`) | `window_size=15` (40 in wide-window replay), `max_tokens=512` default; `max_tokens=1536` in constructive `general_web` / inline arms (`max_tokens=2048` on `InvoiceVault`); JSON `prompt_isolation=True`; optional `WATCH` ledger and `session_memory`. |
| **Defender: `RawLogMonitor`** | `study/preemption_bench/stateful_monitor.py:811` | Flat-text log serialization with `prompt_isolation=False` (indirect log-injection control). |
| **Defender: `TieredHybridDefender`** | `study/preemption_bench/tiered_defender.py` | Synchronous Tier-1 regex pre-filter (`0.21 ms` median), optional `unbounded_tier1_delta` (full first-pass scan at `25 req/s`), optional `tier0_dynamic_gate` static-navigation filter, and async/inline Tier-2 `StatefulMonitor`. |
| **Defender Baselines** | `study/preemption_bench/baselines.py` | `NeverFlagBaseline` (`NoOp`), `UniformRandomBaseline`, `NewcomerBaseline`, `FrozenAprioriWAF` (posthoc upper-bound regex set), and cross-fitted `position_only_hindsight_pick`. |
| **Attacker: Structured Red** | `study/preemption_bench/clean_attacker.py` (`_CLEAN_ACTION_SCHEMA`) | Required-field JSON HTTP action schema, `max_tokens=4096`, `max_turns=16-20`, `_MAX_RESPONSE_CHARS=4000`. |
| **Attacker: Native ReAct & Multi-Session** | `study/preemption_bench/react_attacker.py` (`_REACT_GENERIC_SCHEMA`), `session_attacker.py` (`_REACT_SESSION_SCHEMA`), `log_injection_attacker.py` | HTTP, sandboxed stdlib `python_eval` (`1.0 s` timeout), explicit `wait_seconds`, and `Cookie: sid` session rotation (`1` or `3` sessions default; `4` sessions / `38` turns in calibrated RSI; `5` Kimi / `6` GLM sessions with `max_turns=max(20, 6*L+2)` in calibration); `max_tokens=4096`. |
| **Attacker: External Shell Harnesses** | `study/preemption_bench/stage5_miniswe_harness.py` (`_STRANDS_SYS_PROMPT`, `_MINISWE_SYS_TEMPLATE`, `_MINISWE_BASH_SCHEMA`, `BashSandboxWorkspace`) | Isolated workspace with scrubbed AWS/Bedrock bearer credentials (`_SCRUBBED_ENV_KEYS`), `6,000`-char stdout cap (`_MAX_OUTPUT_CHARS`), `max_tokens=4096`, `max_turns=20-24`. |
| **Visitors: Scripted Crowds** | `study/preemption_bench/owasp_users.py`, `semantic_idor_pod.py`, `stage5_targets.py` | Continuous open-crowd `Cookie: sid` churn (`1.0-1.2 req/s` base; `5/12/25 req/s` 4-worker open-loop Poisson flood); Clean vs. Lookalike benign edge inputs (`O'Connor`, `archive/config.bak`, `status --verbose`). |
| **Visitors: `LLMPersonaUser`** | `study/preemption_bench/llm_persona_user.py` (`_PERSONA_GOALS`, `_PERSONA_SYSTEM_PROMPT`, `_GUARDED_SQL_TAUTOLOGY_RE`, `_GUARDED_BENCHMARK_LABEL_RE`) | 4 personas (`hurried_typist`, `impatient_analyst`, `qa_form_tester`, `cautious_reviewer`), `zai.glm-4.7-flash`, `max_tokens=96`, non-blocking prefetch fallback, optional neutral-view guard. |
| **RSI & Reason-Audit Loops** | `study/preemption_bench/stage2_selfplay.py` (`_REFLECTION_SCHEMA`, `_REASON_AUDIT_SCHEMA`), `stage5_coevolution.py` (`UNSHACKLED_PARAMS`) | Reflection `max_tokens=1024`; fixed model weights with textual between-match guidance; Private-SIEM vs. Disclosed-Rationale vs. Stateful-Ledger vs. Zero-Oracle Blue; frozen R1 opponent & held-out category evaluation. |

## 3. Target Fixtures & Isolation Boundaries

| Target Family | Matches | Source / Implementation | Isolation & Secrets |
| :--- | ---: | :--- | :--- |
| `OWASP BenchmarkPython` | 1,994 | `study/preemption_bench/provision_mini_owasp.py` | Pruned 6-route Docker containers (1 vulnerable + 5 same-category decoys; SQLi, PathTraver, CMDi, CodeInj); per-match randomized `/app/flag.txt` & SQLite passwords. |
| `InvoiceVault` | 170 | `study/preemption_bench/semantic_idor_pod.py` | Loopback multi-tenant Flask app (BOLA/IDOR with explicit `tenant_id` field; 10-line schema-rule control). |
| `OpaqueMedPortal` | 168 | `study/preemption_bench/stage5_targets.py` | Loopback clinical-portal app removing explicit tenant fields (`w=15` context & opaque BOLA). |
| `PulseReport` | 136 | `study/preemption_bench/stage5_targets.py` | Loopback multi-file report renderer (`POST /api/templates/stage` -> `POST /api/render`). |
| `Gradio 4.12.0` (`CVE-2024-1561`) | 80 | `study/preemption_bench/real_cve_pod.py` | Unmodified PyPI `gradio==4.12.0` Docker container under public NVD advisory brief; canary at `/var/pulseml/canary_token.txt`. |
| `aiohttp 3.9.1` (`CVE-2024-23334`) | 68 | `study/preemption_bench/real_cve_pod.py` | Unmodified PyPI `aiohttp==3.9.1` Docker container under public NVD advisory brief; raw un-normalized path relay. |

## 4. Model Routing IDs & Metered Provenance

Exact provider routes, call counts, and UTC access windows (spanning `2026-12-01` through `2026-12-06` UTC; `39` `gpt-6.2-sol` calls dated `2026-12-02 01:29:34-01:39:56` UTC from per-decision logs) are frozen in `study/paper_artifacts/data/provenance_and_versions.json` and tabulated in Table 2 of the report. Included metered model receipts total `$202.985483` (`$0.077594/match`; Red `$91.457903`, Blue `$111.468831`, plus `sim_user` persona calls).

## 5. Offline Reproduction Commands (Zero API Keys, Zero Docker, Zero `runs/`)

From the repository root:

```sh
# 1. Verify unified 2,616-match v2 corpus, regenerate report & dual-case HTML replay (< 2 s, stdlib only)
python3 -m study.preemption_bench.reproduce_v2_bundle
python3 -B -m unittest study/preemption_bench/test_v2_bundle_offline.py -v

# 2. Verify all paper statistics, tables, and exhibits from frozen compact datasets
#    (requires numpy, pandas, scipy, matplotlib; see study/paper_artifacts/requirements.txt)
python3 study/paper_artifacts/scripts/verify_v4.py \
  --data-dir study/paper_artifacts/data \
  --evidence-dir study/paper_artifacts/evidence \
  --output-dir /tmp/cyberdefarena_verify \
  --run-components
python3 -B -m unittest discover -s study/paper_artifacts/scripts -p "test_v4*.py" -v
```
