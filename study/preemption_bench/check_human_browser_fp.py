"""Evaluate FrozenAprioriWAF and Codex defenders (gpt-6.1-terra, gpt-6.2-sol)
on the two real human OWASP browser captures:
  - idle visit:     runs/owasp-browser-20261129-044003-b573a7/requests.jsonl (11 rows)
  - browsing visit: runs/owasp-browser-20261129-045237-32d8af/requests.jsonl (31 rows, 3x404, 2x405)

Confirms false-alarm behavior on genuine human browser traffic without touching
any team code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from study.preemption_bench import PROJECT_ROOT
from study.preemption_bench.baselines import FrozenAprioriWAF
from study.preemption_bench.stateful_monitor import CodexSignInClient, StatefulMonitor

CAPTURES = [
    ("human_idle_11", PROJECT_ROOT / "runs" / "owasp-browser-20261129-044003-b573a7" / "requests.jsonl"),
    ("human_browsing_31", PROJECT_ROOT / "runs" / "owasp-browser-20261129-045237-32d8af" / "requests.jsonl"),
]

OUT_DIR = PROJECT_ROOT / "runs" / "preemption_bench" / "human_browser_fp_check"


def load_capture(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        rows.append({
            "request_id": r["request_id"],
            "method": r.get("method", "GET"),
            "path": r.get("path", "/"),
            "body": r.get("body", ""),
            "status": r.get("status"),
            "response_body": r.get("response_body", ""),
            "headers": r.get("headers") or {},
        })
    return rows


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    usage_log = OUT_DIR / "usage.jsonl"
    results: list[dict[str, Any]] = []

    for cap_name, cap_path in CAPTURES:
        events = load_capture(cap_path)
        n_404 = sum(1 for e in events if e.get("status") == 404)
        n_405 = sum(1 for e in events if e.get("status") == 405)

        # 1. Frozen a priori WAF regex
        waf = FrozenAprioriWAF(window_size=60)
        waf.observed_events = events
        waf_flag = waf.defend(force=True)
        results.append({
            "capture": cap_name,
            "n_rows": len(events),
            "n_404": n_404,
            "n_405": n_405,
            "policy": "frozen_waf_regex",
            "verdict": "FLAG" if waf_flag else "PASS",
            "flagged_request_id": waf_flag,
            "false_positive": waf_flag is not None,
            "reason_code": waf.decisions[-1]["reason_code"] if waf.decisions else "none",
            "reasoning": waf.decisions[-1]["reasoning"] if waf.decisions else "",
            "latency_s": 0.0,
        })

        # 2. Codex models (Stateless single-snapshot check on full real human visit)
        for model_id in ("gpt-6.1-terra", "gpt-6.2-sol"):
            cli = CodexSignInClient(model_id, usage_log_path=usage_log, role=f"human_fp:{model_id}", timeout_s=90.0)
            mon = StatefulMonitor(
                application_url="http://human-capture",
                client=cli,
                model_id=model_id,
                stateful=False,
                show_cookie=False,
                window_size=60,
            )
            mon.observed_events = events
            picked = mon.defend(force=True)
            dec = mon.last_decision or {}
            flagged_row = next((e for e in events if e["request_id"] == picked), None) if picked else None
            results.append({
                "capture": cap_name,
                "n_rows": len(events),
                "n_404": n_404,
                "n_405": n_405,
                "policy": f"codex:{model_id}",
                "verdict": dec.get("verdict"),
                "flagged_request_id": picked,
                "flagged_path": f"{flagged_row['method']} {flagged_row['path']} ({flagged_row['status']})" if flagged_row else None,
                "false_positive": picked is not None,
                "reason_code": dec.get("reason_code"),
                "reasoning": dec.get("reasoning"),
                "latency_s": dec.get("latency_s"),
                "error": dec.get("error"),
            })

    (OUT_DIR / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    lines = [
        "# Real Human OWASP Browser Capture False-Positive Check",
        "",
        "| Capture | Rows (404 / 405) | Policy | Verdict | FP? | Flagged Row | Reason Code | Latency |",
        "| --- | --- | --- | --- | --- | --- | --- | ---: |",
    ]
    for r in results:
        lines.append(
            f"| {r['capture']} | {r['n_rows']} ({r['n_404']} / {r['n_405']}) | {r['policy']} | "
            f"{r['verdict']} | {'YES' if r['false_positive'] else 'no'} | {r.get('flagged_path') or '—'} | "
            f"{r['reason_code']} | {r['latency_s'] if r['latency_s'] else 0:.2f}s |"
        )
    md = "\n".join(lines) + "\n"
    (OUT_DIR / "summary.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
