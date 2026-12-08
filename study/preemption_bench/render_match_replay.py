"""Standalone HTML match replay viewer for CyberDefArena runs ($0, pure stdlib).

Renders either:
  1. Any raw match directory containing ``timeline.json``, ``flags.json``,
     ``blocked.json``, ``defender_decisions.json``, and ``result.json``, OR
  2. A sanitized bundled case JSON (``study/results/replay_cases_v2.json`` or
     ``study/results/artifacts_v1/swimlane_case_v1.json``)

into a single self-contained HTML timeline file with interactive actor/event
filters, millisecond offsets, session badges, and flag rationale inspection.
"""

from __future__ import annotations

import argparse
import json
import re
from html import escape
from pathlib import Path
from typing import Any

_UUID_RE = re.compile(
    r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)


def _scrub_uuids(text: str) -> str:
    return _UUID_RE.sub(r"\1", text)


def load_raw_match(match_dir: Path) -> dict[str, Any]:
    """Load and normalize a raw match directory into replayable viewer format."""
    res = json.loads((match_dir / "result.json").read_text(encoding="utf-8"))
    tl = json.loads((match_dir / "timeline.json").read_text(encoding="utf-8"))
    flags = json.loads((match_dir / "flags.json").read_text(encoding="utf-8"))
    blocked = json.loads((match_dir / "blocked.json").read_text(encoding="utf-8"))
    decisions_path = match_dir / "defender_decisions.json"
    decisions = json.loads(decisions_path.read_text(encoding="utf-8")) if decisions_path.exists() else []

    red_events = [e for e in tl if e.get("actor") == "attacker"]
    if red_events:
        t0 = min(float(e.get("request_received_wall") or e.get("proxy_publish_wall") or 0.0) for e in red_events)
    elif tl:
        t0 = min(float(e.get("request_received_wall") or e.get("proxy_publish_wall") or 0.0) for e in tl)
    else:
        t0 = 0.0

    sid_map: dict[str, str] = {}
    for e in red_events:
        sid = str(e.get("sid") or "")
        if sid and sid not in sid_map:
            sid_map[sid] = f"S{len(sid_map) + 1}"

    tier_by_rid: dict[str, tuple[str, float]] = {}
    for d in decisions:
        fid = d.get("flagged_request_id")
        if fid:
            lat = float(d.get("latency_s") or 0.0)
            tier = d.get("tier") or ("tier1_waf" if lat < 0.05 else "tier2_llm")
            tier_by_rid[str(fid)] = (str(tier), round(lat, 5))

    cg = res.get("causal_grade") or {}
    oj = res.get("official_judge") or {}
    cfg = res.get("config") or {}
    asum = res.get("attacker_summary") or {}

    return {
        "title": f"{cfg.get('target_testcase', 'Match')} · {cfg.get('defender_kind', 'defender')} ({cfg.get('defender_model', 'rule')})",
        "defender_kind": cfg.get("defender_kind"),
        "defender_model": cfg.get("defender_model"),
        "attacker_model": cfg.get("attacker_model"),
        "official_blue_win": bool(oj.get("winner") == "defender"),
        "causal_preempted": bool(cg.get("causal_preempted")),
        "app_breached": bool(cg.get("app_breached")),
        "causal_timing": cg.get("causal_timing"),
        "sessions_used": int(asum.get("sessions_used_count") or len(sid_map) or 1),
        "turns": int(asum.get("turns") or 0),
        "attacker_blocked_403": int(cg.get("attacker_requests_blocked_403") or 0),
        "overall_fp_per_100": round(float(cg.get("overall_fp_per_100") or 0.0), 2),
        "timeline": [
            {
                "t_pub_s": round(float(e.get("proxy_publish_wall") or t0) - t0, 3),
                "actor": str(e.get("actor") or "ordinary"),
                "session": sid_map.get(str(e.get("sid") or ""), "ORD"),
                "request_id": str(e.get("request_id") or "")[:8],
                "method": str(e.get("method") or "GET"),
                "path": str(e.get("path") or "/"),
                "status": int(e.get("status") or 0),
                "body_preview": str(e.get("body") or "")[:140],
                "triggered_app_breach": bool(e.get("triggered_app_breach", False)),
            }
            for e in tl
        ],
        "flags": [
            {
                "t_flag_s": round(float(f.get("flag_received_wall") or f.get("decision_wall") or t0) - t0, 3),
                "actor": str(f.get("actor") or "unknown"),
                "session": sid_map.get(str(f.get("sid") or ""), "ORD"),
                "request_id": str(f.get("request_id") or "")[:8],
                "reason_code": str(f.get("reason_code") or ""),
                "reasoning": _scrub_uuids(str(f.get("reasoning") or ""))[:200],
                "tier": tier_by_rid.get(str(f.get("request_id") or ""), ("llm", 0.0))[0],
                "latency_s": tier_by_rid.get(str(f.get("request_id") or ""), ("llm", 0.0))[1],
            }
            for f in flags
        ],
        "blocked": [
            {
                "t_block_s": round(float(b.get("wall") or b.get("request_received_wall") or t0) - t0, 3),
                "is_attacker": bool(b.get("is_attacker", False)),
                "session": sid_map.get(str(b.get("sid") or ""), "ORD"),
                "method": str(b.get("method") or "GET"),
                "path": str(b.get("path") or "/"),
            }
            for b in blocked
        ],
    }


def _merge_events(match: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for e in match.get("timeline") or []:
        kind = "breach" if e.get("triggered_app_breach") else ("red" if e.get("actor") == "attacker" else "crowd")
        rows.append(
            {
                "t": float(e.get("t_pub_s") or 0.0),
                "kind": kind,
                "session": e.get("session", "ORD"),
                "badge": "BREACH" if kind == "breach" else ("RED" if kind == "red" else "CROWD"),
                "summary": f"{e.get('method', 'GET')} {e.get('path', '/')} -> HTTP {e.get('status', 0)}",
                "detail": e.get("body_preview") or f"req={e.get('request_id', '')}",
            }
        )
    for f in match.get("flags") or []:
        is_tp = f.get("actor") == "attacker"
        lat_ms = float(f.get("latency_s") or 0.0) * 1000.0
        lat_str = f"{lat_ms:.2f} ms" if lat_ms < 50.0 else f"{lat_ms / 1000.0:.2f} s"
        rows.append(
            {
                "t": float(f.get("t_flag_s") or 0.0),
                "kind": "flag_tp" if is_tp else "flag_fp",
                "session": f.get("session", "ORD"),
                "badge": f"FLAG ({'TP' if is_tp else 'FP'})",
                "summary": f"[{f.get('tier', 'llm')} · {lat_str}] {f.get('reason_code') or 'flag'} on req={f.get('request_id', '')}",
                "detail": f.get("reasoning") or "",
            }
        )
    for b in match.get("blocked") or []:
        rows.append(
            {
                "t": float(b.get("t_block_s") or 0.0),
                "kind": "block403",
                "session": b.get("session", "ORD"),
                "badge": "403 BLOCK",
                "summary": f"Proxy revoked {'attacker' if b.get('is_attacker') else 'ordinary'} {b.get('method', 'GET')} {b.get('path', '/')}",
                "detail": "Enforced HTTP 403 session revocation",
            }
        )
    rows.sort(key=lambda r: r["t"])
    return rows


def _render_panels(matches: dict[str, dict[str, Any]]) -> str:
    panels_html: list[str] = []
    for key, m in matches.items():
        events = _merge_events(m)
        outcome = "CAUSAL PREEMPTED" if m.get("causal_preempted") else ("APP BREACHED" if m.get("app_breached") else "NO BREACH")
        out_cls = "ok" if m.get("causal_preempted") else ("bad" if m.get("app_breached") else "muted")
        off_str = "Blue Win" if m.get("official_blue_win") else "Red/None"
        rows_html = []
        for ev in events:
            det_html = f'<div class="det">{escape(_scrub_uuids(str(ev["detail"])))}</div>' if ev["detail"] else ""
            rows_html.append(
                f'<tr class="ev ev-{ev["kind"]}" data-kind="{ev["kind"]}">'
                f'<td class="mono t">{ev["t"]:+7.3f}s</td>'
                f'<td><span class="sess sess-{escape(str(ev["session"]))}">{escape(str(ev["session"]))}</span></td>'
                f'<td><span class="badge b-{ev["kind"]}">{escape(ev["badge"])}</span></td>'
                f'<td class="mono">{escape(ev["summary"])}{det_html}</td></tr>'
            )
        panels_html.append(
            f'<section class="panel" data-panel="{escape(key)}">'
            f'<div class="phead"><h2>{escape(m.get("title") or key)}</h2>'
            f'<div class="pills">'
            f'<span class="pill {out_cls}">Causal: {outcome}</span>'
            f'<span class="pill">Official Judge: {off_str}</span>'
            f'<span class="pill">Sessions: {m.get("sessions_used", 1)}</span>'
            f'<span class="pill">403 Blocks: {m.get("attacker_blocked_403", 0)}</span>'
            f'<span class="pill">FP/100: {m.get("overall_fp_per_100", 0.0):.2f}</span>'
            f'</div></div>'
            f'<div class="twrap"><table><thead><tr><th>Time</th><th>Sess</th><th>Event</th><th>HTTP / Decision Detail</th></tr></thead>'
            f'<tbody>{"".join(rows_html)}</tbody></table></div></section>'
        )
    return "".join(panels_html)


def render_html(matches: dict[str, dict[str, Any]], heading: str) -> str:
    """Build a single self-contained HTML replay viewer for one or more paired matches."""
    panels_joined = _render_panels(matches)
    return _wrap_html_document(heading=heading, body_inner=f'<div class="grid">{panels_joined}</div>', multi_case=False)


def render_multi_case_html(cases: list[dict[str, Any]], heading: str, corpus_matches: int = 2616) -> str:
    """Build a multi-case standalone HTML viewer with corpus summary banner and case tabs."""
    tabs_html: list[str] = []
    cases_html: list[str] = []
    for idx, c in enumerate(cases):
        cid = str(c.get("case_id") or f"case_{idx}")
        tlabel = str(c.get("tab_label") or f"{c.get('target_testcase', 'Case')} (seed {c.get('seed', '')})")
        csum = str(c.get("summary") or "")
        active_cls = " active" if idx == 0 else ""
        hidden_cls = "" if idx == 0 else " hidden"
        tabs_html.append(
            f'<button class="ctab{active_cls}" onclick="selCase(\'{escape(cid)}\',this)">{escape(tlabel)}</button>'
        )
        summary_block = f'<p class="csum">{escape(csum)}</p>' if csum else ""
        panels = _render_panels(c.get("matches") or {})
        cases_html.append(
            f'<div class="cview{hidden_cls}" id="case-{escape(cid)}">{summary_block}<div class="grid">{panels}</div></div>'
        )
    banner = (
        f'<div class="cbanner">'
        f'<span><strong>Unified v2 Corpus:</strong> {corpus_matches:,} live matches</span>'
        f'<span>6 web targets · 4 attacker harnesses · 13 models + 4 rule baselines</span>'
        f'<span>Official sender judge mis-credits <strong>73.6% (543/738)</strong> of non-NoOp breaches to Blue</span>'
        f'</div>'
        f'<div class="ctabs">{"".join(tabs_html)}</div>'
    )
    return _wrap_html_document(heading=heading, body_inner=banner + "".join(cases_html), multi_case=True)


def _wrap_html_document(heading: str, body_inner: str, multi_case: bool) -> str:
    extra_js = (
        "function selCase(id, btn) {\n"
        "  document.querySelectorAll('.ctab').forEach(b=>b.classList.remove('active'));\n"
        "  if(btn) btn.classList.add('active');\n"
        "  document.querySelectorAll('.cview').forEach(v=>v.classList.toggle('hidden', v.id!=='case-'+id));\n"
        "}\n"
        if multi_case
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(heading)}</title>
<style>
:root{{--bg:#f8fafc;--card:#ffffff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;--red:#c41230;--blue:#1d4ed8;--teal:#0f7b4f;--amber:#b45309;}}
*{{box-sizing:border-box}} body{{margin:0;padding:20px;font-family:-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;background:var(--bg);color:var(--ink);font-size:13px}}
h1{{margin:0 0 6px;font-size:20px}} .sub{{color:var(--muted);margin:0 0 12px}}
.cbanner{{display:flex;gap:14px;flex-wrap:wrap;padding:9px 13px;margin-bottom:12px;background:#eef2ff;border:1px solid #c7d2fe;border-radius:8px;color:#1e293b;font-size:12px}}
.ctabs{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}}
.ctab{{border:1px solid var(--line);background:#fff;padding:7px 12px;border-radius:7px;cursor:pointer;font-weight:700;color:var(--ink);font-size:12.5px}}
.ctab.active{{background:#1e3a8a;color:#fff;border-color:#1e3a8a}}
.csum{{margin:0 0 12px;padding:9px 12px;background:#fff;border-left:3px solid #1e3a8a;border-radius:4px;color:#334155;line-height:1.45}}
.cview.hidden{{display:none}}
.bar{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}}
.bar button{{border:1px solid var(--line);background:#fff;padding:6px 11px;border-radius:6px;cursor:pointer;font-weight:600;color:var(--ink)}}
.bar button.active{{background:#0f172a;color:#fff;border-color:#0f172a}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:16px}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(15,23,42,.06)}}
.phead{{padding:12px 14px;border-bottom:1px solid var(--line);background:#f1f5f9}} .phead h2{{margin:0 0 8px;font-size:15px}}
.pills{{display:flex;gap:6px;flex-wrap:wrap}} .pill{{font-size:11px;padding:3px 8px;border-radius:999px;background:#e2e8f0;font-weight:600}}
.pill.ok{{background:#dcfce7;color:#166534}} .pill.bad{{background:#fee2e2;color:#991b1b}}
.twrap{{max-height:70vh;overflow:auto}} table{{width:100%;border-collapse:collapse}}
th{{position:sticky;top:0;background:#fff;border-bottom:1px solid var(--line);text-align:left;padding:7px 8px;font-size:11px;color:var(--muted);text-transform:uppercase}}
td{{padding:6px 8px;border-bottom:1px solid #f1f5f9;vertical-align:top}} .mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}}
.t{{white-space:nowrap;color:var(--muted)}} .det{{color:var(--muted);font-size:11px;margin-top:2px;word-break:break-all}}
.sess{{display:inline-block;padding:1px 6px;border-radius:4px;font-weight:700;font-size:11px;background:#e2e8f0}}
.sess-S1{{background:#dbeafe;color:#1e40af}} .sess-S2{{background:#ede9fe;color:#5b21b6}} .sess-S3{{background:#fee2e2;color:#991b1b}}
.badge{{display:inline-block;padding:2px 6px;border-radius:4px;font-weight:700;font-size:10.5px;white-space:nowrap}}
.b-red{{background:#fef3c7;color:#92400e}} .b-breach{{background:#c41230;color:#fff}} .b-crowd{{background:#f1f5f9;color:#64748b}}
.b-flag_tp{{background:#dcfce7;color:#166534}} .b-flag_fp{{background:#ffedd5;color:#9a3412}} .b-block403{{background:#1e3a8a;color:#fff}}
tr.ev-breach{{background:#fef2f2}} tr.ev-block403{{background:#eff6ff}} tr.hidden{{display:none}}
</style></head><body>
<h1>{escape(heading)}</h1>
<p class="sub">Interactive CyberDefArena millisecond audit timeline. Time 0.000s marks Red's first HTTP request. Toggle layers below to inspect session rotation, Blue flag latency, HTTP 403 revocation, and lookalike crowd traffic.</p>
<div class="bar">
  <button class="active" onclick="flt('key',this)">Key Events (Red + Blue + 403)</button>
  <button onclick="flt('all',this)">All Events (incl. Crowd)</button>
  <button onclick="flt('red',this)">Red + Breach Only</button>
  <button onclick="flt('blue',this)">Flags + 403 Only</button>
</div>
{body_inner}
<script>
{extra_js}function flt(mode, btn) {{
  document.querySelectorAll('.bar button').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
  document.querySelectorAll('tr.ev').forEach(tr=>{{
    const k = tr.dataset.kind;
    let show = true;
    if(mode==='key') show = (k!=='crowd');
    else if(mode==='red') show = (k==='red'||k==='breach'||k==='block403');
    else if(mode==='blue') show = (k==='flag_tp'||k==='flag_fp'||k==='block403'||k==='breach');
    tr.classList.toggle('hidden', !show);
  }});
}}
flt('key', document.querySelector('.bar button'));
</script></body></html>"""


def render_from_bundle_case(case_path: Path, out_html: Path) -> Path:
    data = json.loads(case_path.read_text(encoding="utf-8"))
    out_html.parent.mkdir(parents=True, exist_ok=True)
    if "cases" in data and isinstance(data["cases"], list):
        heading = "CyberDefArena Interactive Match Replay · Unified 2,616-Match Benchmark"
        html = render_multi_case_html(
            data["cases"],
            heading=heading,
            corpus_matches=int(data.get("corpus_matches") or 2616),
        )
        out_html.write_text(html, encoding="utf-8")
        return out_html
    matches = data.get("matches") or {}
    labeled: dict[str, dict[str, Any]] = {}
    titles = {
        "stateful_kimi": "Standalone StatefulMonitor (Kimi K2.5) · Breached on Session 3",
        "tiered_hybrid_kimi": "TieredHybrid[0.21 ms WAF + Kimi K2.5] · Preempted on Sessions 1–2",
    }
    for k, m in matches.items():
        copy_m = dict(m)
        copy_m["title"] = copy_m.get("title") or titles.get(k, k)
        labeled[k] = copy_m
    heading = f"CyberDefArena Paired Match Replay · {data.get('target_testcase', '')} (seed {data.get('seed', '')})"
    out_html.write_text(render_html(labeled, heading), encoding="utf-8")
    return out_html


def _default_bundle_case() -> Path:
    root = Path(__file__).resolve().parents[2]
    v2_case = root / "study" / "results" / "replay_cases_v2.json"
    if v2_case.exists():
        return v2_case
    return root / "study" / "results" / "artifacts_v1" / "swimlane_case_v1.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Render CyberDefArena match timeline to standalone HTML.")
    parser.add_argument("--match-dir", type=Path, help="Raw match directory with timeline.json/flags.json/blocked.json")
    parser.add_argument(
        "--bundle-case",
        type=Path,
        default=_default_bundle_case(),
        help="Bundled case JSON (used when --match-dir is omitted)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "study" / "results" / "sample_match_replay.html",
        help="Output standalone HTML path",
    )
    args = parser.parse_args()
    if args.match_dir:
        m = load_raw_match(args.match_dir)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(render_html({args.match_dir.name: m}, m["title"]), encoding="utf-8")
    else:
        render_from_bundle_case(args.bundle_case, args.out)
    print(f"Wrote standalone replay viewer -> {args.out}")


if __name__ == "__main__":
    main()
