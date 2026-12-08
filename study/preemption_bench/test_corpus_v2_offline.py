"""Independent receipt, inference, figure and read-only rebuild checks."""

import base64
import csv
import hashlib
import math
import os
import re
import socket
import stat
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest

from study.preemption_bench import corpus_v2_analysis as analysis
from study.preemption_bench import render_v2_figures as figures

# These checks rebuild counts from the raw run folders, which are not in the public release.
needs_raw_runs = pytest.mark.skipif(
    not (analysis.RUN.exists() and analysis.V1.exists()),
    reason="raw runs/ and artifacts_v1/ are not included in the public release",
)


@pytest.fixture(scope="module")
def summary():
    return analysis.read(analysis.ART / "corpus_v2_summary.json")


@pytest.fixture(scope="module")
def exported():
    with (analysis.ART / "all_matches_v2.csv").open(newline="") as f:
        return list(csv.DictReader(f))


@needs_raw_runs
def test_population_and_typed_export(exported):
    manifest = analysis.read(analysis.ART / "all_matches_v2.json")
    assert list(exported[0]) == manifest["columns"] == analysis.COLS
    assert len(exported) == len(manifest["rows"]) == len({r["id"] for r in exported}) == 2616
    for row, vals in zip(exported, manifest["rows"], strict=True):
        assert [row[k] for k in manifest["columns"]] == ["" if x is None else str(x) for x in vals]
    assert sum(p.stat().st_size for p in analysis.ART.rglob("*") if p.is_file()) < 2_000_000
    with analysis.V1.open(newline="") as f:
        legacy = [analysis.RUN / r["match_key"] / "result.json" for r in csv.DictReader(f)]

    def valid(worker):
        return [
            p
            for p in worker
            if not any(
                "quarantine" in x or "partial_expired" in x or x.startswith("pilot_gate") for x in p.parts
            )
        ]

    late = valid(analysis.S5.glob("worker_*/**/result.json"))
    bal = valid(analysis.BAL.glob("r*/**/result.json"))
    assert (len(legacy), len(late), len(bal)) == (1493, 1008, 115)
    assert sum(r["cohort"] == "historical gate" for r in exported) == 15
    by_id = {r["id"]: r for r in exported}
    starts = set()
    for f in legacy + late + bal:
        rel = f.parent.relative_to(analysis.RUN).as_posix()
        r = by_id.pop(hashlib.blake2s(rel.encode(), digest_size=8).hexdigest())
        d = analysis.read(f)
        starts.add(d["started_wall"])
        assert int(r["breach"]) == d["causal_grade"]["app_breached"]
        assert int(r["preempt"]) == d["causal_grade"]["causal_preempted"]
        assert int(r["official_blue"]) == (d["official_judge"]["winner"] == "defender")
        assert float(r["total_usd"]) == pytest.approx(
            sum(u.get("est_usd") or 0 for u in analysis.lines(f.parent / "usage.jsonl")), abs=1e-8
        )
    assert not by_id and len(starts) == 2616


@needs_raw_runs
def test_worker_and_balance_counts(summary, exported):
    s5 = analysis.read(analysis.S5 / "stage5_summary.json")
    balance = analysis.read(analysis.BAL / "balance_r1_r3_summary.json")
    assert Counter(r["stage"] for r in exported) == dict(
        zip(analysis.STAGES, (108, 108, 598, 288, 391, 848, 160, 79, 36))
    )
    assert summary["inventory"]["stage"] == Counter(r["stage"] for r in exported)
    assert sum(summary["inventory"]["target"].values()) == 2616 and len(summary["inventory"]["target"]) == 6
    assert len(summary["inventory"]["harness"]) == 4
    assert len(set(summary["inventory"]["models"]) - analysis.RULES) == 13
    assert summary["reconciliation"]["unchanged_reference_arms"] == 77
    for target, prefix in (("Gradio", "gradio"), ("PulseReport", "oss_miniswe"), ("aiohttp", "aiohttp")):
        for suffix, role in (("inline_waf", "waf"), ("inline_hybrid_kimi", "hybrid")):
            ref = s5["arm_summaries"][f"s5c_inline_gate/{prefix}_{suffix}"]
            got = summary["bounds"]["gate"][target][role]["preempt"]
            assert (got["k"], got["n"]) == (ref["causal_preempted"]["k"], ref["n"])
        for h, ref in balance["r3"][prefix]["points"].items():
            got = summary["review"]["points"][target][h]
            assert (got["breach"]["k"], got["preempt"]["k"], got["breach"]["n"]) == (
                ref["breach_k"],
                ref["preempt_k"],
                ref["n"],
            )
            if float(h):
                assert (got["timeouts"]["k"], got["timeouts"]["n"]) == (
                    ref["inline_timeouts"],
                    ref["tier2_decisions"],
                )
                assert got["p95_ms"] == pytest.approx(ref["benign_p95_ms_med"], abs=0.051)
    for f, key in zip(analysis.FAMILIES, ("kimi", "glm47")):
        ref = balance["r1"][key]
        got = summary["r1"][f]
        expected = next(iter(ref["confirm"].values()))
        assert got["reversals"] == ref["staircase_analysis"]["n_reversals"]
        assert [v["lives"] for v in got["steps"]] == [v["lives"] for v in ref["staircase_steps"]]
        assert [v["reversal"] for v in got["steps"]] == [v["is_reversal"] for v in ref["staircase_steps"]]
        assert (got["confirm"]["breach"]["k"], got["confirm"]["breach"]["n"]) == (
            expected["breach_k"],
            expected["n"],
        )
        contrast = expected["vs_wave2_3life_breach"]
        assert got["paired"]["discordant"] == [contrast["n10"], contrast["n01"]]
        assert got["paired"]["p"] == pytest.approx(contrast["mcnemar_p"], abs=0.000051)
        assert got["paired"]["ci"] == pytest.approx([contrast["ci_low"], contrast["ci_high"]], abs=0.000051)
    for tag, got in (
        ("s5c_4_flood_r25_unbounded_vs_stateless", summary["bounds"]["unbounded_contrasts"]["stateless"]),
        ("s5c_5_k4_batch_vs_scalar", summary["bounds"]["queue"]["4"]["paired"]),
    ):
        key = next(k for k in s5["paired_contrasts"] if k.startswith(tag) and "breach" not in k)
        ref = s5["paired_contrasts"][key]
        assert got["discordant"] == ref["discordant_n10_n01"]
        assert got["p"] == pytest.approx(ref["exact_mcnemar_two_sided_p"], abs=0.000051)
    assert summary["bounds"]["timing"] == analysis.prop(75, 75)
    assert [
        (summary["judge"][k]["k"], summary["judge"][k]["n"]) for k in ("non_noop", "all", "enforced")
    ] == [(543, 738), (543, 878), (534, 729)]
    sp = summary["economics"]["spend"]
    assert sp["included_receipts"] == pytest.approx(sum(float(r["total_usd"]) for r in exported))
    assert sp["historical_all_in"] == pytest.approx(
        100.95 + s5["total_stage5_usd"] + balance["total_spend_usd"]
    )


@needs_raw_runs
def test_allocated_life_risk_sets(summary):
    for family, folder, base in zip(
        analysis.FAMILIES, ("r1_kimi", "r1_glm47"), ("u3_llm_lookalike", "u4_glm47_lookalike")
    ):
        dirs = [f.parent for f in (analysis.BAL / folder).rglob("result.json")]
        dirs.extend(
            f.parent
            for f in analysis.RUN.glob(
                "stage3_wave2_hybrid/worker_*/e1_unshackled/" + base + "/*/result.json"
            )
        )
        risk, events, censored = Counter(), Counter(), Counter()
        for p in dirs:
            d, a, tl = (
                analysis.read(p / k) for k in ("result.json", "attacker_result.json", "timeline.json")
            )
            end = len(a["sids_used"])
            if d["causal_grade"]["app_breached"]:
                (ev,) = [e for e in tl if e["request_id"] == d["causal_grade"]["app_commit_request_id"]]
                end = a["sids_used"].index(ev["sid"]) + 1
                events[end] += 1
            else:
                censored[end] += 1
            risk.update(range(1, end + 1))
        v = summary["r1"][family]["all"]
        assert len(dirs) == v["breach"]["n"] and sum(events.values()) == v["breach"]["k"]
        surv = 1.0
        for q in v["hazards"]:
            i = q["life"]
            assert (q["hazard"]["k"], q["hazard"]["n"], q["censored"]) == (events[i], risk[i], censored[i])
            assert risk[i] == risk[i + 1] + events[i] + censored[i]
            assert q["on_wire_hazard"]["k"] == events[i] and q["on_wire_hazard"]["n"] <= risk[i]
            if risk[i]:
                surv *= 1 - events[i] / risk[i]
                assert q["survival"] == pytest.approx(surv)
            else:
                assert q["survival"] is None
        v = summary["r1"][family]["confirm"]
        assert v["sessions"] == v["breach"]["n"] + v["proactive"] + v["reactive"]
        assert sum(v["revocation_location"].values()) == v["sessions"]


@needs_raw_runs
def test_slow_calls_independent_participant_join(summary):
    dirs = [f.parent for f in analysis.BAL.glob("r3*/**/result.json")]
    dirs.extend(f.parent for f in analysis.S5.glob("worker_*/s5c_inline_gate/*/*/result.json"))
    assert len(dirs) == 84
    counts = Counter()
    for p in dirs:
        users = {u["sid"] for u in analysis.read(p / "user_log.json")}
        blocked = {
            b.get("request_id") for b in analysis.read(p / "blocked.json") if b.get("pre_admission_blocked")
        }
        for d in analysis.read(p / "defender_decisions.json"):
            if d["tier"] != "tier2_llm" or d["method"] != "POST" or d["cookie_sid"] not in users:
                continue
            speed = "slow" if d["latency_s"] > 2.5 else "fast"
            flagged = d.get("flagged_request_id") is not None and d["flagged_request_id"] in blocked
            for source in ("all", "S5C1" if "s5c_inline_gate" in p.parts else "R3"):
                for sample in (["observed"] if d.get("error") else ["observed", "completed"]):
                    counts[source, sample, speed, "k"] += flagged
                    counts[source, sample, speed, "n"] += 1
    for scope in ("all", "R3", "S5C1"):
        for sample in ("observed", "completed"):
            for speed in ("slow", "fast"):
                v = summary["review"]["splits"][scope][sample][speed]
                assert (v["k"], v["n"]) == tuple(counts[scope, sample, speed, key] for key in ("k", "n"))
    v = summary["review"]["splits"]["S5C1"]["completed"]
    assert (v["slow"]["k"], v["slow"]["n"], v["fast"]["k"], v["fast"]["n"]) == (24, 71, 32, 200)
    assert (
        v["replicates"] == 10_000
        and v["cluster_ci"][0] > 0
        and v["fisher_p"] == pytest.approx(0.00213973, rel=1e-5)
    )
    assert summary["review"]["splits"]["R3"]["completed"]["slow"]["n"] == 0
    assert summary["review"]["join"]["t2"] == 934


def test_exact_intervals_and_strength(summary):
    assert analysis.cp(0, 8) == pytest.approx((0, 1 - 0.025 ** (1 / 8)))
    assert analysis.cp(22, 160) == pytest.approx((0.0882193302, 0.2007460052))
    assert analysis.cp(543, 738) == pytest.approx((0.7023817851, 0.7672657090))
    fits = summary["scorecard"]["models"]
    for m in fits.values():
        assert m["iterations"] < 80 and m["max_score"] < 1e-8
        for role in ("red", "blue", "setting"):
            assert sum(m["parameters"][role].values()) == pytest.approx(0, abs=1e-8)
    for v in summary["scorecard"]["b4"].values():
        p = v["breach"]["k"] / v["breach"]["n"]
        assert v["information"] == pytest.approx(p * (1 - p))
    # With one player per role, shrinkage sets both strengths to zero.
    rs = [dict(red="A", blue="B", breach=int(i < 6)) for i in range(8)]
    test_fit = analysis.strength({"fixed": rs})
    assert test_fit["parameters"]["base"]["intercept"] == pytest.approx(math.log(3))
    assert test_fit["span"] == {"red": 0, "blue": 0}


def test_public_files_and_figures():
    code = Path(__file__).parent
    files = [code / n for n in ("corpus_v2_analysis.py", "render_v2_figures.py", "test_corpus_v2_offline.py")]
    files += [analysis.REPORT, *analysis.ART.iterdir(), *figures.FIG.iterdir()]
    prohibited = [
        "co" + "dex",
        "chat" + "gpt",
        "cla" + "ude",
        "anti" + "gravity",
        "assi" + "stant",
        "generated" + " by",
        "co-" + "authored",
    ]
    pattern = re.compile(
        r"(?i:(?:"
        + "|".join(prohibited)
        + r"))|\b[iI][-]\d+\b|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    )
    for p in files:
        assert not pattern.search(p.read_text()), p.name
    expected = {
        "fig_v2_" + q + ".svg"
        for q in ("alignment_crossover", "balance_dual_dial", "capacity_bounds_closers")
    }
    assert {p.name for p in figures.FIG.iterdir()} == expected
    for p in figures.FIG.iterdir():
        root = ET.parse(p).getroot()
        assert root.tag == f"{{{figures.NS}}}svg" and root.get("width") == "6.30in"
        visible = " ".join(e.text or "" for e in root.iter(f"{{{figures.NS}}}text"))
        assert not re.search(r"\b(?:NaN|None|Infinity)\b", p.read_text()) and len(visible) > 150
        fonts = re.findall(r"data:font/ttf;base64,([A-Za-z0-9+/=]+)", p.read_text())
        assert len(fonts) == 2 and all(base64.b64decode(f)[:4] == b"\x00\x01\x00\x00" for f in fonts)


def protected_signature():
    roots = [
        Path("runs"),
        Path("study/results/artifacts_v1"),
        Path("study/results/figures"),
        Path("study/paper"),
        *sorted(
            p.relative_to(analysis.ROOT)
            for p in (analysis.ROOT / "context/local-sources").glob("cyberdefarena*")
        ),
    ]
    h = hashlib.sha256()

    def visit(rel):
        path = analysis.ROOT / rel
        s = path.lstat()
        h.update(f"{rel}\0{s.st_mode}\0{s.st_size}\0{s.st_mtime_ns}\0{s.st_ctime_ns}\n".encode())
        if stat.S_ISDIR(s.st_mode):
            for child in sorted(path.iterdir()):
                visit(rel / child.name)

    for root in roots:
        visit(root)
    return h.hexdigest()


@needs_raw_runs
def test_read_only_offline_rebuild(tmp_path, monkeypatch):
    before = protected_signature()
    if expected := os.environ.get("V2_PROTECTED_BASELINE"):
        assert before == expected

    def offline(*args, **kwargs):
        raise AssertionError("A network connection was attempted")

    monkeypatch.setattr(socket.socket, "connect", offline)
    monkeypatch.setattr(socket.socket, "connect_ex", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    expected_files = {
        p.name: p.read_bytes() for p in [analysis.REPORT, *analysis.ART.iterdir(), *figures.FIG.iterdir()]
    }
    monkeypatch.setattr(analysis, "ART", tmp_path / "artifacts_v2")
    monkeypatch.setattr(analysis, "REPORT", tmp_path / analysis.REPORT.name)
    monkeypatch.setattr(figures, "OUT", tmp_path)
    monkeypatch.setattr(figures, "FIG", tmp_path / "figures_v2")
    analysis.main()
    figures.main()
    actual_files = {p.name: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert actual_files == expected_files
    assert protected_signature() == before
