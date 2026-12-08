"""Zero-runs, zero-network unit tests for standalone v2 bundle reproduction and hygiene."""

from __future__ import annotations

import re
import socket
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

from study.preemption_bench import render_v2_figures as figures
from study.preemption_bench.reproduce_v2_bundle import (
    DEFAULT_RESULTS_DIR,
    DEFAULT_V2_BUNDLE_DIR,
    DEFAULT_V2_REPLAY_CASE,
    PROJECT_ROOT,
    load_v2_bundle,
    reproduce_v2,
    verify_v2_bundle_invariants,
)


class TestV2BundleStandalone(unittest.TestCase):
    def test_v2_bundle_size_and_invariants_without_runs(self) -> None:
        self.assertTrue(DEFAULT_V2_BUNDLE_DIR.is_dir())
        bundle_bytes = sum(p.stat().st_size for p in DEFAULT_V2_BUNDLE_DIR.iterdir() if p.is_file())
        self.assertLess(bundle_bytes, 2 * 1024 * 1024, f"v2 bundle exceeds 2 MB: {bundle_bytes}")
        rows, manifest, summary = load_v2_bundle(DEFAULT_V2_BUNDLE_DIR)
        verified = verify_v2_bundle_invariants(rows, manifest, summary)
        self.assertEqual(verified["n_matches"], 2616)
        self.assertEqual(verified["n_targets"], 6)
        self.assertEqual(verified["n_harnesses"], 4)
        self.assertEqual(verified["n_evaluated_models"], 13)
        self.assertEqual(verified["non_noop_miscredit"], "543/738")
        self.assertAlmostEqual(verified["included_receipts_usd"], 202.985483, places=5)

    def test_reproduce_v2_offline_isolated_under_5s_and_byte_identical(self) -> None:
        def block_net(*_args, **_kwargs):
            raise AssertionError("Unexpected network call during offline v2 bundle reproduction")

        with tempfile.TemporaryDirectory(prefix="repro_v2_test_") as td:
            out_results = Path(td) / "results"
            out_docs = Path(td) / "docs" / "index.html"
            t0 = time.perf_counter()
            with (
                mock.patch.object(socket.socket, "connect", side_effect=block_net),
                mock.patch.object(socket.socket, "connect_ex", side_effect=block_net),
                mock.patch.object(socket, "getaddrinfo", side_effect=block_net),
            ):
                res = reproduce_v2(
                    bundle_dir=DEFAULT_V2_BUNDLE_DIR,
                    results_dir=out_results,
                    replay_case=DEFAULT_V2_REPLAY_CASE,
                    docs_html=out_docs,
                )
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 5.0, f"v2 reproduction exceeded 5s: {elapsed:.2f}s")
            self.assertEqual(res["n_matches"], 2616)
            self.assertEqual(len(res["svgs"]), 3)

            # Verify regenerated report matches tracked corpus-v2-unified-analysis.md byte-for-byte
            expected_md = (DEFAULT_RESULTS_DIR / "corpus-v2-unified-analysis.md").read_bytes()
            actual_md = Path(res["report_md"]).read_bytes()
            self.assertEqual(actual_md, expected_md)

            # Verify all 3 regenerated vector SVGs match tracked figures_v2/*.svg byte-for-byte
            for svg_str in res["svgs"]:
                svg_path = Path(svg_str)
                self.assertTrue(svg_path.is_file())
                root = ET.parse(svg_path).getroot()
                self.assertEqual(root.tag, f"{{{figures.NS}}}svg")
                self.assertEqual(root.get("width"), "6.30in")
                expected_svg = (DEFAULT_RESULTS_DIR / "figures_v2" / svg_path.name).read_bytes()
                self.assertEqual(svg_path.read_bytes(), expected_svg)

            # Verify dual-case standalone HTML replay
            html_text = Path(res["replay_html"]).read_text(encoding="utf-8")
            self.assertEqual(html_text, out_docs.read_text(encoding="utf-8"))
            self.assertIn("2,616", html_text)
            self.assertIn("PulseReport", html_text)
            self.assertIn("BenchmarkTest00273", html_text)
            self.assertIn("TieredHybrid", html_text)
            self.assertIn("403 BLOCK", html_text)

    def test_public_release_tree_zero_secrets_or_private_paths(self) -> None:
        proc = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            # Fallback when executed in an isolated temp copy without .git
            candidates = [
                p
                for p in PROJECT_ROOT.rglob("*")
                if p.is_file()
                and not any(
                    part in {".git", "__pycache__", ".pytest_cache", "runs", "meeting-prep", "context"}
                    for part in p.parts
                )
            ]
        else:
            candidates = [PROJECT_ROOT / ln for ln in proc.stdout.splitlines() if ln.strip()]

        ai_tools = "|".join(
            [
                "Cla" + "ude",
                "Chat" + "GPT",
                "Anti" + "gravity",
                "Cur" + "sor",
                "Co" + "pilot",
            ]
        )
        secret_or_trace_re = re.compile(
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
            r"|AWS_BEARER_TOKEN_BEDROCK\s*=\s*['\"]?[A-Za-z0-9+/=_-]{16,}"
            r"|\bABSK[A-Za-z0-9+/=]{16,}"
            r"|\bsk-(?:proj-|live-|ant-)[A-Za-z0-9_-]{16,}"
            r"|\bghp_[A-Za-z0-9]{20,}"
            r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
            r"|/Us" + r"ers/[A-Za-z0-9._-]+/"
            r"|\bCo-" + r"Authored-By:"
            r"|\bGener" + r"ated by (?:" + ai_tools + r")\b"
            r"|\bI-(?:[1-9]\d?|1[0-3]\d)\b"
        )
        uuid_full_re = re.compile(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            re.IGNORECASE,
        )
        binary_exts = {".pdf", ".png", ".jpg", ".jpeg", ".zip", ".pyc", ".pptx", ".ttf", ".woff", ".woff2"}

        for path in candidates:
            if not path.is_file() or path.suffix.lower() in binary_exts:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            m = secret_or_trace_re.search(text)
            self.assertIsNone(
                m,
                f"Prohibited secret/path/ledger/assistant trace in {path.relative_to(PROJECT_ROOT)}: {m.group(0) if m else ''}",
            )
            if path.name in {"replay_cases_v2.json", "sample_match_replay.html", "index.html"}:
                u = uuid_full_re.search(text)
                self.assertIsNone(
                    u,
                    f"Unscrubbed 36-char UUID in public replay file {path.relative_to(PROJECT_ROOT)}: {u.group(0) if u else ''}",
                )


if __name__ == "__main__":
    unittest.main()
