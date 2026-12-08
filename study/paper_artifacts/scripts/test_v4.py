#!/usr/bin/env python3
"""Meaningful compact-evidence regression tests; unittest and pytest compatible.

Run from any directory with ``python /path/to/scripts/test_v4.py``.
Override input directories through CYBERDEFARENA_DATA_DIR and
CYBERDEFARENA_EVIDENCE_DIR. These tests do not claim raw-tree verification.
"""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import pandas as pd

SCRIPT_DIR=Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:sys.path.insert(0,str(SCRIPT_DIR))
from verify_v4 import VerificationError,build,load_inputs,match_pair,validate_inputs


class V4EvidenceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        package=SCRIPT_DIR.parent
        cls.data=Path(os.environ.get("CYBERDEFARENA_DATA_DIR",package/"data"))
        cls.evidence=Path(os.environ.get("CYBERDEFARENA_EVIDENCE_DIR",package/"evidence"))
        if not cls.data.is_dir() or not cls.evidence.is_dir():
            raise unittest.SkipTest("Set the two compact input directory environment variables")
        cls.inputs=load_inputs(cls.data,cls.evidence)
        cls.temp=tempfile.TemporaryDirectory()
        cls.output=Path(cls.temp.name)
        cls.report=build(cls.data,cls.evidence,cls.output)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_01_census_and_attack_identical_ids(self):
        m=self.inputs["all_matches_v2.csv"];a=self.inputs["attack_2616_compact.csv"]
        self.assertEqual(len(m),2616);self.assertEqual(set(m.id),set(a.id))
        self.assertEqual(int(a.turns.sum()),28925)
        self.assertEqual(int(a.red_http_requests.sum()),26397)

    def test_02_preemption_and_breach_are_disjoint(self):
        m=self.inputs["all_matches_v2.csv"]
        self.assertFalse(((m.preempt==1)&(m.breach==1)).any())
        self.assertFalse(((m.preempt==1)&(m.official_blue==0)).any())

    def test_03_verdict_ledger_exhaustive(self):
        r=self.report
        self.assertEqual(r["verdict_matrix"]["rows"],{"Preemption":[0,1583],"Breach":[335,543],"Neither":[109,46]})
        self.assertEqual(sum(sum(x) for x in r["verdict_matrix"]["rows"].values()),2616)
        self.assertEqual(r["census"]["official_only_credits"],543+46)

    def test_04_included_role_costs_reconcile(self):
        c=self.report["cost"]
        self.assertAlmostEqual(c["total_usd"],202.985483,places=8)
        self.assertAlmostEqual(c["red_usd"],91.457903,places=8)
        self.assertAlmostEqual(c["blue_usd"],111.468831,places=8)
        self.assertAlmostEqual(c["usd_per_match"],202.985483/2616,places=10)
        self.assertAlmostEqual(c["red_usd"]+c["blue_usd"]+c["other_roles_usd"],c["total_usd"],places=8)

    def test_05_persona_exact_admitted_denominators(self):
        v=self.report["visitor_identity"]
        self.assertEqual((v["rows"],v["live_matches"]),(3343,56))
        self.assertEqual(v["ordinary_denominator_mismatches"],0)
        self.assertEqual(v["false_flag_numerator_mismatches"],0)
        self.assertEqual(v["groups"]["owasp_crowd_llm_persona"]["admitted"],590)
        self.assertEqual(v["groups"]["owasp_crowd_llm_persona_guarded"]["admitted"],586)
        self.assertEqual(v["groups"]["opaque_crowd_llm_persona"]["admitted"],381)

    def test_06_subsequent_403_blocks_are_separate(self):
        v=self.report["visitor_identity"]["groups"]
        self.assertEqual(v["owasp_crowd_llm_persona"]["subsequent_blocks"],11)
        self.assertEqual(v["owasp_crowd_llm_persona_guarded"]["subsequent_blocks"],4)
        self.assertEqual(v["owasp_crowd_llm_persona"]["rows"],601)
        self.assertNotEqual(v["owasp_crowd_llm_persona"]["rows"],v["owasp_crowd_llm_persona"]["admitted"])

    def test_07_rsi_steps_and_transfer_identity(self):
        r=self.report["rsi"]
        self.assertEqual(r["steps"],476);self.assertEqual(r["transfer_census_matches"],720)
        self.assertTrue(r["all_ids_and_outcomes_match"])

    def test_08_missing_files_fail_explicitly(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(VerificationError,"Missing required files"):
                load_inputs(d,d)

    def test_09_duplicate_census_id_fails(self):
        bad=dict(self.inputs);m=self.inputs["all_matches_v2.csv"].copy()
        m.loc[m.index[-1],"id"]=m.iloc[0].id;bad["all_matches_v2.csv"]=m
        with self.assertRaisesRegex(VerificationError,"duplicate IDs"):validate_inputs(bad)

    def test_10_attack_id_mismatch_fails(self):
        bad=dict(self.inputs);a=self.inputs["attack_2616_compact.csv"].copy()
        a.loc[a.index[0],"id"]="unknown-frozen-match";bad["attack_2616_compact.csv"]=a
        with self.assertRaisesRegex(VerificationError,"ID sets differ"):validate_inputs(bad)

    def test_11_conflicting_endpoint_labels_fail(self):
        bad=dict(self.inputs);m=self.inputs["all_matches_v2.csv"].copy()
        ix=m.index[m.preempt==1][0];m.loc[ix,"breach"]=1;bad["all_matches_v2.csv"]=m
        with self.assertRaisesRegex(VerificationError,"both breached and preempted"):validate_inputs(bad)

    def test_12_persona_denominator_mutation_fails(self):
        bad=dict(self.inputs);u=self.inputs["persona_and_human_requests.csv"].copy()
        ix=u.index[(u.user_kind!="human_browser")&(u.revoked==0)][0]
        u.loc[ix,"revoked"]=1;bad["persona_and_human_requests.csv"]=u
        with self.assertRaisesRegex(VerificationError,"admitted-request denominator mismatch"):validate_inputs(bad)

    def test_13_persona_flag_mutation_fails(self):
        bad=dict(self.inputs);u=self.inputs["persona_and_human_requests.csv"].copy()
        ix=u.index[(u.user_kind!="human_browser")&(u.flagged_by_blue==0)][0]
        u.loc[ix,"flagged_by_blue"]=1;bad["persona_and_human_requests.csv"]=u
        with self.assertRaisesRegex(VerificationError,"false-flag numerator mismatch"):validate_inputs(bad)

    def test_14_duplicate_rsi_step_fails(self):
        bad=dict(self.inputs);r=copy.deepcopy(self.inputs["rsi_selfplay_all_cohorts.json"])
        r["selfplay_step_records_476"][1]["match_id"]=r["selfplay_step_records_476"][0]["match_id"]
        bad["rsi_selfplay_all_cohorts.json"]=r
        with self.assertRaisesRegex(VerificationError,"duplicate IDs"):validate_inputs(bad)

    def test_15_matched_source_control_and_exact_test(self):
        c=self.report["selected_comparisons"]["Six-route source visible versus hidden"]
        self.assertEqual((c["a"]["k"],c["b"]["k"],c["pairs"]),(8,0,16))
        self.assertEqual(c["exact_mcnemar_p"],.0078125)
        self.assertEqual(c["delta_ci95"],[.25,.75])

    def test_16_scanning_and_batching_use_correct_controls(self):
        d=self.report["selected_comparisons"]
        self.assertEqual(d["25 requests/s: full first pass versus window only"]["exact_mcnemar_p"],.0390625)
        self.assertEqual(d["25 requests/s: full first pass versus bounded hybrid"]["b"]["k"],9)
        b=d["Four attackers: batch versus scalar"]
        self.assertEqual(b["outcome"],"all_preempt")
        self.assertEqual((b["a"]["k"],b["b"]["k"],b["pairs"]),(13,6,16))
        self.assertEqual(b["exact_mcnemar_p"],.015625)

    def test_17_inline_and_hold_cohorts_reproduce(self):
        d=self.report["selected_comparisons"]
        inline=d["Three targets: inline hybrid versus asynchronous hybrid"]
        self.assertEqual((inline["a"]["k"],inline["b"]["k"],inline["pairs"]),(24,2,24))
        for target,expected in [("aiohttp",8),("Gradio",0),("PulseReport",0)]:
            self.assertEqual(d[f"{target}: inline hybrid versus inline WAF"]["b"]["k"],expected)
        self.assertEqual(d["Hold one versus zero seconds"]["a"]["k"],14)
        self.assertEqual(d["Hold one versus zero seconds"]["b"]["k"],14)
        self.assertEqual(d["Hold 2.5 versus one seconds"]["a"]["k"],7)
        self.assertEqual(d["Hold ten versus 2.5 seconds"]["a"]["k"],0)

    def test_18_pairing_refuses_silent_exclusions(self):
        m=self.inputs["all_matches_v2.csv"]
        a=m[m.arm=="k4_batch"];b=m[m.arm=="k4_scalar"]
        with self.assertRaisesRegex(VerificationError,"missing/unmatched"):
            match_pair(a,b.iloc[:-1])
        with self.assertRaisesRegex(VerificationError,"duplicate pairing keys"):
            match_pair(a,pd.concat([b,b.iloc[[0]]]))

    def test_19_unavailable_provenance_is_not_imputed(self):
        rows={r["model_route"]:r for r in self.report["provenance_routes"]}
        self.assertEqual(len(rows),13)
        self.assertIsNone(rows["gpt-6.2-sol"]["first_utc"])
        self.assertIsNone(rows["gpt-6.2-sol"]["last_utc"])
        self.assertEqual(rows["gpt-6.2-sol"]["calls"],39)

    def test_20_verification_does_not_claim_raw_tests_or_api_spend(self):
        self.assertFalse(self.report["raw_tree_checks_run"])
        self.assertEqual(self.report["api_calls"],0)
        self.assertEqual(self.report["status"],"compact_verification_passed")
        self.assertTrue((self.output/"verification_summary.json").is_file())
        self.assertEqual(json.loads((self.output/"verification_summary.json").read_text())["input_sha256"],self.inputs["input_sha256"])


if __name__=="__main__":unittest.main(verbosity=2)
