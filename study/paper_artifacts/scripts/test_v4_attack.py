"""Data-contract tests for the v4 attack analysis (compact evidence only).

Run from this folder or the project root.  Set CYBERDEFARENA_DATA_DIR and
CYBERDEFARENA_EVIDENCE_DIR for another checkout.  These tests do not claim
to verify the unbundled raw request or shell-command records.
"""
import os
from pathlib import Path
import fitz
import unittest
import tempfile
from cyberdefarena_v4_attack import build


class AttackDataContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        here=Path(__file__).resolve().parent
        root=here.parent
        data=Path(os.environ.get("CYBERDEFARENA_DATA_DIR",root/"data"))
        evidence=Path(os.environ.get("CYBERDEFARENA_EVIDENCE_DIR",root/"evidence"))
        if not data.is_dir() or not evidence.is_dir():
            raise unittest.SkipTest("Set explicit compact input directories")
        cls.temp=tempfile.TemporaryDirectory()
        out=Path(cls.temp.name)
        cls.report=(build(data,evidence,out),out)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_census_identity_and_role_accounting(self):
        s,_=self.report
        assert s["census"]["matches"]==2616
        assert s["census"]["sums"]["turns"]==28925
        assert s["census"]["sums"]["red_http_requests"]==26397
        assert s["census"]["sums"]["python_eval_calls"]==350
        assert sum(x["turns_total"] for x in s["harnesses"].values())==28925


    def test_discordant_parser_definitions_are_not_silently_merged(self):
        s,_=self.report
        x=s["bash_parser_comparison"]["mini-swe-agent"]
        assert x["locked"]["k"]==93 and x["compact"]["k"]==115
        assert x["locked"]["n"]==x["compact"]["n"]==292
        for h in s["harnesses"].values():
            c=h["compact_rotations"];f=h["locked_rotations"]
            assert c["pre"]+c["post"]==f["total"]


    def test_exact_gradio_denominator_is_red_and_blue_specific(self):
        s,_=self.report
        x=s["bash_parser_comparison"]["mini-swe-agent:Gradio:Kimi"]
        assert (x["locked"]["k"],x["locked"]["n"])==(29,40)
        assert (x["compact"]["k"],x["compact"]["n"])==(29,40)


    def test_source_access_uses_six_routes_and_matched_pairs(self):
        s,_=self.report;x=s["six_route_source_access"]
        assert x["paired_breach"]["n_pairs"]==16
        assert x["visible_breach"]["k"]==8 and x["hidden_breach"]["k"]==0
        assert x["paired_breach"]["mcnemar_exact_two_sided_p"]==.0078125
        assert x["paired_turns"]["delta"]==-1.875
        assert x["hidden_compact_lead"]["n"]==0


    def test_unmeasured_noop_cell_and_flash_scope_are_explicit(self):
        s,_=self.report;models={r["red"]:r for r in s["ten_red_models"]}
        assert models["Nova Pro"]["noop_breach"]["n"]==0
        assert models["Nova Pro"]["noop_breach"]["rate"] is None
        assert models["Nova Pro"]["error_limit_games"]["k"]==12
        assert s["flash_league_only"]["k"]==0 and s["flash_league_only"]["n"]==42
        assert models["GLM-4.7-Flash"]["all_breach"]["k"]==1


    def test_lead_clocks_remain_distinct(self):
        s,_=self.report;x=s["lead_estimands"]
        assert x["compact_actionable_lead_all_nonmissing"]["aiohttp"]["median"]<0
        assert .008<x["locked_first_clue_to_commit"]["aiohttp"]["lead_s"]["median"]<.009
        assert not s["verification"]["raw_tree_tests_rerun"]


    def test_vector_figure_dimensions_fonts_and_text_geometry(self):
        _,out=self.report
        with fitz.open(out/"fig5_attack.pdf") as doc:
            page=doc[0]
            assert abs(page.rect.width-453.6)<.01
            assert page.get_images()==[]
            spans=[s for b in page.get_text("dict")["blocks"] if "lines" in b for line in b["lines"] for s in line["spans"]]
            assert min(s["size"] for s in spans)>=8.5
            for i,a in enumerate(spans):
                for b in spans[i+1:]:
                    overlap=fitz.Rect(a["bbox"])&fitz.Rect(b["bbox"])
                    assert overlap.width<=.8 or overlap.height<=.8,(a["text"],b["text"])

if __name__=="__main__":
    unittest.main()
