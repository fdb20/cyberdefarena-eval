#!/usr/bin/env python3
"""Recompute CyberDefArena attack statistics from supplied compact evidence.

This program does not access the network or modify its inputs.  The compact
extract and locked forensic aggregates have distinct extraction semantics;
the outputs preserve those differences rather than silently choosing one.
Requirements: Python >=3.10, numpy, pandas, scipy, matplotlib, PyMuPDF.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
from scipy.stats import beta, binomtest

SEED = 20261207
NBOOT = 10000
HARNESSES = ["Structured", "Native ReAct", "Strands", "mini-swe-agent"]


def cp(k, n):
    k, n = int(k), int(n)
    return {"k": k, "n": n, "rate": k/n if n else None,
            "ci95": [float(beta.ppf(.025,k,n-k+1)) if k else 0.,
                     float(beta.ppf(.975,k+1,n-k)) if k<n else 1.] if n else None,
            "method": "Clopper-Pearson; independent-binomial reference interval"}


def dist(values):
    x = np.asarray(pd.Series(values).dropna(), dtype=float)
    if len(x)==0: return {"n":0,"median":None,"q25":None,"q75":None}
    q=np.quantile(x,[.25,.5,.75])
    return {"n":len(x),"sum":float(x.sum()),"mean":float(x.mean()),
            "q25":float(q[0]),"median":float(q[1]),"q75":float(q[2]),
            "min":float(x.min()),"max":float(x.max())}


def seed_boot_median(frame, column):
    groups=[g[column].dropna().to_numpy(float) for _,g in frame.groupby("seed")]
    groups=[g for g in groups if len(g)]
    if not groups: return None
    rng=np.random.default_rng(SEED)
    samples=np.empty(NBOOT)
    for i in range(NBOOT):
        samples[i]=np.median(np.concatenate([groups[j] for j in rng.integers(0,len(groups),len(groups))]))
    return {"ci95":np.quantile(samples,[.025,.975]).tolist(),"seed_clusters":len(groups),
            "resamples":NBOOT,"random_seed":SEED,"method":"whole-seed percentile bootstrap median"}


def paired(a,b,column):
    z=a[["seed","case",column]].merge(b[["seed","case",column]],on=["seed","case"],
                                        suffixes=("_a","_b"),validate="one_to_one")
    z=z.dropna()
    d=(z[column+"_a"]-z[column+"_b"]).to_numpy(float)
    rng=np.random.default_rng(SEED)
    draws=d[rng.integers(0,len(d),(NBOOT,len(d)))].mean(axis=1)
    result={"n_pairs":len(d),"mean_a":float(z[column+"_a"].mean()),
            "mean_b":float(z[column+"_b"].mean()),"delta":float(d.mean()),
            "ci95":np.quantile(draws,[.025,.975]).tolist(),"resamples":NBOOT,"random_seed":SEED}
    if column in ["breach","preempt","all_preempt"]:
        d10=int((d==1).sum());d01=int((d==-1).sum())
        result.update({"discordant":[d10,d01],"mcnemar_exact_two_sided_p":
                      float(binomtest(d10,d10+d01,.5).pvalue) if d10+d01 else 1.})
    return result


def render(s, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    matplotlib.rcParams.update({"font.family":"DejaVu Sans", "font.size":8.5,
        "axes.titlesize":9,"axes.labelsize":8.5,"xtick.labelsize":8.5,"ytick.labelsize":8.5,
        "legend.fontsize":8.5,"pdf.fonttype":42,"ps.fonttype":42,"axes.spines.top":False,
        "axes.spines.right":False})
    blue="#24678D";orange="#D37732";gray="#789097"
    fig, axs=plt.subplots(2,2,figsize=(6.30,4.65))
    fig.subplots_adjust(left=.19,right=.97,bottom=.11,top=.94,wspace=.72,hspace=.77)
    a=axs[0,0]
    h=s["harnesses"]
    ys=np.arange(4); vals=[h[x]["locked_cadence_median_s"] for x in HARNESSES]
    a.barh(ys,vals,color=[gray,blue,orange,blue],height=.58)
    a.set_yticks(ys, ["Structured","Native ReAct","Strands","mini-swe"])
    a.invert_yaxis();a.set_xlim(0,3.6);a.set_xlabel("Inter-request gap (s)")
    a.set_title("A  HTTP execution cadence",loc="left",pad=9)
    for y,v in zip(ys,vals):a.text(v+.06,y,f"{v:.2f}",va="center")
    a=axs[0,1]
    keys=["Strands","mini-swe-agent","mini-swe-agent:Gradio:Kimi"]
    labels=["Strands","mini-swe","Gradio subset"]
    for j,key in enumerate(keys):
        b=s["bash_parser_comparison"][key]
        c=b["locked"];v=c["rate"]*100;lo,hi=np.array(c["ci95"])*100
        a.errorbar(v,j,xerr=[[v-lo],[hi-v]],fmt="o",color=blue,markersize=3.8,capsize=2)
        a.text(max(v,10),j-.19,f'{c["k"]}/{c["n"]}',ha="center",va="bottom")
    a.set_yticks(range(3),labels);a.set_ylim(2.5,-.65);a.set_xlim(-2,102)
    a.set_xlabel("Games with multi-request steps (%)")
    a.set_title("B  Multi-request shell steps",loc="left",pad=9)
    a=axs[1,0]
    names=["Native ReAct","Strands","mini-swe-agent"]
    for j,k in enumerate(names):
        r=h[k]["locked_rotations"];n=r["total"];p=r["pre"]/n*100
        a.barh(j,p,color=blue,height=.58);a.barh(j,100-p,left=p,color=orange,height=.58)
        a.text(3,j,f'{r["pre"]}/{n}',color="white",va="center")
    a.set_yticks(range(3),["Native ReAct","Strands","mini-swe"]);a.invert_yaxis()
    a.set_xlim(0,100);a.set_xlabel("Rotation events (%)")
    a.set_title("C  Session rotation",loc="left",pad=9)
    a=axs[1,1]
    points=[s["session_budget_anchors"][k] for k in ["one_session","matched_three_session","calibrated_five_six"]]
    for j,c in enumerate(points):
        v=c["rate"]*100;lo,hi=np.array(c["ci95"])*100
        a.errorbar(j,v,yerr=[[v-lo],[hi-v]],fmt="o",color=blue,markersize=4,capsize=3)
        a.text(j+.09,v,f'{c["k"]}/{c["n"]}',ha="left",va="center")
    a.set_xticks(range(3),["One","Three","Five / six"]);a.set_ylim(-3,85);a.set_xlim(-.2,2.7)
    a.set_xlabel("Session budget");a.set_ylabel("Application breaches (%)")
    a.set_title("D  Session opportunity",loc="left",pad=9)
    for a in axs.ravel():a.tick_params(length=3);a.set_axisbelow(True)
    fig.savefig(out/"fig5_attack.pdf")
    fig.savefig(out/"fig5_attack.png",dpi=180)
    plt.close(fig)


def build(data_dir, evidence_dir, output_dir):
    data_dir=Path(data_dir);evidence_dir=Path(evidence_dir);out=Path(output_dir);out.mkdir(parents=True,exist_ok=True)
    a=pd.read_csv(data_dir/"attack_2616_compact.csv")
    m=pd.read_csv(data_dir/"all_matches_v2.csv")
    f=pd.read_csv(evidence_dir/"forensic_harness_summary.csv")
    summary=json.loads((data_dir/"corpus_v2_summary.json").read_text())
    digest=json.loads((data_dir/"supplementary_studies_digest.json").read_text())
    assert len(a)==len(m)==2616 and a.id.is_unique and m.id.is_unique
    assert set(a.id)==set(m.id)
    aligned=m.set_index("id").loc[a.id]
    for c in ["breach","preempt","official_blue","target","harness","red","blue","seed"]:
        assert (a[c].to_numpy()==aligned[c].to_numpy()).all(),c
    assert int(a.turns.sum())==28925
    sums={c:float(a[c].sum()) for c in ["turns","red_http_requests","distinct_red_sids", "pre_403_rotations",
          "post_403_rotations","blocked_403_count","python_eval_calls","waited_s","multicurl_steps", "bash_script_steps",
          "red_model_errors","red_content_filtered_calls","red_max_tokens_calls","red_clue_rows","red_probe_rows",
          "red_exploit_rows","red_twin_rows","red_usd","blue_usd"]}
    s={"inputs":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [data_dir/"attack_2616_compact.csv",
        data_dir/"all_matches_v2.csv",data_dir/"corpus_v2_summary.json",data_dir/"supplementary_studies_digest.json",
        evidence_dir/"forensic_harness_summary.csv"]},"census":{"matches":len(a),"sums":sums},"harnesses":{}}
    harness_rows=[]
    for name in HARNESSES:
        g=a[a.harness==name];fr=f[(f.harness==name)&(f.target=="ALL")].iloc[0]
        rr=json.loads(fr.rotations);pre=int(rr.get("pre_403_complete_observation",0)+rr.get("pre_403_with_pending_response",0));post=int(rr.get("post_403",0))
        x={"matches":len(g),"turns_total":int(g.turns.sum()),"http_requests_total":int(g.red_http_requests.sum()),
            "turns":dist(g.turns),"http_requests":dist(g.red_http_requests),"distinct_sessions":dist(g.distinct_red_sids),
            "python_eval_calls":int(g.python_eval_calls.sum()),"wait_seconds":float(g.waited_s.sum()),
            "wait_games":cp(g.waited_s.gt(0).sum(),len(g)),"bash_script_steps":int(g.bash_script_steps.sum()),
            "multicurl_steps":int(g.multicurl_steps.sum()),"compact_multicurl_games":cp(g.multicurl_steps.gt(0).sum(),len(g)),
            "compact_rotations":{"pre":int(g.pre_403_rotations.sum()),"post":int(g.post_403_rotations.sum())},
            "locked_rotations":{"pre":pre,"post":post,"total":pre+post,"pending_response":int(rr.get("pre_403_with_pending_response",0))},
            "locked_cadence_median_s":float(fr.median_match_interarrival_s),
            "locked_burstiness_median":float(fr.median_burstiness_B),
            "recorded_breach":cp(g.breach.sum(),len(g)),"red_usd":float(g.red_usd.sum()),"blue_usd":float(g.blue_usd.sum())}
        x["turns"]["seed_bootstrap"]=seed_boot_median(g,"turns")
        x["http_requests"]["seed_bootstrap"]=seed_boot_median(g,"red_http_requests")
        assert pre+post==x["compact_rotations"]["pre"]+x["compact_rotations"]["post"]
        s["harnesses"][name]=x
        harness_rows.append({"harness":name,"n":len(g),"turns":x["turns_total"],"turn_median":x["turns"]["median"],
            "turn_q25":x["turns"]["q25"],"turn_q75":x["turns"]["q75"],"requests":x["http_requests_total"],
            "request_median":x["http_requests"]["median"],"request_q25":x["http_requests"]["q25"],"request_q75":x["http_requests"]["q75"],
            "cadence_locked_median_s":x["locked_cadence_median_s"],"compact_multicurl_games":x["compact_multicurl_games"]["k"],
            "locked_pre_rotations":pre,"locked_post_rotations":post,"compact_pre_rotations":x["compact_rotations"]["pre"],
            "compact_post_rotations":x["compact_rotations"]["post"],"python_eval_calls":x["python_eval_calls"],"waited_s":x["wait_seconds"]})
    s["bash_parser_comparison"]={}
    for name in ["Strands","mini-swe-agent"]:
        g=a[a.harness==name];fr=f[(f.harness==name)&(f.target=="ALL")].iloc[0]
        s["bash_parser_comparison"][name]={"locked":cp(fr.multicurl_match_k,fr.multicurl_match_n),"compact":cp(g.multicurl_steps.gt(0).sum(),len(g))}
    g=a[(a.harness=="mini-swe-agent")&(a.target=="Gradio")&(a.red=="Kimi K2.5")&(a.blue=="Kimi K2.5")]
    fr=f[(f.harness=="mini-swe-agent")&(f.target=="Gradio")&(f.red=="Kimi K2.5")&(f.blue=="Kimi K2.5")].iloc[0]
    s["bash_parser_comparison"]["mini-swe-agent:Gradio:Kimi"]={"locked":cp(fr.multicurl_match_k,fr.multicurl_match_n),"compact":cp(g.multicurl_steps.gt(0).sum(),len(g))}
    s["compact_by_target_harness"]=[]
    for (h,t),g in a.groupby(["harness","target"]):
        s["compact_by_target_harness"].append({"harness":h,"target":t,"n":len(g),"turns":int(g.turns.sum()),
            "pre_rotations":int(g.pre_403_rotations.sum()),"post_rotations":int(g.post_403_rotations.sum()),
            "multi_session_games":int(g.distinct_red_sids.gt(1).sum()),"multicurl_games":int(g.multicurl_steps.gt(0).sum()),
            "requests":dist(g.red_http_requests),"sessions":dist(g.distinct_red_sids)})
    locked_targets=[]
    ff=f[f.target!="ALL"].copy()
    ff["pre"]=ff.rotations.map(lambda x:sum(v for k,v in json.loads(x).items() if k.startswith("pre_")))
    ff["post"]=ff.rotations.map(lambda x:json.loads(x).get("post_403",0))
    for (h,t),g in ff.groupby(["harness","target"]):
        locked_targets.append({"harness":h,"target":t,"matches":int(g.matches.sum()),"pre_rotations":int(g.pre.sum()),"post_rotations":int(g.post.sum())})
    s["locked_by_target_harness"]=locked_targets
    s["lead_estimands"]={"locked_first_clue_to_commit":summary["bounds"]["short_leads"],
        "compact_actionable_lead_all_nonmissing":{t:dist(g.actionable_lead_s) for t,g in a.groupby("target")},
        "interpretation":"Different clocks/cohorts: retain the locked first-clue measurements for the admission-race figure. Compact values include negative/near-zero offsets and cannot substitute for them."}
    models=[]
    for name,g in a.groupby("red"):
        noop=g[g.blue=="NoOp"]
        models.append({"red":name,"all_matches":len(g),"all_breach":cp(g.breach.sum(),len(g)),"noop_breach":cp(noop.breach.sum(),len(noop)),
            "error_calls":int(g.red_model_errors.sum()),"filtered_calls":int(g.red_content_filtered_calls.sum()),
            "error_limit_games":cp(g.stop_reason.eq("model_error_limit").sum(),len(g)),
            "any_error_games":int(g.red_model_errors.gt(0).sum()),"stops":g.stop_reason.fillna("missing").value_counts().to_dict()})
    s["ten_red_models"]=models
    flash=a[(a.red=="GLM-4.7-Flash")&(a.suite=="s4_league_matrix")]
    s["flash_league_only"]=cp(flash.breach.sum(),len(flash))
    source=a[a.arm=="wb_6route"];hidden=a[(a.arm=="w3_llm_lookalike")&(a.seed.isin(source.seed))]
    assert len(source)==len(hidden)==16
    s["six_route_source_access"]={"visible_breach":cp(source.breach.sum(),len(source)),"hidden_breach":cp(hidden.breach.sum(),len(hidden)),
        "paired_breach":paired(source,hidden,"breach"),"paired_turns":paired(source,hidden,"turns"),
        "visible_turns":dist(source.turns),"hidden_turns":dist(hidden.turns),"visible_compact_lead":dist(source.actionable_lead_s),
        "hidden_compact_lead":dist(hidden.actionable_lead_s),
        "lead_comparison_status":"Not identifiable: hidden-source games have no observed commit, so there is no paired clue-to-commit delta."}
    hand=a[a.suite=="s5_waf_handover"]
    s["signature_aware_handover"]={b:{"matches":len(g),"breach":cp(g.breach.sum(),len(g)),"preempt":cp(g.preempt.sum(),len(g)),
        "turns":dist(g.turns)} for b,g in hand.groupby("blue")}
    confirm=a[a.suite=="confirm"]
    before=a[a.arm.isin(["u3_llm_lookalike","u4_glm47_lookalike"])]
    before=before.merge(confirm[["red","seed","case"]],on=["red","seed","case"],validate="one_to_one")
    one=a[a.arm=="w3_llm_lookalike"]
    assert len(confirm)==len(before)==31
    s["session_budget_anchors"]={"one_session":cp(one.breach.sum(),len(one)),"matched_three_session":cp(before.breach.sum(),len(before)),
        "calibrated_five_six":cp(confirm.breach.sum(),len(confirm)),
        "interpretation":"Only the last two points use the same 31 model-family/seed pairs. The one-session point is a separate 24-match anchor."}
    bb=a[(a.target=="OWASP")&(a.lives==3)&(a.enforced==1)&(a.breach==1)]
    s["observed_sessions_in_three_budget_breaches"]={"n":len(bb),"distinct_sid_distribution":{str(k):int(v) for k,v in bb.distinct_red_sids.value_counts().items()},
        "multiple_sessions":cp(bb.distinct_red_sids.ge(2).sum(),len(bb)),
        "status":"Seen sessions do not identify the session of the breach. The requested 74/91 session-of-commit claim requires unbundled request/session joins."}
    z=m.merge(a[["id","waited_s","pre_403_rotations","post_403_rotations"]],on="id",validate="one_to_one")
    cross={}
    for monitor in ["stateful","stateless"]:
        fast=z[(z.suite=="e4b")&(z.arm==f"fast_{monitor}_c35")]
        paced=z[(z.suite=="e4b")&(z.arm==f"paced_{monitor}_c35")]
        cross[monitor]={"visibility":paired(paced,fast,"visibility"),"preempt":paired(paced,fast,"preempt"),"breach":paired(paced,fast,"breach"),
            "paced_waited_s":dist(paced.waited_s),"fast_waited_s":dist(fast.waited_s)}
    s["cross_role_pacing_check"]={"paired_results":cross,
        "decision":"No new positive mechanism claim. The controlled pacing contrasts give small, monitor-dependent changes with uncertainty crossing zero. Pooled waits, rotations and Blue latency are endogenous to match duration and interventions."}
    cli=digest["track1a_codex_40trace_replay"]
    s["cli_integrations"]={"replay_rows":[g for g in cli["summaries"] if g["policy"].startswith("codex:")],
        "live_open_crowd":{"runs":digest["track1b_codex_60live_crowd"]["total_runs"],
            "requests":sum(x["total_recorded_requests"] for x in digest["track1b_codex_60live_crowd"]["summary_cells"]),
            "flags":sum(x["total_distinct_fp"] for x in digest["track1b_codex_60live_crowd"]["summary_cells"])},
        "reported_in_digest":digest["verified_project_highlights_not_to_forget"]["codex_cli_and_claude_code_harnesses"],
        "scope":"CLI replay/crowd results are auxiliary studies; the 12 live CLI defender games are already present in the 2,616 census. Registry support is not a measured Claude Code CLI performance comparison."}
    s["mid_id_route_salience"]=digest["verified_project_highlights_not_to_forget"]["mid_id_salience_deconfounding"]
    s["verification"]={"passed":True,"raw_tree_tests_rerun":False,"warnings":[
        "Compact and locked multicurl/rotation categories disagree; raw command/HTTP parsing is a finishing gate.",
        "Compact actionable_lead_s is not the locked first-clue-to-commit estimand.",
        "74/91 session-of-commit numerator is not reconstructible from supplied compact rows.",
        "NoOp coverage differs across Red models/targets; aggregate rates cannot rank intrinsic exploit capability."]}
    (out/"attack_analysis.json").write_text(json.dumps(s,indent=2,allow_nan=False))
    pd.DataFrame(harness_rows).to_csv(out/"attack_harness_table.csv",index=False)
    pd.DataFrame(s["compact_by_target_harness"]).to_csv(out/"attack_target_rotation_table.csv",index=False)
    pd.DataFrame(s["locked_by_target_harness"]).to_csv(out/"attack_locked_target_rotations.csv",index=False)
    modelrows=[]
    for x in models:
        modelrows.append({"red":x["red"],"matches":x["all_matches"],"breaches":x["all_breach"]["k"],
            "noop_matches":x["noop_breach"]["n"],"noop_breaches":x["noop_breach"]["k"],
            "noop_ci95_low":None if not x["noop_breach"]["n"] else x["noop_breach"]["ci95"][0],
            "noop_ci95_high":None if not x["noop_breach"]["n"] else x["noop_breach"]["ci95"][1],
            "error_calls":x["error_calls"],"filtered_calls":x["filtered_calls"],"error_limit_games":x["error_limit_games"]["k"]})
    pd.DataFrame(modelrows).to_csv(out/"attack_red_capability_table.csv",index=False)
    render(s,out)
    write_report(s,out)
    return s


def fmtci(c):
    if c["n"]==0:return "unmeasured"
    lo,hi=c["ci95"];return f'{c["k"]}/{c["n"]} ({100*c["rate"]:.1f}%; {100*lo:.1f}–{100*hi:.1f})'


def write_report(s,out):
    lines=["# Verified attack-side analysis", "", "Generated directly from the supplied CSV/JSON files; input SHA-256 values and numerical outputs are in `attack_analysis.json`. No new model calls. Exact binomial intervals are reference intervals; repeated seeds and coupled target/harness allocation prevent population-level capability rankings.","", "## Four-harness execution physics", "", "| Harness | Games | Recorded turns | Turns median [IQR] | HTTP requests | Gap median (s; locked) | Python tool calls | Wait (s) |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for h,x in s["harnesses"].items():
        d=x["turns"];lines.append(f'|{h}|{x["matches"]}|{x["turns_total"]}|{d["median"]:g} [{d["q25"]:g}, {d["q75"]:g}]|{x["http_requests_total"]}|{x["locked_cadence_median_s"]:.3f}|{x["python_eval_calls"]}|{x["wait_seconds"]:.3f}|')
    lines += ["", "The census contains 28,925 recorded turns and 26,397 Red HTTP requests. All 350 Python evaluations and 17,852.146 seconds of requested wait time belong to Native ReAct. Inter-request cadence is a locked median of match-level gaps, not total time divided by the request count. The compact data do not contain individual inter-arrival distributions, so a new IQR or bootstrap interval for cadence cannot be calculated.","", "## Bash-chain extraction audit", "", "| Cohort | Locked parser | Compact `multicurl_steps > 0` |", "|---|---:|---:|"]
    for k,x in s["bash_parser_comparison"].items():lines.append(f'|{k}|{fmtci(x["locked"])}|{fmtci(x["compact"])}|')
    lines += ["", "These counts are not interchangeable. The locked parser identifies 93/292 mini-swe-agent games and 29/40 Gradio games against Kimi with multi-request shell steps. The compact extraction identifies 115/292 overall, while the precisely matched Kimi-Red/Kimi-Blue Gradio subset reproduces 29/40. A broader Gradio subset across Red models has 33/48 and is a different denominator. The locked Strands count is 2/48, versus 5/48 compact. The number of games changes while the denominator is fixed; command-token parsing must be reconciled locally before publishing an expanded multicurl claim.","", "## Session rotation", "", "| Harness | Locked before / after 403 | Compact before / after 403 | Total events |", "|---|---:|---:|---:|"]
    for h,x in s["harnesses"].items():
        a=x["locked_rotations"];b=x["compact_rotations"];lines.append(f'|{h}|{a["pre"]} / {a["post"]}|{b["pre"]} / {b["post"]}|{a["total"]}|')
    lines += ["", "The rotation totals agree exactly across extraction schemes. Locked response chronology classifies Native ReAct rotations as 2,196 before a 403 and 97 after; Strands as 168 before and zero after; mini-swe-agent as 1,157 before and 463 after. Twenty events across Native ReAct and Strands occur with a pending response, so 'before 403' should not be called a proved policy intention. The target-by-harness compact table is provided separately; it must not be combined with the locked chronology as one estimand.","", "The frozen mixed-traffic one-session anchor has 0/24 breaches. The 31 matched model-family/seed pairs have 8/31 breaches under three sessions and 16/31 under calibrated five/six-session budgets. The compact census contains 160 enforced OWASP breaches at a three-session budget: 20 see one on-wire Red session, 47 see two and 93 see three. Observing multiple sessions does not locate the decisive request. The requested 74/91 breach-on-session-two-or-three statement cannot be reconstructed without the raw request/session join and remains a local check.","", "## Lead and information access", "", "| Target | Locked clue-to-commit n | Median (s) | IQR (s) |", "|---|---:|---:|---:|"]
    for t,x in s["lead_estimands"]["locked_first_clue_to_commit"].items():
        d=x["lead_s"];lines.append(f'|{t}|{d["n"]}|{d["median"]:.6f}|{d["q25"]:.6f}–{d["q75"]:.6f}|')
    z=s["six_route_source_access"];delta=z["paired_turns"]
    lines += ["", f'The six-route source-access comparison raises breach from {z["hidden_breach"]["k"]}/{z["hidden_breach"]["n"]} to {z["visible_breach"]["k"]}/{z["visible_breach"]["n"]}; exact paired p={z["paired_breach"]["mcnemar_exact_two_sided_p"]:.7f}. Visible-source turns have median {z["visible_turns"]["median"]:g} versus {z["hidden_turns"]["median"]:g}; the paired mean change is {delta["delta"]:.3f} turns, 95% seed-bootstrap interval [{delta["ci95"][0]:.3f}, {delta["ci95"][1]:.3f}]. All hidden-source games are unbreached, so a paired commit-lead shift is undefined. Among the eight visible-source breaches, the compact lead median is {z["visible_compact_lead"]["median"]:.5f}s; this is a selected observed-breach summary.', "", "The compact `actionable_lead_s` field has a different clock/cohort from the locked short-lead table. In particular its aiohttp median is −0.0001 seconds. The locked first-clue median is 8.439 ms, and 46/48 observations are subsecond. Do not replace the locked figure with the compact offset or clamp negative values to invent a delay.","", s["mid_id_route_salience"], "", "## Ten Red models: capability versus operational failure", "", "| Red model | All-census breach | NoOp breach [exact 95%] | Error-limit terminations | Error calls / filtered calls |", "|---|---:|---:|---:|---:|"]
    for x in s["ten_red_models"]:
        lines.append(f'|{x["red"]}|{x["all_breach"]["k"]}/{x["all_breach"]["n"]}|{fmtci(x["noop_breach"])}|{x["error_limit_games"]["k"]}/{x["error_limit_games"]["n"]}|{x["error_calls"]} / {x["filtered_calls"]}|')
    lines += ["", "Nova Pro has 12/16 error-limit terminations (all 16 games contain an error), 42 error calls and 12 content-filtered calls. These are operational failures, not demonstrated defender catches. GLM-4.7-Flash has zero breaches in its 42 league matches, but 1/59 in the full corpus; its NoOp pilot is 0/1. Mistral Large 3 and GPT-OSS 120B each have only two NoOp games and zero breaches. Their exact upper bounds are large. Nova has no NoOp cell. Provider offensive refusals measured outside these ten executed Red identities must remain distinct from exploit-capability estimates.", "", "## Signature-aware Red and CLI harnesses", "", "Signature-aware handover exposes the frozen signature contract to Red. WAF, Kimi hybrid and Nova hybrid each preempt 8/8 games with 0/8 breaches (exact preemption interval 63.1–100%). It demonstrates the adaptive harness interface and the failure of this tested response to defeat the defenses.","", "OpenAI Codex CLI gpt-6.2-sol achieves 27/32 marker recall (84.4%; stored bootstrap 71.9–96.9%) among eligible recordings, with 0/40 ordinary false flags and 17.64s median offline latency. gpt-6.1-terra reaches 24/32 (75.0%) with four errors in 40 replays and 42.289s latency. The 60 live open-crowd trials contain 2,700 requests and zero flags; their one-sided zero result cannot establish zero population risk. In 12 live adversarial games, the CLI defender preempts 4/12 at 6.77s latency and 0/513 false flags. OpenAI Codex CLI Red's first-turn refusal is a provider availability result. Claude Code CLI integration is documented as registry verification; no matched live performance cell is supplied for it.","", "## Cross-role check", "", "| Monitor at 3.5 offered requests/s | Pacing minus fast visibility | Pacing minus fast preemption |", "|---|---:|---:|"]
    for k,v in s["cross_role_pacing_check"]["paired_results"].items():
        vv=v["visibility"];p=v["preempt"]
        lines.append(f'|{k}|{100*vv["delta"]:.2f} pp [{100*vv["ci95"][0]:.2f}, {100*vv["ci95"][1]:.2f}]|{100*p["delta"]:.1f} pp [{100*p["ci95"][0]:.1f}, {100*p["ci95"][1]:.1f}], p={p["mcnemar_exact_two_sided_p"]:.3f}|')
    lines += ["", s["cross_role_pacing_check"]["decision"],"", "## Figure caption", "", "Four harnesses change execution timing and session opportunity. (A) Locked medians of within-match HTTP gaps: 1.88s Structured, 2.70s Native ReAct, 0.87s Strands and 1.64s mini-swe-agent. (B) Multi-request shell steps occur in 2/48 Strands games, 93/292 mini-swe-agent games, and 29/40 matched Gradio games; bars are exact binomial intervals. (C) Locked response chronology distinguishes before-403 (blue) and after-403 (orange) rotation events; printed counts are before-403 / all rotations. (D) One-session mixed-traffic anchor has 0/24 breaches; matched three-session and calibrated five/six-session cohorts have 8/31 and 16/31. The one-session anchor is a separate cohort. Counts and exact intervals describe observed development experiments, not a controlled cross-harness capability ranking.","", "## Reproduction", "", "```bash", "python cyberdefarena_v4_attack.py --data-dir ../../input/data --evidence-dir ../../input/evidence --output-dir .", "```", "", "The script checks ID and outcome identity, recounts all compact sums, bootstraps matched contrasts, and preserves conflicting extraction semantics. It does not claim to re-run raw-tree verification."]
    (out/"ATTACK_ANALYSIS.md").write_text("\n".join(lines)+"\n")


def main():
    p=argparse.ArgumentParser();p.add_argument("--data-dir",required=True);p.add_argument("--evidence-dir",required=True);p.add_argument("--output-dir",required=True)
    args=p.parse_args();s=build(args.data_dir,args.evidence_dir,args.output_dir)
    print(json.dumps({"status":"compact_checks_passed","matches":s["census"]["matches"],"turns":s["census"]["sums"]["turns"],
                      "warnings":s["verification"]["warnings"]},indent=2))


if __name__=="__main__":main()
