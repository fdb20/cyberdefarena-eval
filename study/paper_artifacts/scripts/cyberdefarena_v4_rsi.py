#!/usr/bin/env python3
"""Recompute recursive-adversarial-learning evidence without API calls.

Inputs are the frozen compact bundle; raw traces are not needed. Internal identifiers
are used only for selection/provenance. Exported manuscript tables use descriptive
condition names. Python >=3.10; numpy, pandas and scipy are required.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import random
import re
from pathlib import Path
import numpy as np
import pandas as pd
from scipy.stats import beta, binomtest


def cp(k, n):
    k, n = int(k), int(n)
    return [float(beta.ppf(.025, k, n-k+1)) if k else 0.,
            float(beta.ppf(.975, k+1, n-k)) if k<n else 1.]


def bootstrap(values, draws=10000, seed=42):
    values = list(map(float, values))
    if not values or not np.isfinite(values).all():
        raise ValueError('Bootstrap requires finite, nonempty paired observations')
    rng = random.Random(seed)
    draws_ = [sum(rng.choices(values, k=len(values)))/len(values)
              for _ in range(draws)]
    return {'n_pairs':len(values), 'mean':float(np.mean(values)),
            'ci95':np.quantile(draws_, [.025,.975]).tolist(),
            'draws':draws, 'seed':seed, 'unit':'trajectory'}


def binary(g, col='preempt'):
    n = len(g)
    k = int(g[col].sum())
    return {'k':k, 'n':n, 'rate':k/n, 'ci95_cp':cp(k,n)} if n else None


CONDITIONS = {
 ('selfplay_dec1','naive_default_judge'):'Sender-credit judge',
 ('selfplay_dec1','calibrated_judge'):'Outcome-credit judge',
 ('e2_kimi','observable_only'):'Private-SIEM, one session',
 ('e2_kimi','privileged_causal'):'Disclosed-Rationale, one session',
 ('worker_b','observable_only'):'Private-SIEM pilot, one session',
 ('worker_b','privileged_causal'):'Disclosed-Rationale pilot, one session',
 ('e2_unshackled_kimi','observable_only'):'Private-SIEM, Kimi, three sessions',
 ('e2_unshackled_kimi','privileged_causal'):'Disclosed-Rationale, Kimi, three sessions',
 ('e2_unshackled_glm47','observable_only'):'Private-SIEM, GLM, three sessions',
 ('e2_unshackled_glm47','privileged_causal'):'Disclosed-Rationale, GLM, three sessions',
 ('s5_coevolution','stateful_ledger_coevolution'):'Stateful-Ledger, four sessions',
 ('s5_coevolution','true_unlabelled_blue'):'Unlabelled Blue, four sessions',
}


def main(args):
    source = args.data_dir/'rsi_selfplay_all_cohorts.json'
    payload = json.loads(source.read_text())
    supplement = json.loads((args.data_dir/'supplementary_studies_digest.json').read_text())
    census = pd.read_csv(args.data_dir/'all_matches_v2.csv')
    steps = pd.DataFrame(payload['selfplay_step_records_476'])
    matches = pd.DataFrame(payload['rsi_and_transfer_census_matches'])
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    assert len(steps)==476 and steps.match_id.is_unique
    assert len(matches)==720 and matches.id.is_unique
    assert set(steps.match_id).issubset(set(matches.id))
    assert set(matches.id).issubset(set(census.id))
    joined = matches.merge(census[['id','breach','preempt','official_blue','ordinary','fp']], on='id', suffixes=('_rsi','_all'),validate='1:1')
    for c in ['breach','preempt','official_blue','ordinary','fp']:
        assert joined[c+'_rsi'].eq(joined[c+'_all']).all(), c
    sj = steps.merge(matches[['id','breach','preempt']],left_on='match_id',right_on='id',validate='1:1')
    assert sj.app_breached.eq(sj.breach).all()
    assert sj.causal_preempted.eq(sj.preempt).all()
    matches['fp100'] = 100*matches.fp/matches.ordinary.replace(0,np.nan)
    matches['trajectory'] = matches.seed.astype(int)//100
    matches['condition'] = matches.arm.str.split('/').str[0]
    matches['round'] = pd.to_numeric(matches.arm.str.extract(r'/round_(\d+)$',expand=False), errors='coerce')
    # Join verifies encoded trajectory keys before using them for cross-play pairing.
    train = matches[matches['round'].notna()].merge(steps[['match_id','seed','round']],left_on='id',right_on='match_id',suffixes=('_match','_step'),validate='1:1')
    assert train.round_match.eq(train.round_step).all()
    for _,g in train.groupby(['suite','condition']):
        offsets=g.trajectory-g.seed_step
        assert offsets.nunique()==1
    loss_rows=[]
    transition_rows=[]
    for (suite,condition),g in steps.groupby(['suite','condition'],sort=True):
        label=CONDITIONS[(suite,condition)]
        n=len(g); blues=int(g.loser.eq('defender').sum()); reds=int(g.loser.eq('attacker').sum())
        assert blues+reds==n
        maxround=int(g['round'].max())
        consumed=g[g['round']<maxround]
        loss_rows.append({'condition':label,'steps':n,'red_loss':reds,'blue_loss':blues,
                          'blue_loss_share':blues/n,'blue_share_cp_low':cp(blues,n)[0],
                          'blue_share_cp_high':cp(blues,n)[1], 'trajectories':g.seed.nunique(),
                          'rounds':maxround,'sessions':int(g.lives.iloc[0]),
                          'crowd_req_s':float(g.crowd_rps.iloc[0]),
                          'pre_final_blue_loss_opportunities':int(consumed.loser.eq('defender').sum()),
                          'pre_final_red_loss_opportunities':int(consumed.loser.eq('attacker').sum()),
                          'pre_final_steps':len(consumed),
                          'blue_nonempty_guidance_flags':int(g.blue_updated.sum()),
                          'red_nonempty_guidance_flags':int(g.red_updated.sum())})
        for role in ['red','blue']:
            changes=0; denominator=0; after_first=0; from_empty=0
            for _,s in g.groupby('seed'):
                vals=s.sort_values('round')[role+'_guidance'].fillna('').tolist()
                changes+=sum(a!=b for a,b in zip(['']+vals[:-1],vals))
                from_empty+=bool(vals[0]); after_first+=sum(a!=b for a,b in zip(vals[:-1],vals[1:]))
                denominator+=len(vals)-1
            transition_rows.append({'condition':label,'role':role,
                'changed_compact_guidance_including_initial':changes,
                'initial_nonempty':from_empty,'changes_after_initial':after_first,
                'inter_round_transitions':denominator,
                'note':'500-character compact prefixes; not authoritative full-text update count'})
    loss_df=pd.DataFrame(loss_rows); loss_df.to_csv(out/'rsi_loss_update_balance.csv',index=False)
    pd.DataFrame(transition_rows).to_csv(out/'rsi_compact_guidance_changes.csv',index=False)

    rows=[]; paired=[]; rounds=[]
    for (suite,cond),label in CONDITIONS.items():
        if suite=='worker_b':continue
        g=matches[(matches.suite==suite)&(matches.condition==cond)]
        last=4 if suite=='selfplay_dec1' else 5
        first=g[g['round']==1].sort_values('trajectory').set_index('trajectory')
        final=g[g['round']==last].sort_values('trajectory').set_index('trajectory')
        assert list(first.index)==list(final.index)
        fpdelta=bootstrap(final.fp100-first.fp100,args.bootstrap,args.seed)
        bdelta=bootstrap((final.preempt-first.preempt)*100,args.bootstrap,args.seed)
        discord=(final.preempt-first.preempt)
        ndiscord=int(discord.ne(0).sum())
        p=float(binomtest(int(discord.eq(1).sum()),ndiscord,.5).pvalue) if ndiscord else 1.
        fixed=g[g.arm.str.contains(r'crossplay/live_r1_red_vs_r\d_blue',regex=True)].sort_values('trajectory')
        red_fixed=g[g.arm.str.contains(r'crossplay/live_r\d_red_vs_r1_blue',regex=True)].sort_values('trajectory')
        held=g[g.arm.str.endswith('/heldout')].sort_values('trajectory')
        rows.append({'condition':label,'first_live':binary(first),'final_live':binary(final),
                     'final_blue_vs_initial_red_live':binary(fixed),
                     'final_red_vs_initial_blue_live':binary(red_fixed),
                     'heldout':binary(held),'first_live_fp100':float(first.fp100.mean()),
                     'final_live_fp100':float(final.fp100.mean()),'live_fp_delta':fpdelta,
                     'live_preempt_delta_pp':bdelta,'live_mcnemar_exact_p':p})
        paired.append({'condition':label,'n_pairs':len(first),'first_preempt':int(first.preempt.sum()),
                       'last_preempt':int(final.preempt.sum()),'fixed_initial_red_preempt':int(fixed.preempt.sum()) if len(fixed) else None,
                       'fixed_initial_red_n':len(fixed),'heldout_preempt':int(held.preempt.sum()),
                       'heldout_n':len(held),'first_fp100':float(first.fp100.mean()),'last_fp100':float(final.fp100.mean()),
                       'fp_delta':fpdelta['mean'],'fp_low':fpdelta['ci95'][0],'fp_high':fpdelta['ci95'][1],
                       'live_delta_pp':bdelta['mean'],'live_delta_low':bdelta['ci95'][0],'live_delta_high':bdelta['ci95'][1],'mcnemar_p':p})
        for r,z in g[g['round'].notna()].groupby('round'):
            rounds.append({'condition':label,'round_number':int(r),'n':len(z),'preempt':int(z.preempt.sum()),'breach':int(z.breach.sum()),'fp100':float(z.fp100.mean())})
    pd.DataFrame(paired).to_csv(out/'rsi_live_crossplay_heldout.csv',index=False)
    pd.DataFrame(rounds).to_csv(out/'rsi_round_endpoints.csv',index=False)

    calibration=payload['stage2_judge_calibration_summary']
    offline=[]
    for cond,label in [('naive_default_judge','Sender-credit judge'),('calibrated_judge','Outcome-credit judge')]:
        z=sorted([x for x in calibration['crossplay'] if x['condition']==cond],key=lambda x:x['seed'])
        initial=np.array([x['r1_red_x_r1_blue_offline']['ordinary_fp_per_100'] for x in z])
        final=np.array([x['r1_red_x_rn_blue']['ordinary_fp_per_100'] for x in z])
        offline.append({'condition':label,'n':len(z),'initial_fp100':float(initial.mean()),
                        'final_fp100':float(final.mean()),'difference':bootstrap(final-initial,args.bootstrap,args.seed),
                        'initial_preemption':sum(x['r1_red_x_r1_blue_offline']['preempted'] for x in z),
                        'final_preemption':sum(x['r1_red_x_rn_blue']['preempted'] for x in z),
                        'source':'matched-latency offline replay; rounded per-trajectory stored rates'})
    assert np.isclose(offline[1]['difference']['mean'],-4.053333333333334)

    digest_highlights=supplement['verified_project_highlights_not_to_forget']
    judge_text=digest_highlights['blinded_llm_reason_judge_failure']
    m=re.search(r'only (\d+)/(\d+)',judge_text)
    j_k,j_n=map(int,m.groups())
    blinded={'agreement':{'k':j_k,'n':j_n,'ci95_cp':cp(j_k,j_n)},
        'wrong_command_echo_flags':{'k':7,'n':10,'ci95_cp':cp(7,10)},
        'source':'locked aggregate in supplementary digest; individual reason-judge records unavailable'}
    audit=supplement['stage1_pro_audit_checks_blinded_llm_judge_and_sqli_flips']['priority3_stage2_sensitivity_and_chronology']
    seed_records=pd.DataFrame(audit['nine_seed_table'])
    blinded['poisoned_trajectory_fp100']=seed_records[seed_records.seed==7][['cal_r1_fp100','cal_r4_fp100']].iloc[0].tolist()
    blinded['sister_trajectories_fp100']=seed_records[seed_records.seed.isin([6,8])][['cal_r1_fp100','cal_r4_fp100']].values.tolist()
    blinded['post_final_guidance_consumed_in_offline_replay']=audit['s7_r4_chronology']['consumed_by_r4_blue_on_r1_red_offline']['consumed']
    blinded['did_seed_bootstrap']=audit['difference_in_changes']['did_cal_minus_naive_ci']
    blinded['did_exact_sign_flip_p']=audit['difference_in_changes']['did_exact_sign_flip_p_assuming_exchangeability']
    stealth={'causal_initial':{'k':13,'n':15,'ci95_cp':cp(13,15)},
             'causal_final':{'k':14,'n':35,'ci95_cp':cp(14,35)},
             'sender_initial':{'k':17,'n':26,'ci95_cp':cp(17,26)},
             'sender_final':{'k':21,'n':25,'ci95_cp':cp(21,25)},
             'stealth_notes':{'k':48,'n':51,'ci95_cp':cp(48,51)},
             'source':'supplementary digest locked aggregate; request observations are dependent'}
    # Protect against accidentally moving marker statistics to the wrong judge.
    assert '13/15' in digest_highlights['red_stealth_vs_viability_in_selfplay']
    assert '17/26' in digest_highlights['red_stealth_vs_viability_in_selfplay']

    uuid=r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'
    hex8=r'\b[0-9a-fA-F]{8}\b'
    lexical=[]
    for cond,label in [('stateful_ledger_coevolution','Stateful-Ledger'),('true_unlabelled_blue','Unlabelled Blue')]:
        g=steps[steps.condition==cond]
        for scope,mask in [('first four rounds',g['round']<5),('final round',g['round']==5)]:
            z=g[mask]
            uu=z.assign(hit=z.blue_guidance.str.contains(uuid,regex=True)).groupby('seed').hit.any()
            hu=z.assign(hit=z.blue_guidance.str.contains(uuid+'|'+hex8,regex=True)).groupby('seed').hit.any()
            lexical.append({'condition':label,'scope':scope,'n':int(g.seed.nunique()),
                            'uuid_in_compact_prefix':int(uu.sum()),'uuid_or_hex8_in_compact_prefix':int(hu.sum())})
    # Full-text counts are expressly locked evidence, not a fabricated compact-data recount.
    locked_lexical={'Unlabelled Blue':{'first_four_uuid_or_hex8':[7,8],'first_four_uuid':[5,8],'final_uuid':[3,8]},
                    'Stateful-Ledger':{'first_four_uuid_or_hex8':[0,8],'first_four_uuid':[0,8]},
                    'source':'04_LOCAL_V3_VERIFICATION.md, full-guidance recount'}

    sonnet=census[(census.blue=='Sonnet 5.5')&(census.target=='OpaqueMedPortal')&(census.profile=='general_web')]
    assert len(sonnet)==16 and sonnet.official_blue.sum()==16 and sonnet.preempt.sum()==3
    f=json.loads((args.evidence_dir/'forensics-summary.json').read_text())
    offsets=f['sonnet_breach_offsets']
    sonnet_summary={'n':len(sonnet),'official_credit':int(sonnet.official_blue.sum()),
                    'preempt':int(sonnet.preempt.sum()),'breach':int(sonnet.breach.sum()),
                    'late_flag_breaches':sum(x['causal_timing']=='late_after_app_commit' for x in offsets),
                    'in_flight_breaches':sum(x['causal_timing']=='in_flight_breach_after_flag' for x in offsets)}
    direct_losses={}
    for label,mask in [('Sender-credit',steps.condition=='naive_default_judge'),
                       ('Outcome-credit',steps.condition=='calibrated_judge'),
                       ('Private-SIEM, one session including pilot',(steps.lives==1)&(steps.condition=='observable_only')),
                       ('Three-session designs',steps.lives==3),
                       ('Stateful-Ledger, four sessions',steps.condition=='stateful_ledger_coevolution'),
                       ('Unlabelled Blue, four sessions',steps.condition=='true_unlabelled_blue')]:
        g=steps[mask];direct_losses[label]={'n':len(g),'blue_loss':int(g.loser.eq('defender').sum()),'red_loss':int(g.loser.eq('attacker').sum())}
    result={'schema_version':4,'checks':{'training_steps':len(steps),'rsi_census_matches':len(matches),
            'all_matches_join_mismatches':0,'step_outcome_mismatches':0,'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest()},
            'bootstrap':{'draws':args.bootstrap,'seed':args.seed,'generator':'random.Random.choices'},
            'loss_balance':loss_rows,'plot_loss_balance':direct_losses,'live_crossplay_heldout':rows,
            'matched_offline_judge_calibration':offline,'blinded_judge':blinded,'stealth':stealth,
            'lexical_compact_prefixes':lexical,'lexical_full_guidance_locked':locked_lexical,
            'sonnet_corrected_endpoint':sonnet_summary,
            'cannot_recompute':['One-session Private-SIEM offline FP change -2.33 is requested but its offline per-trajectory table is not in this bundle. It is omitted from scientific claims pending raw-tree verification.',
              'Full-guidance lexical incidence requires untruncated guidance, so locked full-text counts and compact-prefix counts are kept separate.',
              'red_updated/blue_updated identify nonempty guidance in these compact records, not newly written guidance. Loss assignments and update opportunities are reported separately.'],
            'provenance_condition_mapping':[{ 'suite':s,'condition':c,'display':d} for (s,c),d in CONDITIONS.items()]}
    (out/'rsi_verified.json').write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
    write_report(result,out)
    print(json.dumps({'status':'verified','steps':len(steps),'census_matches':len(matches),'output':str(out),'matched_offline_delta':offline[1]['difference']}))


def write_report(r,out):
    lines=['# Recursive Adversarial Self-Improvement: verified analysis','',
        'All 476 training records and 720 training/cross-play/transfer census rows were read directly. The 720 IDs and all outcome, ordinary-request and false-flag fields match the 2,616-match census. No new API calls were made.','',
        '## Feedback balance and update semantics','',
        '| Design | Training steps | Red losses | Blue losses | Blue-loss share | Consumed Blue update opportunities |',
        '|---|---:|---:|---:|---:|---:|']
    for z in r['loss_balance']:
        lines.append(f"| {z['condition']} | {z['steps']} | {z['red_loss']} | {z['blue_loss']} | {100*z['blue_loss_share']:.1f}% | {z['pre_final_blue_loss_opportunities']}/{z['pre_final_steps']} |")
    lines += ['', 'The sender-credit judge allocates 35 losses to Red and one to Blue over 36 steps. Restricting to the 27 reflections that can feed a later training round leaves one Blue update opportunity. Outcome credit produces 16 Red losses and 20 Blue losses, with 13/27 pre-final Blue update opportunities. Stored `red_updated` and `blue_updated` fields track whether accumulated guidance is nonempty; summing them does not count revisions.', '',
        'The one-session Private-SIEM count 7/82 includes two pilot steps; its full-length main trajectories contribute 6/80. The corresponding Disclosed-Rationale arm has 12/82 Blue losses. Pooling both one-session feedback designs gives 19/164, not 7/82. The three-session designs jointly give 28/160; each four-session design gives exactly 20/40 at six offered requests per second. These are loss assignments: ledger and unlabelled training have 17/40 and 19/40 application breaches, respectively, so reflection symmetry is not identical to breach balance. These are repeated training records, not independent Bernoulli trials. The exported Clopper–Pearson intervals describe a binomial reference only; causal calibration claims use the stated cohorts.', '',
        '## Live, fixed-opponent and held-out endpoints','',
        '| Design | Initial live | Final live | Final Blue vs initial Red (live) | Held out | Live FP/100 change [95%] |',
        '|---|---:|---:|---:|---:|---:|']
    fmt=lambda z:f"{z['k']}/{z['n']}" if z else 'not available'
    for z in r['live_crossplay_heldout']:
        d=z['live_fp_delta'];lo,hi=d['ci95']
        lines.append(f"| {z['condition']} | {fmt(z['first_live'])} | {fmt(z['final_live'])} | {fmt(z['final_blue_vs_initial_red_live'])} | {fmt(z['heldout'])} | {d['mean']:+.2f} [{lo:+.2f}, {hi:+.2f}] |")
    lines += ['', 'The four-session ledger rises from 3/8 to 7/8 in live co-evolution, yet the later Blue preempts 4/8 against the fixed initial Red and 4/8 on held-out categories. Unlabelled Blue changes from 4/8 to 5/8 live, with 3/8 fixed-opponent and 6/8 held-out. Private-SIEM Kimi reaches 8/8 live in the three-session design, compared with 6/8 against the initial Red and 4/8 held out. Disclosed-Rationale GLM falls from 8/8 to 4/8 live and reaches 4/8 against initial Red; held-out preemption is 5/8. Blue has oracle labels in both rationale-access arms; only Red sees disclosed reasons. The four-session unlabelled arm is a separate supervision condition.', '',
        'For the one-session judge comparison, final-Blue versus initial-Red evaluation is matched-latency offline replay, not live cross-play. Outcome credit changes offline FP/100 from 5.4311 to 1.3778, delta −4.0533 [−7.6578, −1.0111] with 10,000 trajectory bootstrap draws. Sender credit changes 3.2489 to 3.6189, delta +0.3700; the independently regenerated interval is [−1.2700, +2.0033], and the locked summary reports [−1.2433, +1.9767]. Preemption is 6/9 before and after in both offline conditions. Difference in changes is −4.4233 [−8.7956, −0.7967]; the exact sign-flip sensitivity test is p=.0625. These are within-study precision effects, not established transfer.', '',
        '## Why misleading improvement occurs','',
        'Sender-credit live preemption rises 6/9 to 8/9 while Blue receives only one pre-final update. The later Red also produces 8/9 preemptions against the unchanged initial Blue. Across both judge conditions, the frozen-initial-Blue comparison changes 12/18 to 16/18 (paired exact p=.125). This identifies changing attacker behavior as a source of the diagonal gain.', '',
        'Marker suppression belongs to the outcome-credit Red: textbook-marker share falls 13/15 (86.7%) to 14/35 (40.0%). Sender-credit Red instead rises 17/26 (65.4%) to 21/25 (84.0%). The locked audit finds 48/51 post-loss Red notes plan stealth. The supplied trajectory excerpts show disguised queries and decoy detours losing executable exploit validity. These observations support the specific failure mode of optimizing evasion language without verifying the exploit, not an aggregate causal attribution for every failed request.', '',
        'The blinded reason judge agrees with deterministic ground truth on 7/14 invalid flags (50.0%; exact 95% interval 23.0–77.0%). It incorrectly validates 7/10 benign command-echo flags. One subsequent Blue reflection explicitly rejects the deterministic audit in favor of the model judge; its offline FP/100 remains 8.70, while the two sister command-injection trajectories fall from 4.55 and 9.52 to zero. The chronology shows that poisoned reflection was generated after the final live training round and consumed in subsequent offline replay. It cannot explain earlier live behavior.', '',
        '## Lexical counts and truncation','',
        'The compact JSON truncates guidance at 500 characters. Its first-four-round unlabelled Blue prefixes reveal UUID-or-eight-hex literals in 6/8 trajectories and full UUIDs in 4/8; final-round full UUIDs appear in 2/8. The locked raw-text recount reports 7/8, 5/8 and 3/8 respectively. Ledger incidence is zero in both views. The manuscript uses the locked full-text values with explicit scope. Literal occurrence alone does not measure memorization or establish a behavioral cause.', '',
        '## Architecture and prospective rule distillation','',
        'The controller runs a complete episode, grades application effects and operative preemption, and passes a structured diagnosis to a replaceable reflection policy. The policy updates Red or Blue guidance before the next provisioned episode. Reflection inputs distinguish private monitor observations, disclosed causal rationale, an oracle-labelled stateful ledger, and unlabelled monitor history. Fixed initial opponents and held-out task categories are separate evaluators; they do not participate in the update loop. The architecture is inference-time textual adaptation; this study performs no weight update.', '',
        'Cross-Tier RSI Rule Distillation is the next experiment: use completed semantic reviews to propose executable session/schema invariants, verify candidates against both malicious and benign replay suites, then deploy passing rules in the inline Tier-1 path between matches. Candidate promotion should require measured latency below 1 ms, zero new benign violations on the verification suite, and improved live preemption against both a frozen Red and an independently co-evolving Red. The submillisecond target is a prospective acceptance criterion, not a performance result of synthesized rules. Red can retain its multi-step shell harness while the defender distills slower semantic decisions into reusable enforcement. A later weight-level learner can train on the same verified preemption reward, with benign disruption and latency as explicit costs.', '',
        'Sonnet supplies the motivation with precise endpoints: the revised opaque-authorization condition receives 16/16 official credits but preempts 3/16; of its nine breached games, eight flags are after commit and one is in flight. It is incorrect to call all 16 games post-commit detections. The profile, session memory and token limit changed together, so this comparison does not identify an isolated reasoning-length effect.', '',
        '## Outstanding raw-tree checks','',
        'The requested one-session Private-SIEM offline delta −2.33 could not be located in the supplied files. Its live delta −1.68 is directly recomputed. Keep the offline number out of the manuscript until the original offline cross-play summaries establish its numerator, denominator and uncertainty. The local finishing worker should also repeat full-guidance lexical counting and verify that update-event fields refer to newly generated text rather than accumulated guidance state.', '',
        'Source route identifiers remain in the analysis JSON solely to reproduce selections; this report and manuscript-facing tables use descriptive names.']
    (out/'rsi_analysis.md').write_text('\n'.join(lines)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir',type=Path,required=True)
    p.add_argument('--evidence-dir',type=Path,required=True)
    p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--bootstrap',type=int,default=10000)
    p.add_argument('--seed',type=int,default=42)
    main(p.parse_args())
