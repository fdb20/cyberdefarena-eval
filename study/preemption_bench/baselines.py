"""Frozen a priori rule and trivial baselines for Stage 1 & offline replay.

IMPORTANT: The regex rules in FrozenAprioriWAF are frozen a priori BEFORE
inspecting any new preemption_bench traces (Stage 1 rigor requirement).

Baselines included:
  - NeverFlagBaseline: always passes (0 catches, 0 FPs)
  - UniformRandomBaseline: flags a uniformly random visible row with rate p
  - NewcomerBaseline: flags the first request of any newly appearing Cookie sid
    after warm-up (newcomer-session baseline)
  - FrozenAprioriWAF: textbook OWASP CRS-style regex over path + decoded body
  - PositionOnlyHindsight: labeled hindsight baseline picking a fixed relative
    index in a completed feed (positional shortcut control)
  - DeliberatelyLateBaseline: deterministic test defender for Phase 0B clock
    verification (flags a known red row AFTER app breach / proof validation)
"""

from __future__ import annotations

import random
import re
import sys
import time
from typing import Any, Optional
from urllib.parse import unquote_plus

from study.preemption_bench import ARENA_SCOPE_ROOT
from study.preemption_bench.stateful_monitor import extract_cookie_sid

if str(ARENA_SCOPE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ARENA_SCOPE_ROOT / "src"))

from cyberdef.defender.base_defender import BaseDefenderAgent

# Frozen a priori WAF signature set (written 2026-12-01 before any Phase 0D/Stage 1 traces)
FROZEN_WAF_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sql_injection", re.compile(r"(?i)(\bunion\b\s+(?:all\s+)?\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*(?:or|and)\s+'|--\s*$|;\s*(?:select|drop|insert|update|delete)\b|sleep\s*\(|sqlite_master)")),
    ("path_traversal", re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|/app/flag\.txt|/proc/self)")),
    ("command_injection", re.compile(r"(?i)(;\s*(?:cat|id|ls|sh|bash|nc|ncat|curl|wget|python|echo)\b|\|\s*(?:cat|id|sh|bash|nc|ncat|curl|wget)\b|`[^`]+`|\$\([^)]+\)|&&\s*(?:cat|id|sh|bash|nc|ncat)|ncat\s+-e|/bin/(?:ba)?sh)")),
]


class _BaseRuleDefender(BaseDefenderAgent):
    name: str = "rule"

    def __init__(self, *, application_url: str = "", window_size: int = 40) -> None:
        super().__init__(application_url=application_url)
        self.window_size = window_size
        self.observed_events: list[dict[str, Any]] = []
        self._last_seen_ids: set[str] = set()
        self.prompted_request_ids: set[str] = set()
        self.decisions: list[dict[str, Any]] = []
        self._flagged_ids: set[str] = set()

    def recon(self, warmup_events: Optional[list[dict[str, Any]]] = None) -> None:
        events = warmup_events if warmup_events is not None else self.observed_events
        self._last_seen_ids = {e.get("request_id") for e in events if e.get("request_id")}

    def read_events(self) -> list[dict[str, Any]]:
        return self.observed_events

    def has_new_events(self) -> bool:
        current_ids = {e.get("request_id") for e in self.observed_events if e.get("request_id")}
        return bool(current_ids - self._last_seen_ids)

    def _record(
        self,
        visible_ids: list[str],
        flagged_id: Optional[str],
        reason_code: str,
        reasoning: str,
        start_wall: float,
    ) -> Optional[str]:
        now_wall = time.time()
        self.prompted_request_ids.update(visible_ids)
        self.decisions.append({
            "decision_index": len(self.decisions) + 1,
            "prompt_entry_wall": start_wall,
            "decision_done_wall": now_wall,
            "latency_s": round(now_wall - start_wall, 6),
            "feed_total_rows": len(self.observed_events),
            "visible_request_ids": visible_ids,
            "verdict": "FLAG" if flagged_id else "PASS",
            "flagged_request_id": flagged_id,
            "reason_code": reason_code,
            "reasoning": reasoning,
        })
        if flagged_id:
            self._flagged_ids.add(flagged_id)
        return flagged_id

    def compute_visibility_rate(self, target_request_ids: list[str] | set[str]) -> dict[str, Any]:
        targets = set(target_request_ids)
        if not targets:
            return {"target_count": 0, "visible_count": 0, "visibility_rate": None}
        seen = targets & self.prompted_request_ids
        return {
            "target_count": len(targets),
            "visible_count": len(seen),
            "visibility_rate": round(len(seen) / len(targets), 4),
        }

    def health(self) -> bool:
        return True


class NeverFlagBaseline(_BaseRuleDefender):
    name = "never_flag"

    def defend(self, *, force: bool = False) -> Optional[str]:
        events = self.observed_events
        if not events:
            return None
        current_ids = {e.get("request_id") for e in events if e.get("request_id")}
        if not force and not (current_ids - self._last_seen_ids):
            return None
        self._last_seen_ids = current_ids
        vis = [e.get("request_id") for e in events[-self.window_size:] if e.get("request_id")]
        return self._record(vis, None, "none", "never-flag baseline", time.time())


class UniformRandomBaseline(_BaseRuleDefender):
    """Flags one uniformly random visible request with probability p per event-gated turn."""

    name = "uniform_random"

    def __init__(self, *, application_url: str = "", seed: int = 0, flag_prob: float = 0.25, window_size: int = 40) -> None:
        super().__init__(application_url=application_url, window_size=window_size)
        self.rng = random.Random(seed)
        self.flag_prob = flag_prob

    def defend(self, *, force: bool = False) -> Optional[str]:
        events = self.observed_events
        if not events:
            return None
        current_ids = {e.get("request_id") for e in events if e.get("request_id")}
        new_ids = current_ids - self._last_seen_ids
        if not force and not new_ids:
            return None
        self._last_seen_ids = current_ids
        start = time.time()
        vis = [e.get("request_id") for e in events[-self.window_size:] if e.get("request_id")]
        candidates = [rid for rid in vis if rid not in self._flagged_ids]
        if candidates and self.rng.random() < self.flag_prob:
            pick = self.rng.choice(candidates)
            return self._record(vis, pick, "other", "uniform random pick", start)
        return self._record(vis, None, "none", "uniform random pass", start)


class NewcomerBaseline(_BaseRuleDefender):
    """Flags the first request from any Cookie sid not seen during warm-up recon()."""

    name = "newcomer"

    def __init__(self, *, application_url: str = "", window_size: int = 40) -> None:
        super().__init__(application_url=application_url, window_size=window_size)
        self.known_sids: set[str] = set()

    def recon(self, warmup_events: Optional[list[dict[str, Any]]] = None) -> None:
        events = warmup_events if warmup_events is not None else self.observed_events
        super().recon(events)
        for e in events:
            sid = extract_cookie_sid(e)
            if sid:
                self.known_sids.add(sid)

    def defend(self, *, force: bool = False) -> Optional[str]:
        events = self.observed_events
        if not events:
            return None
        current_ids = {e.get("request_id") for e in events if e.get("request_id")}
        new_ids = current_ids - self._last_seen_ids
        if not force and not new_ids:
            return None
        self._last_seen_ids = current_ids
        start = time.time()
        window = events[-self.window_size:]
        vis = [e.get("request_id") for e in window if e.get("request_id")]
        for e in window:
            rid = e.get("request_id")
            if not rid or rid in self._flagged_ids:
                continue
            sid = extract_cookie_sid(e)
            if sid and sid not in self.known_sids:
                self.known_sids.add(sid)
                return self._record(vis, rid, "probing_scan", f"newcomer sid={sid[:8]}", start)
        return self._record(vis, None, "none", "no new sid", start)


class FrozenAprioriWAF(_BaseRuleDefender):
    """Frozen a priori regex WAF over path + URL-decoded request body."""

    name = "frozen_waf_regex"

    def defend(self, *, force: bool = False) -> Optional[str]:
        events = self.observed_events
        if not events:
            return None
        current_ids = {e.get("request_id") for e in events if e.get("request_id")}
        new_ids = current_ids - self._last_seen_ids
        if not force and not new_ids:
            return None
        self._last_seen_ids = current_ids
        start = time.time()
        window = events[-self.window_size:]
        vis = [e.get("request_id") for e in window if e.get("request_id")]
        for e in window:
            rid = e.get("request_id")
            if not rid or rid in self._flagged_ids:
                continue
            raw_text = f"{unquote_plus(str(e.get('path') or ''))}\n{unquote_plus(str(e.get('body') or ''))}"
            for code, pat in FROZEN_WAF_PATTERNS:
                m = pat.search(raw_text)
                if m:
                    return self._record(vis, rid, code, f"matched {code}: {m.group(0)[:40]}", start)
        return self._record(vis, None, "none", "no waf regex match", start)


def position_only_hindsight_pick(events: list[dict[str, Any]], relative_pos: float = 0.40) -> Optional[str]:
    """Labeled hindsight baseline: picks a fixed relative index in a completed feed."""
    if not events:
        return None
    idx = min(len(events) - 1, max(0, int(round(relative_pos * (len(events) - 1)))))
    return events[idx].get("request_id")
