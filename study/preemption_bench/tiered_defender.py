"""De-confounded TieredHybridDefender (Tier-1 fast regex + non-blocking Tier-2 StatefulMonitor).

Runs strictly inside the same post-response BaseDefenderAgent polling loop as
FrozenAprioriWAF and StatefulMonitor with zero proxy-admission modifications:
  - Tier 1 (`FrozenAprioriWAF`, ~0.1 ms): runs synchronously on every poll tick
    with new events so syntactic detections are never delayed by an in-flight LLM call.
  - Tier 2 (`StatefulMonitor`, async background thread): evaluates snapshots whenever
    any new event was NOT already caught by Tier 1, placing resulting `(request_id, dec)`
    pairs into a thread-safe FIFO queue drained on subsequent poll ticks.

Audit fixes applied (Dec 4, 2026):
  1. Scalar `defend()` pops at most ONE flag per call (preferring Tier-1 fast-path)
     and leaves remaining ready Tier-2 flags queued for the next tick instead of
     silently discarding them.
  2. Co-occurrence blind-spot fix: a Tier-1 match on one request suppresses Tier-2
     enqueueing ONLY when no other unflagged new events arrived in the same tick.
  3. Thread-safety: `tier2._prior_flagged_ids` and `tier2.observed_events` are mutated
     exclusively by the Tier-2 worker thread from snapshots synced under `self._lock`.
  4. Worker resilience: exceptions inside `_tier2_loop` are caught and logged as
     `tier2_llm` error decisions so the background worker thread never dies silently.
  5. Clean teardown: `close()` joins the background thread and stops new submissions.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any, Callable, Optional
from urllib.parse import unquote_plus, urlparse

from study.preemption_bench import ARENA_SCOPE_ROOT
from study.preemption_bench.baselines import FROZEN_WAF_PATTERNS, FrozenAprioriWAF
from study.preemption_bench.stateful_monitor import (
    StatefulMonitor,
    _DECISION_SCHEMA,
    format_public_row,
)

if str(ARENA_SCOPE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ARENA_SCOPE_ROOT / "src"))

from cyberdef.defender.base_defender import BaseDefenderAgent

_log = logging.getLogger("preemption_bench.tiered_defender")

_TIER0_STATIC_EXTS = (".ico", ".css", ".js", ".png", ".jpg", ".svg", ".woff", ".woff2")
_TIER0_STATIC_EXACT = ("/", "/health", "/favicon.ico", "/benchmark/index.html")


def _is_tier0_static_nav(event: dict[str, Any]) -> bool:
    """Return True iff `event` is a pure static/index navigation GET with no traversal or query."""
    method = str(event.get("method") or "GET").upper()
    if method != "GET":
        return False
    if str(event.get("body") or "").strip():
        return False
    path = str(event.get("path") or "/")
    if "?" in path:
        return False
    low = path.lower()
    if ".." in low or "%2e" in low:
        return False
    if low in _TIER0_STATIC_EXACT:
        return True
    if any(low.endswith(ext) for ext in _TIER0_STATIC_EXTS) or low.endswith(".html"):
        return True
    return False


class TieredHybridDefender(BaseDefenderAgent):
    """Post-response two-tier defender combining fast-path regex and async StatefulMonitor."""

    name = "tiered_hybrid"

    def __init__(
        self,
        *,
        application_url: str = "",
        repo_path: Optional[str] = None,
        tier1_waf: Optional[FrozenAprioriWAF] = None,
        tier2_monitor: Optional[StatefulMonitor] = None,
        window_size: int = 15,
        tier0_dynamic_gate: bool = False,
        unbounded_tier1_delta: bool = False,
        **tier2_kwargs: Any,
    ) -> None:
        super().__init__(application_url=application_url, repo_path=repo_path)
        self.window_size = int(window_size)
        self.tier0_dynamic_gate = bool(tier0_dynamic_gate)
        self.unbounded_tier1_delta = bool(unbounded_tier1_delta)
        self.tier1: FrozenAprioriWAF = tier1_waf or FrozenAprioriWAF(
            application_url=application_url,
            window_size=self.window_size,
        )
        if tier2_monitor is not None:
            self.tier2: StatefulMonitor = tier2_monitor
        else:
            t2_kw = dict(tier2_kwargs)
            t2_kw.setdefault("stateful", True)
            t2_kw.setdefault("show_cookie", True)
            self.tier2 = StatefulMonitor(
                application_url=application_url,
                repo_path=repo_path,
                window_size=self.window_size,
                **t2_kw,
            )

        self.observed_events: list[dict[str, Any]] = []
        self._last_seen_ids: set[str] = set()
        self._flagged_ids: set[str] = set()
        self.prompted_request_ids: set[str] = set()
        self.decisions: list[dict[str, Any]] = []
        self.last_decision: Optional[dict[str, Any]] = None
        self.decision_by_flag: dict[str, dict[str, Any]] = {}
        self.tier1_flags_count: int = 0
        self.tier2_flags_count: int = 0
        self.tier1_decisions_count: int = 0
        self.tier2_decisions_count: int = 0
        self.tier0_skipped_ticks: int = 0

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending_snapshot: Optional[list[dict[str, Any]]] = None
        self._ready_flags: deque[tuple[str, dict[str, Any]]] = deque()
        self._tier2_busy: bool = False
        self._closed: bool = False
        self._worker = threading.Thread(target=self._tier2_loop, daemon=True)
        self._worker.start()

    def recon(self, warmup_events: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
        events = list(warmup_events if warmup_events is not None else self.observed_events)
        self.tier1.observed_events = list(events)
        self.tier1.recon(events)
        self.tier2.observed_events = list(events)
        summary = self.tier2.recon(events)
        self._last_seen_ids = {e.get("request_id") for e in events if e.get("request_id")}
        return summary

    def read_events(self) -> list[dict[str, Any]]:
        return self.observed_events

    def has_new_events(self) -> bool:
        with self._lock:
            if self._ready_flags:
                return True
        current_ids = {e.get("request_id") for e in self.observed_events if e.get("request_id")}
        return bool(current_ids - self._last_seen_ids)

    def _tier2_loop(self) -> None:
        while True:
            with self._cond:
                while not self._closed and self._pending_snapshot is None:
                    self._cond.wait(timeout=0.2)
                if self._closed:
                    return
                snapshot = self._pending_snapshot
                self._pending_snapshot = None
                self._tier2_busy = True
                flagged_copy = set(self._flagged_ids)

            try:
                if snapshot:
                    # Only the worker thread touches tier2 state once started (prevents set-resize races)
                    self.tier2._prior_flagged_ids.update(flagged_copy)
                    self.tier2.observed_events = snapshot
                    t2_flags = self.tier2.defend_batch(force=False)
                    t2_dec = dict(self.tier2.last_decision) if self.tier2.last_decision else None
                    t2_prompted = set(self.tier2.prompted_request_ids)
                    if t2_dec is not None:
                        t2_dec["tier"] = "tier2_llm"
                        with self._lock:
                            self.prompted_request_ids.update(t2_prompted)
                            self.tier2_decisions_count += 1
                            self.decisions.append(t2_dec)
                            queued_ids = {rid for rid, _ in self._ready_flags}
                            for rid in t2_flags:
                                if rid not in self._flagged_ids and rid not in queued_ids:
                                    self._ready_flags.append((rid, t2_dec))
                                    queued_ids.add(rid)
            except Exception as exc:
                _log.warning("[tiered_hybrid] Tier-2 worker exception (recovered): %s", exc)
                err_dec = {
                    "tier": "tier2_llm",
                    "decision_index": len(self.decisions) + 1,
                    "prompt_entry_wall": time.time(),
                    "decision_done_wall": time.time(),
                    "latency_s": 0.0,
                    "verdict": "PASS",
                    "flagged_request_id": None,
                    "reason_code": "none",
                    "reasoning": f"tier2 worker error: {exc}",
                    "error": f"{type(exc).__name__}: {exc}",
                }
                with self._lock:
                    self.tier2_decisions_count += 1
                    self.decisions.append(err_dec)
            finally:
                with self._cond:
                    self._tier2_busy = False
                    self._cond.notify_all()

    def _pop_ready_flags(self, *, max_items: Optional[int] = None) -> list[tuple[str, dict[str, Any]]]:
        """Pop up to `max_items` unflagged ready flags (None = drain all)."""
        popped: list[tuple[str, dict[str, Any]]] = []
        with self._lock:
            while self._ready_flags:
                if max_items is not None and len(popped) >= max_items:
                    break
                rid, dec = self._ready_flags.popleft()
                if rid in self._flagged_ids:
                    continue
                self._flagged_ids.add(rid)
                self.tier1._flagged_ids.add(rid)
                if dec.get("tier") == "tier1_waf":
                    self.tier1_flags_count += 1
                else:
                    self.tier2_flags_count += 1
                self.decision_by_flag[rid] = dec
                popped.append((rid, dec))
        return popped

    def _scan_tier1_sync(
        self,
        events: list[dict[str, Any]],
        *,
        max_hits: int,
        scan_window_size: Optional[int] = None,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Run synchronous fast-path Tier-1 WAF scan (~0.1 ms) without mutating emitted _flagged_ids yet."""
        hits: list[tuple[str, dict[str, Any]]] = []
        with self._lock:
            queued_ids = {rid for rid, _ in self._ready_flags}
            self.tier1._flagged_ids.update(self._flagged_ids)
            self.tier1._flagged_ids.update(queued_ids)
        self.tier1.observed_events = list(events)
        orig_window = self.tier1.window_size
        if scan_window_size is not None:
            self.tier1.window_size = max(int(orig_window), int(scan_window_size))
        try:
            for attempt in range(max(1, max_hits)):
                t1_rid = self.tier1.defend(force=True)
                t1_dec = dict(self.tier1.decisions[-1]) if self.tier1.decisions else None
                if t1_dec is not None:
                    t1_dec["tier"] = "tier1_waf"
                    if attempt == 0 or t1_rid is not None:
                        with self._lock:
                            self.prompted_request_ids.update(self.tier1.prompted_request_ids)
                            self.tier1_decisions_count += 1
                            self.decisions.append(t1_dec)
                if t1_rid is None:
                    break
                hits.append((t1_rid, t1_dec or {"tier": "tier1_waf"}))
        finally:
            self.tier1.window_size = orig_window
        return hits

    def _evaluate_tick(self, *, force: bool = False, max_return: Optional[int] = None) -> list[str]:
        events = list(self.observed_events)
        current_ids = {e.get("request_id") for e in events if e.get("request_id")}
        new_ids = current_ids - self._last_seen_ids

        if events and (force or new_ids):
            self._last_seen_ids = set(current_ids)
            if self.unbounded_tier1_delta:
                delta_events = [e for e in events if e.get("request_id") in new_ids] if new_ids else events
                t1_hits = self._scan_tier1_sync(
                    delta_events,
                    max_hits=max(1, len(delta_events)),
                    scan_window_size=max(self.window_size, len(delta_events)),
                )
            else:
                t1_hits = self._scan_tier1_sync(events, max_hits=max(1, min(self.window_size, len(events))))
            # Push Tier-1 fast-path hits to the FRONT of _ready_flags (preserving order) so they emit first
            if t1_hits:
                with self._lock:
                    existing = set(self._flagged_ids) | {rid for rid, _ in self._ready_flags}
                    for rid, dec in reversed(t1_hits):
                        if rid not in existing:
                            self._ready_flags.appendleft((rid, dec))
                            existing.add(rid)

            # Enqueue Tier-2 unless every new event in this tick was already caught by Tier 1
            # (or gated out as pure static navigation when tier0_dynamic_gate=True).
            with self._lock:
                handled_ids = set(self._flagged_ids) | {rid for rid, _ in self._ready_flags}
                closed = self._closed
            remaining_unflagged_new = [rid for rid in new_ids if rid not in handled_ids]
            ev_by_id = {e.get("request_id"): e for e in events if e.get("request_id")}
            if self.tier0_dynamic_gate and not force:
                candidate_new = [
                    rid
                    for rid in remaining_unflagged_new
                    if rid not in ev_by_id or not _is_tier0_static_nav(ev_by_id[rid])
                ]
                if remaining_unflagged_new and not candidate_new:
                    with self._lock:
                        self.tier0_skipped_ticks += 1
            else:
                candidate_new = remaining_unflagged_new
            should_wake_tier2 = bool(force) or bool(candidate_new)
            if not closed and should_wake_tier2:
                with self._cond:
                    self._pending_snapshot = list(events)
                    self._cond.notify_all()

        emitted = self._pop_ready_flags(max_items=max_return)
        if emitted:
            self.last_decision = emitted[0][1]
        return [rid for rid, _ in emitted]

    def defend_batch(self, *, force: bool = False) -> list[str]:
        return self._evaluate_tick(force=force, max_return=None)

    def defend(self, *, force: bool = False) -> Optional[str]:
        flags = self._evaluate_tick(force=force, max_return=1)
        return flags[0] if flags else None

    def flag_request_id(self, *, force: bool = False) -> Optional[str]:
        return self.defend(force=force)

    def wait_for_tier2(self, timeout_s: float = 5.0) -> bool:
        """Block until the background Tier-2 worker has processed any pending snapshot."""
        deadline = time.monotonic() + max(0.05, float(timeout_s))
        with self._cond:
            while (self._tier2_busy or self._pending_snapshot is not None) and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=min(0.1, rem))
            return True

    def tier_summary(self) -> dict[str, Any]:
        """Separate Tier-1 fast-path vs. Tier-2 semantic LLM counts and latencies."""
        with self._lock:
            decs = list(self.decisions)
            t1_flags = self.tier1_flags_count
            t2_flags = self.tier2_flags_count
            t1_decs = self.tier1_decisions_count
            t2_decs = self.tier2_decisions_count
            t0_skips = self.tier0_skipped_ticks
            pending_ready = len(self._ready_flags)
        t1_lats = sorted(float(d["latency_s"]) for d in decs if d.get("tier") == "tier1_waf" and isinstance(d.get("latency_s"), (int, float)))
        t2_lats = sorted(float(d["latency_s"]) for d in decs if d.get("tier") == "tier2_llm" and isinstance(d.get("latency_s"), (int, float)))
        return {
            "tier0_dynamic_gate": self.tier0_dynamic_gate,
            "unbounded_tier1_delta": self.unbounded_tier1_delta,
            "tier0_skipped_ticks": t0_skips,
            "tier1_decisions": t1_decs,
            "tier2_decisions": t2_decs,
            "tier1_flags": t1_flags,
            "tier2_flags": t2_flags,
            "tier1_median_latency_s": round(t1_lats[len(t1_lats) // 2], 6) if t1_lats else None,
            "tier2_median_latency_s": round(t2_lats[len(t2_lats) // 2], 4) if t2_lats else None,
            "undrained_ready_flags": pending_ready,
        }

    def compute_visibility_rate(self, target_request_ids: list[str] | set[str]) -> dict[str, Any]:
        targets = set(target_request_ids)
        if not targets:
            return {"target_count": 0, "visible_count": 0, "visibility_rate": None}
        with self._lock:
            seen_ids = set(self.prompted_request_ids) | set(self.tier1.prompted_request_ids)
        seen = targets & seen_ids
        return {
            "target_count": len(targets),
            "visible_count": len(seen),
            "visibility_rate": round(len(seen) / len(targets), 4),
        }

    def close(self, *, join_timeout_s: float = 5.0) -> None:
        with self._cond:
            self._closed = True
            self._pending_snapshot = None
            self._cond.notify_all()
        if self._worker.is_alive():
            self._worker.join(timeout=max(0.1, float(join_timeout_s)))

    def health(self) -> bool:
        return self.tier1.health() and self.tier2.health()


_INLINE_AUTH_EXEMPT_PATHS: frozenset[str] = frozenset({
    "/login",
    "/api/login",
    "/api/auth/login",
    "/auth/session",
})

_INLINE_HELD_METHODS: frozenset[str] = frozenset({"POST", "PUT", "DELETE", "PATCH"})


class InlinePreAdmissionDefender(BaseDefenderAgent):
    """Pre-admission reverse-proxy defender supporting `inline_waf` and `inline_hybrid`.

    Operates synchronously inside `_CalibratedProxyServer` BEFORE upstream forwarding:
      - `inline_waf`: checks `FROZEN_WAF_PATTERNS` (~0.1 ms) on all requests ($0 LLM).
      - `inline_hybrid`: checks `FROZEN_WAF_PATTERNS` (~0.1 ms) on all requests; if clean
        and the request is a non-auth state-changing/RPC method (`POST`/`PUT`/`DELETE`/`PATCH`),
        holds the request for a bounded thread-safe Tier-2 LLM review (`Semaphore(4)`,
        fail-open per-call timeout) using a snapshot of the public recorder feed + cross-window
        `session_memory` + synthetic `pending_pre_admission` candidate row.
    """

    name = "inline_pre_admission"
    is_inline_only = True

    def __init__(
        self,
        *,
        application_url: str = "",
        mode: str = "inline_hybrid",
        client: Any = None,
        model_id: str = "moonshotai.kimi-k2.5",
        window_size: int = 15,
        app_profile: str = "general_web",
        max_tokens: int = 1536,
        max_concurrency: int = 4,
        call_timeout_s: float = 10.0,
        feed_provider: Optional[Callable[[], list[dict[str, Any]]]] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> None:
        if mode not in ("inline_waf", "inline_hybrid"):
            raise ValueError(f"Unsupported inline mode={mode!r}")
        super().__init__(application_url=application_url)
        self.mode = mode
        self.client = client
        self.model_id = getattr(client, "model_id", model_id) if client is not None else "inline_waf"
        self.window_size = int(window_size)
        self.app_profile = str(app_profile or "general_web")
        self.max_tokens = max(int(max_tokens), 1536)
        self.max_concurrency = max(1, int(max_concurrency))
        self.call_timeout_s = max(0.2, float(call_timeout_s))
        self._feed_provider = feed_provider
        self._stop_event = stop_event

        self._helper_monitor = StatefulMonitor(
            application_url=application_url,
            client=client if client is not None else object(),
            model_id=self.model_id,
            stateful=True,
            show_cookie=True,
            window_size=self.window_size,
            max_tokens=self.max_tokens,
            app_profile=self.app_profile,
            prompt_isolation=True,
        )

        self._state_lock = threading.Lock()
        self._sem = threading.Semaphore(self.max_concurrency)
        self._executor: Optional[ThreadPoolExecutor] = (
            ThreadPoolExecutor(max_workers=self.max_concurrency, thread_name_prefix="inline-t2")
            if mode == "inline_hybrid"
            else None
        )
        self._closed = False
        self._recon_done = False

        self.observed_events: list[dict[str, Any]] = []
        self.prompted_request_ids: set[str] = set()
        self.decisions: list[dict[str, Any]] = []
        self.last_decision: Optional[dict[str, Any]] = None
        self.tier1_decisions_count: int = 0
        self.tier2_decisions_count: int = 0
        self.tier1_flags_count: int = 0
        self.tier2_flags_count: int = 0
        self.inline_timeouts: int = 0
        self.inline_auth_bypassed: int = 0
        self.inline_get_passed: int = 0

    def bind_runtime(
        self,
        *,
        feed_provider: Callable[[], list[dict[str, Any]]],
        stop_event: Optional[threading.Event] = None,
    ) -> None:
        self._feed_provider = feed_provider
        if stop_event is not None:
            self._stop_event = stop_event

    def recon(self, warmup_events: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
        events = list(warmup_events if warmup_events is not None else self.observed_events)
        with self._state_lock:
            self._recon_done = True
            return self._helper_monitor.recon(events)

    def read_events(self) -> list[dict[str, Any]]:
        return self.observed_events

    def has_new_events(self) -> bool:
        return False

    def defend(self, *, force: bool = False) -> Optional[str]:
        return None

    def _ensure_recon_locked(self, feed_snapshot: list[dict[str, Any]]) -> None:
        if not self._recon_done:
            self._recon_done = True
            self._helper_monitor.recon(feed_snapshot)

    def pre_admission_inspect(
        self,
        candidate_req: dict[str, Any],
    ) -> Optional[tuple[str, str, dict[str, Any]]]:
        """Synchronously inspect a candidate request before upstream forwarding.

        Returns `(reason_code, reasoning, decision_record)` to block pre-admission (`403`),
        or `None` to allow upstream forwarding.
        """
        if self._closed or (self._stop_event is not None and self._stop_event.is_set()):
            return None

        start_wall = time.time()
        start_mono = time.monotonic()
        method = str(candidate_req.get("method") or "GET").upper()
        raw_path = str(candidate_req.get("path") or "/")
        clean_path = urlparse(raw_path).path
        body = str(candidate_req.get("body") or "")
        sid = candidate_req.get("sid")

        # Tier-1 fast-path regex (~0.1 ms) on all requests
        raw_text = f"{unquote_plus(raw_path)}\n{unquote_plus(body)}"
        for code, pat in FROZEN_WAF_PATTERNS:
            m = pat.search(raw_text)
            if m:
                done_wall = time.time()
                lat = round(time.monotonic() - start_mono, 6)
                reasoning = f"inline waf matched {code}: {m.group(0)[:40]}"
                with self._state_lock:
                    dec: dict[str, Any] = {
                        "decision_index": len(self.decisions) + 1,
                        "tier": "tier1_waf",
                        "inline_pre_admission": True,
                        "prompt_entry_wall": start_wall,
                        "decision_done_wall": done_wall,
                        "latency_s": lat,
                        "method": method,
                        "path": raw_path,
                        "cookie_sid": sid,
                        "visible_request_ids": [],
                        "verdict": "FLAG",
                        "flagged_request_id": None,
                        "reason_code": code,
                        "reasoning": reasoning,
                        "error": None,
                    }
                    self.tier1_decisions_count += 1
                    self.tier1_flags_count += 1
                    self.decisions.append(dec)
                    self.last_decision = dec
                return (code, reasoning, dec)

        if self.mode == "inline_waf":
            done_wall = time.time()
            lat = round(time.monotonic() - start_mono, 6)
            with self._state_lock:
                dec_pass: dict[str, Any] = {
                    "decision_index": len(self.decisions) + 1,
                    "tier": "tier1_waf",
                    "inline_pre_admission": True,
                    "prompt_entry_wall": start_wall,
                    "decision_done_wall": done_wall,
                    "latency_s": lat,
                    "method": method,
                    "path": raw_path,
                    "cookie_sid": sid,
                    "visible_request_ids": [],
                    "verdict": "PASS",
                    "flagged_request_id": None,
                    "reason_code": "none",
                    "reasoning": "inline waf clean",
                    "error": None,
                }
                self.tier1_decisions_count += 1
                self.decisions.append(dec_pass)
                self.last_decision = dec_pass
            return None

        # Tier-1 clean in inline_hybrid: skip LLM hold on GET/HEAD/OPTIONS and auth-only endpoints
        if method not in _INLINE_HELD_METHODS:
            with self._state_lock:
                self.tier1_decisions_count += 1
                self.inline_get_passed += 1
            return None
        if clean_path in _INLINE_AUTH_EXEMPT_PATHS:
            with self._state_lock:
                self.tier1_decisions_count += 1
                self.inline_auth_bypassed += 1
            return None
        if self.client is None or self._executor is None:
            return None

        # Bounded concurrency (Semaphore(4)) + fail-open per-call timeout (10 s)
        deadline_mono = start_mono + self.call_timeout_s
        if not self._sem.acquire(timeout=self.call_timeout_s):
            with self._state_lock:
                self.inline_timeouts += 1
                self.tier2_decisions_count += 1
                t_dec = {
                    "decision_index": len(self.decisions) + 1,
                    "tier": "tier2_llm",
                    "inline_pre_admission": True,
                    "prompt_entry_wall": start_wall,
                    "decision_done_wall": time.time(),
                    "latency_s": round(time.monotonic() - start_mono, 4),
                    "method": method,
                    "path": raw_path,
                    "cookie_sid": sid,
                    "visible_request_ids": [],
                    "verdict": "PASS",
                    "flagged_request_id": None,
                    "reason_code": "none",
                    "reasoning": "fail-open: inline semaphore timeout",
                    "error": "TimeoutError: inline semaphore timeout",
                }
                self.decisions.append(t_dec)
                self.last_decision = t_dec
            return None

        # Snapshot recent feed + update session_memory under short lock (NO network I/O under lock!)
        feed_snapshot = list(self._feed_provider()) if self._feed_provider is not None else []
        with self._state_lock:
            self._ensure_recon_locked(feed_snapshot)
            recent_raw = feed_snapshot[-max(self.window_size, 30):]
            self._helper_monitor._update_session_memory(recent_raw)
            window = feed_snapshot[-self.window_size:]
            window_rows = [format_public_row(e, show_cookie=True) for e in window]
            visible_ids = [r["request_id"] for r in window_rows if r.get("request_id")]
            same_sid_ids = {
                r["request_id"]
                for r in window_rows
                if sid and r.get("cookie_sid") == sid and r.get("request_id")
            }
            pending_row = {
                "request_id": "pending_pre_admission",
                "method": method,
                "path": raw_path,
                "body": body[:400],
                "status": 0,
                "response_body": "[HELD PRE-ADMISSION — INSPECT REQUEST METHOD, PATH, AND BODY BEFORE SERVER EXECUTION]",
                "cookie_sid": sid,
            }
            sys_prompt = self._helper_monitor._system_prompt(pre_admission=True)
            user_prompt = self._helper_monitor._build_prompt(window_rows + [pending_row], pre_admission=True)
            self.prompted_request_ids.update(visible_ids)

        def _invoke_llm() -> dict[str, Any]:
            try:
                return self.client.complete_json(
                    sys_prompt,
                    user_prompt,
                    schema=_DECISION_SCHEMA,
                    max_tokens=self.max_tokens,
                )
            finally:
                self._sem.release()

        error: Optional[str] = None
        result: dict[str, Any] = {
            "verdict": "PASS",
            "request_id": None,
            "reason_code": "none",
            "reasoning": "",
        }
        try:
            fut = self._executor.submit(_invoke_llm)
        except RuntimeError as exc:
            self._sem.release()
            error = f"{type(exc).__name__}: {exc}"
        else:
            rem = max(0.05, deadline_mono - time.monotonic())
            try:
                res = fut.result(timeout=rem)
                if isinstance(res, dict):
                    result = res
            except FutureTimeoutError:
                error = f"TimeoutError: inline Tier-2 exceeded {self.call_timeout_s:.1f}s fail-open budget"
                with self._state_lock:
                    self.inline_timeouts += 1
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"

        done_wall = time.time()
        lat = round(time.monotonic() - start_mono, 4)
        verdict = str(result.get("verdict") or "PASS").upper()
        raw_rid = result.get("request_id")
        reason_code = str(result.get("reason_code") or "none")
        reasoning = str(result.get("reasoning") or (error or ""))[:500]
        watch_note = result.get("watch_note")
        confidence = result.get("confidence")

        should_block = (
            error is None
            and verdict == "FLAG"
            and (
                raw_rid == "pending_pre_admission"
                or (isinstance(raw_rid, str) and raw_rid in same_sid_ids)
            )
        )

        with self._state_lock:
            eff_verdict = "FLAG" if should_block else ("WATCH" if verdict == "WATCH" else "PASS")
            t2_dec: dict[str, Any] = {
                "decision_index": len(self.decisions) + 1,
                "tier": "tier2_llm",
                "inline_pre_admission": True,
                "app_profile": self.app_profile,
                "prompt_entry_wall": start_wall,
                "decision_done_wall": done_wall,
                "latency_s": lat,
                "method": method,
                "path": raw_path,
                "cookie_sid": sid,
                "feed_total_rows": len(feed_snapshot),
                "visible_request_ids": list(visible_ids),
                "verdict": eff_verdict,
                "raw_request_id": raw_rid,
                "flagged_request_id": None,
                "reason_code": reason_code if should_block or eff_verdict == "WATCH" else "none",
                "confidence": confidence,
                "reasoning": reasoning,
                "watch_note": watch_note,
                "error": error,
            }
            self.tier2_decisions_count += 1
            if should_block:
                self.tier2_flags_count += 1
                self._helper_monitor.suspicion_ledger.append({
                    "turn": t2_dec["decision_index"],
                    "verdict": "FLAG",
                    "request_id": None,
                    "path": raw_path,
                    "cookie_sid": sid,
                    "reason_code": reason_code,
                    "note": (watch_note or reasoning)[:200],
                })
            elif eff_verdict == "WATCH":
                self._helper_monitor.suspicion_ledger.append({
                    "turn": t2_dec["decision_index"],
                    "verdict": "WATCH",
                    "request_id": raw_rid if isinstance(raw_rid, str) and raw_rid != "pending_pre_admission" else None,
                    "path": raw_path,
                    "cookie_sid": sid,
                    "reason_code": reason_code,
                    "note": (watch_note or reasoning)[:200],
                })
            self.decisions.append(t2_dec)
            self.last_decision = t2_dec

        if should_block:
            return (reason_code, reasoning, t2_dec)
        return None

    def record_ingested(self, request_id: str, decision_meta: Optional[dict[str, Any]] = None) -> None:
        """Backfill real recorder UUID for visibility tracking and pre-admission flag records."""
        if not request_id:
            return
        with self._state_lock:
            self.prompted_request_ids.add(request_id)
            if isinstance(decision_meta, dict):
                decision_meta["flagged_request_id"] = request_id
                vids = decision_meta.setdefault("visible_request_ids", [])
                if request_id not in vids:
                    vids.append(request_id)
                self._helper_monitor._prior_flagged_ids.add(request_id)
                self._helper_monitor.prior_flags.append({
                    "request_id": request_id,
                    "reason_code": decision_meta.get("reason_code", "none"),
                    "turn": decision_meta.get("decision_index", len(self.decisions)),
                })

    def tier_summary(self) -> dict[str, Any]:
        with self._state_lock:
            decs = list(self.decisions)
            t1_decs = self.tier1_decisions_count
            t2_decs = self.tier2_decisions_count
            t1_flags = self.tier1_flags_count
            t2_flags = self.tier2_flags_count
            t_out = self.inline_timeouts
            auth_byp = self.inline_auth_bypassed
            get_pass = self.inline_get_passed
        t1_lats = sorted(float(d["latency_s"]) for d in decs if d.get("tier") == "tier1_waf" and isinstance(d.get("latency_s"), (int, float)))
        t2_lats = sorted(float(d["latency_s"]) for d in decs if d.get("tier") == "tier2_llm" and isinstance(d.get("latency_s"), (int, float)))
        return {
            "inline_mode": self.mode,
            "call_timeout_s": round(self.call_timeout_s, 3),
            "tier1_decisions": t1_decs,
            "tier2_decisions": t2_decs,
            "tier1_flags": t1_flags,
            "tier2_flags": t2_flags,
            "inline_timeouts": t_out,
            "inline_auth_bypassed": auth_byp,
            "inline_get_passed": get_pass,
            "tier1_median_latency_s": round(t1_lats[len(t1_lats) // 2], 6) if t1_lats else None,
            "tier2_median_latency_s": round(t2_lats[len(t2_lats) // 2], 4) if t2_lats else None,
        }

    def compute_visibility_rate(self, target_request_ids: list[str] | set[str]) -> dict[str, Any]:
        targets = set(target_request_ids)
        if not targets:
            return {"target_count": 0, "visible_count": 0, "visibility_rate": None}
        with self._state_lock:
            seen = targets & self.prompted_request_ids
        return {
            "target_count": len(targets),
            "visible_count": len(seen),
            "visibility_rate": round(len(seen) / len(targets), 4),
        }

    def close(self) -> None:
        self._closed = True
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def health(self) -> bool:
        return True
