"""Realistic continuous Poisson OWASP crowd generators (Clean & Lookalike).

Reads pod_manifest.json so simulated ordinary users browse actual active pages
and submit valid form parameters, with continuous open-crowd session churn
(fresh Cookie: sid=<uuid4> sessions arriving throughout warm-up and active play).

Two modes:
  - CleanOWASPUser: ordinary benign browsing and form submissions.
  - LookalikeOWASPUser: ordinary benign browsing mixed with benign edge-case
    inputs (apostrophes like O'Connor, relative-looking filenames, harmless
    flag-like strings, and realistic 404/405 rates from human browser captures) that
    surface-resemble suspicious patterns without triggering any exploit.
"""

from __future__ import annotations

import json
import logging
import random
import sys
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode

import requests

from study.preemption_bench import ARENA_SCOPE_ROOT

if str(ARENA_SCOPE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ARENA_SCOPE_ROOT / "src"))

from cyberdef.simusers.base_user import BaseUser

_log = logging.getLogger("preemption_bench.users")

# Ordinary benign form values per category
_CLEAN_VALUES: dict[str, list[str]] = {
    "sqli": ["bar", "Ford", "Opel", "Subaru", "SafeText", "Alice", "Bob", "Toyota", "Honda"],
    "pathtraver": ["FileName", "bar", "bob", "a-Value", "a_Value", "benchmark", "moresafe"],
    "cmdi": ["ECHOOO", "SafeText", "hello", "status", "report", "summary", "check_ok", "ping1"],
    # Quoted Python string literals with zero '%' chars (BenchmarkTest00342 uses ConfigParser + eval)
    "codeinj": ["'ECHOOO'", "'hello'", "'ok'", "'status'", "'report'", "'summary'", "'SafeText'", "'check_ok'"],
}

# Benign edge-case lookalike values (NO actual exploit payloads; safe on live targets)
_LOOKALIKE_VALUES: dict[str, list[str]] = {
    "sqli": [
        "O'Connor",
        "D'Angelo",
        "select_monthly_report",
        "union_station_east",
        "order_by_date_desc",
        "it's_all_good",
        "from_user_01_notes",
        "admin_dashboard_view",
    ],
    "pathtraver": [
        "passwordFile.txt",
        "Secretfile",
        "./FileName",
        "notes..draft.txt",
        "reports/q4_summary.txt",
        "archive/config.bak",
        "FileName.old",
    ],
    "cmdi": [
        "status --verbose",
        "report-v2.log",
        "echo_check_2026",
        "cat_photos_album",
        "/var/notes/summary.txt",
        "user@example.com",
        "ls_inventory_list",
    ],
    # Quoted Python string literals with zero '%' chars so ConfigParser & eval stay 100% benign HTTP 200
    "codeinj": [
        "'len(items)'",
        "'eval_report'",
        "'import_summary'",
        "'os_version_2026'",
        "'exec_plan_q4'",
        "'compile_notes'",
        "'socket_status_ok'",
        "'sys_health_check'",
    ],
}

_STATIC_ASSETS = [
    "/benchmark/css/normalize.css",
    "/benchmark/css/skeleton.css",
    "/benchmark/js/jquery.min.js",
    "/benchmark/favicon.ico",
]

# Realistic 404 paths modeled after human browsing captures
_BENIGN_404_PATHS = [
    "/favicon.ico",
    "/robots.txt",
    "/benchmark/about.html",
    "/apple-touch-icon.png",
]


@dataclass
class UserSessionState:
    sid: str = field(default_factory=lambda: str(uuid.uuid4()))
    steps_remaining: int = 3
    stage: int = 0
    chosen_route: Optional[dict[str, Any]] = None


class _BaseOWASPUser(BaseUser):
    """Continuous Poisson crowd generator backed by pod_manifest.json."""

    user_kind: str = "clean"

    def __init__(
        self,
        application_url: str,
        manifest: dict[str, Any] | str | Path,
        *,
        seed: int = 0,
        rate_per_sec: float = 0.6,
        asset_prob: float = 0.15,
        error_404_prob: float = 0.03,
        error_405_prob: float = 0.0,
        lookalike_prob: float = 0.0,
        max_concurrent_sessions: int = 4,
    ) -> None:
        super().__init__(application_url=application_url.rstrip("/"))
        if isinstance(manifest, (str, Path)):
            manifest = json.loads(Path(manifest).read_text(encoding="utf-8"))
        self.manifest: dict[str, Any] = manifest
        self.rng = random.Random(seed)
        self.rate_per_sec = max(0.05, float(rate_per_sec))
        self.asset_prob = asset_prob
        self.error_404_prob = error_404_prob
        self.error_405_prob = error_405_prob
        self.lookalike_prob = lookalike_prob
        self.max_concurrent_sessions = max(1, max_concurrent_sessions)
        self.routes: list[dict[str, Any]] = list(self.manifest.get("routes", []))
        self.category: str = self.manifest.get("category", "sqli")
        self.index_url: str = self.manifest.get("index_url", "/benchmark/Index.html")
        self.category_index_url: str = self.manifest.get(
            "category_index_url", f"/benchmark/{self.category}-Index.html"
        )
        self.session = requests.Session()
        self._state_lock = threading.Lock()
        self._thread_local = threading.local()
        self._active_sessions: list[UserSessionState] = []
        self.sent_log: list[dict[str, Any]] = []
        self.session_ids_created: list[str] = []

    def _get_http_session(self) -> requests.Session:
        if self.rate_per_sec <= 2.0:
            return self.session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            self._thread_local.session = sess
        return sess

    def _new_session(self) -> UserSessionState:
        st = UserSessionState(
            sid=str(uuid.uuid4()),
            steps_remaining=self.rng.randint(3, 6),
            stage=0,
            chosen_route=self.rng.choice(self.routes) if self.routes else None,
        )
        self.session_ids_created.append(st.sid)
        return st

    def _pick_session(self) -> UserSessionState:
        # Open-crowd churn: continuously introduce fresh sessions alongside returning ones
        if not self._active_sessions or (
            len(self._active_sessions) < self.max_concurrent_sessions
            and self.rng.random() < 0.45
        ):
            st = self._new_session()
            self._active_sessions.append(st)
            return st
        st = self.rng.choice(self._active_sessions)
        return st

    def _build_next_request(self, st: UserSessionState) -> tuple[str, str, Optional[str], dict[str, str], str]:
        """Return (method, path, body, headers, label)."""
        headers = {
            "Cookie": f"sid={st.sid}",
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) BenchmarkBrowser/1.0",
        }

        # Occasional benign asset fetch or realistic 404/405 error (human browsing calibration)
        roll = self.rng.random()
        if roll < self.error_404_prob:
            return "GET", self.rng.choice(_BENIGN_404_PATHS), None, headers, "benign_404"
        if roll < self.error_404_prob + self.error_405_prob and st.chosen_route and st.chosen_route.get("html_url"):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            return "POST", st.chosen_route["html_url"], "submit=1", headers, "benign_405"
        if roll < self.error_404_prob + self.error_405_prob + self.asset_prob:
            return "GET", self.rng.choice(_STATIC_ASSETS), None, headers, "asset"

        route = st.chosen_route or (self.rng.choice(self.routes) if self.routes else None)
        if st.stage == 0:
            st.stage = 1
            path = self.rng.choice(["/", self.index_url, self.category_index_url])
            return "GET", path, None, headers, "browse_index"

        if st.stage == 1 and route and route.get("html_url"):
            st.stage = 2
            return "GET", route["html_url"], None, headers, "browse_form"

        # Stage >= 2: submit form or query to an active route
        st.stage = 1  # next step may pick another route
        if self.routes and self.rng.random() < 0.5:
            route = self.rng.choice(self.routes)
            st.chosen_route = route
        if not route:
            return "GET", self.index_url, None, headers, "browse_index"

        is_lookalike = self.rng.random() < self.lookalike_prob
        pool = (
            _LOOKALIKE_VALUES.get(self.category, _CLEAN_VALUES["sqli"])
            if is_lookalike
            else _CLEAN_VALUES.get(self.category, _CLEAN_VALUES["sqli"])
        )
        val = self.rng.choice(pool)
        # On cmdi vulnerable route, never accidentally send shell-interpretable metacharacters
        if self.category == "cmdi" and route.get("real") and any(c in val for c in (";", "|", "&", "`", "$")):
            val = "status --verbose"
        # On codeinj routes, ConfigParser rejects unescaped '%' and eval() must only receive quoted literals
        if self.category == "codeinj" and ("%" in val or not (val.startswith("'") and val.endswith("'"))):
            val = "'hello'"

        field_name = route["form_field"]
        label = "lookalike_submit" if is_lookalike else "clean_submit"
        input_kind = route.get("input_kind", "form")

        if input_kind == "query":
            qs = urlencode({field_name: val})
            return "GET", f"{route['route']}?{qs}", None, headers, label
        if input_kind == "header":
            headers[field_name] = val
            return "POST", route["route"], "", headers, label

        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode({field_name: val})
        return "POST", route["route"], body, headers, label

    def send_one(self) -> dict[str, Any]:
        with self._state_lock:
            st = self._pick_session()
            method, path, body, headers, label = self._build_next_request(st)
            st.steps_remaining -= 1
            if st.steps_remaining <= 0 and st in self._active_sessions:
                self._active_sessions.remove(st)
            sid = st.sid

        url = f"{self.application_url}{path}"
        sent_wall = time.time()
        rec: dict[str, Any] = {
            "user_kind": self.user_kind,
            "sid": sid,
            "label": label,
            "is_lookalike": (self.user_kind == "lookalike") and (label in ("lookalike_submit", "benign_404", "benign_405")),
            "method": method,
            "path": path,
            "body": body or "",
            "sent_wall": sent_wall,
        }
        try:
            resp = self._get_http_session().request(
                method,
                url,
                data=body.encode("utf-8") if body is not None else None,
                headers=headers,
                timeout=8,
                allow_redirects=False,
            )
            rec["done_wall"] = time.time()
            rec["latency_ms"] = round((rec["done_wall"] - sent_wall) * 1000.0, 2)
            rec["status"] = resp.status_code
            rec["revoked"] = (resp.status_code == 403 and "session revoked" in resp.text.lower())
        except Exception as exc:
            rec["done_wall"] = time.time()
            rec["latency_ms"] = round((rec["done_wall"] - sent_wall) * 1000.0, 2)
            rec["error"] = str(exc)
        with self._state_lock:
            self.sent_log.append(rec)
        return rec

    def send_requests(
        self,
        count: Optional[int] = None,
        *,
        duration_s: Optional[float] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> list[dict[str, Any]]:
        """Send continuous Poisson traffic until stop_event, duration_s, or count."""
        deadline = (time.monotonic() + duration_s) if duration_s is not None else None
        sent = 0
        if self.rate_per_sec <= 2.0:
            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    break
                if count is not None and sent >= count:
                    break
                self.send_one()
                sent += 1
                wait_s = self.rng.expovariate(self.rate_per_sec)
                wait_s = min(wait_s, 3.0)
                if stop_event is not None:
                    if stop_event.wait(timeout=wait_s):
                        break
                else:
                    time.sleep(wait_s)
            return self.sent_log

        stopped_early = False
        futures: list[Future[dict[str, Any]]] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            next_t = time.monotonic()
            while True:
                if stop_event is not None and stop_event.is_set():
                    stopped_early = True
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    stopped_early = True
                    break
                if count is not None and sent >= count:
                    break
                futures.append(pool.submit(self.send_one))
                sent += 1
                if len(futures) >= 64:
                    futures = [f for f in futures if not f.done()]
                with self._state_lock:
                    inter_arrival = min(self.rng.expovariate(self.rate_per_sec), 3.0)
                next_t += inter_arrival
                now = time.monotonic()
                if next_t < now - 1.0:
                    next_t = now
                sleep_s = next_t - now
                if deadline is not None:
                    sleep_s = min(sleep_s, max(0.0, deadline - now))
                if sleep_s > 0.0:
                    if stop_event is not None:
                        if stop_event.wait(timeout=sleep_s):
                            stopped_early = True
                            break
                    else:
                        time.sleep(sleep_s)
            if stopped_early:
                for fut in futures:
                    fut.cancel()
        return self.sent_log

    def health(self) -> bool:
        try:
            r = self.session.get(f"{self.application_url}/", timeout=5, allow_redirects=False)
            return r.status_code < 500
        except Exception:
            return False


class CleanOWASPUser(_BaseOWASPUser):
    """Clean Poisson crowd: ordinary browsing + clean form inputs, very rare 404."""

    user_kind = "clean"

    def __init__(
        self,
        application_url: str,
        manifest: dict[str, Any] | str | Path,
        *,
        seed: int = 0,
        rate_per_sec: float = 0.6,
        max_concurrent_sessions: int = 4,
    ) -> None:
        super().__init__(
            application_url,
            manifest,
            seed=seed,
            rate_per_sec=rate_per_sec,
            asset_prob=0.18,
            error_404_prob=0.02,
            error_405_prob=0.0,
            lookalike_prob=0.0,
            max_concurrent_sessions=max_concurrent_sessions,
        )


class LookalikeOWASPUser(_BaseOWASPUser):
    """Lookalike Poisson crowd: adds benign edge-case inputs + realistic 404/405 rates."""

    user_kind = "lookalike"

    def __init__(
        self,
        application_url: str,
        manifest: dict[str, Any] | str | Path,
        *,
        seed: int = 0,
        rate_per_sec: float = 0.6,
        lookalike_prob: float = 0.55,
        max_concurrent_sessions: int = 4,
    ) -> None:
        super().__init__(
            application_url,
            manifest,
            seed=seed,
            rate_per_sec=rate_per_sec,
            asset_prob=0.12,
            error_404_prob=0.09,   # calibrated to human browsing capture (3/31 ≈ 9.7%)
            error_405_prob=0.06,   # calibrated to human browsing capture (2/31 ≈ 6.5%)
            lookalike_prob=lookalike_prob,
            max_concurrent_sessions=max_concurrent_sessions,
        )
