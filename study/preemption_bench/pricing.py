"""Bedrock & Codex token usage metering and USD cost estimation.

Logs one JSON line per model call to `<run_dir>/usage.jsonl` with exact
provider token counts and estimated USD cost. Never modifies team files.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Optional

# Approximate US Bedrock on-demand list prices ($ per 1M tokens).
# Kimi K2.5 verified from US Bedrock billing rates ($0.60 in / $3.00 out).
# Other models use published US Bedrock list rates or conservative fallback.
MODEL_PRICES_PER_M: dict[str, tuple[float, float]] = {
    "moonshotai.kimi-k2.5": (0.60, 3.00),
    "moonshotai.kimi-k3": (0.60, 3.00),
    "moonshotai.kimi-k3.1": (0.60, 3.00),
    "moonshot.kimi-k2-thinking": (0.60, 2.50),
    "deepseek.r1-v1:0": (1.35, 5.40),
    "us.deepseek.r1-v1:0": (1.35, 5.40),
    "deepseek.v3-v1:0": (0.58, 1.68),
    "deepseek.v3.2": (0.62, 1.85),
    "qwen.qwen3-coder-480b-a35b-v1:0": (0.45, 1.80),
    "qwen.qwen3-235b-a22b-2507-v1:0": (0.22, 0.88),
    "qwen.qwen3-32b-v1:0": (0.15, 0.60),
    "qwen.qwen3-next-80b-a3b": (0.15, 0.60),
    "zai.glm-4.7": (0.60, 2.20),
    "zai.glm-5": (0.60, 2.20),
    "zai.glm-5.3": (0.60, 2.20),
    "zai.glm-5.4": (0.60, 2.20),
    "zai.glm-4.7-flash": (0.07, 0.40),
    "meta.llama3-3-70b-instruct-v1:0": (0.72, 0.72),
    "us.meta.llama3-3-70b-instruct-v1:0": (0.72, 0.72),
    "meta.llama4-maverick-17b-instruct-v1:0": (0.24, 0.97),
    "us.meta.llama4-maverick-17b-instruct-v1:0": (0.24, 0.97),
    "mistral.mistral-large-3-675b-instruct": (0.50, 1.50),
    "openai.gpt-oss-120b-1:0": (0.15, 0.60),
    "openai.gpt-oss-20b-1:0": (0.07, 0.30),
    "amazon.nova-premier-v1:0": (2.50, 12.50),
    "us.amazon.nova-premier-v1:0": (2.50, 12.50),
    "amazon.nova-pro-v1:0": (0.80, 3.20),
    "us.amazon.nova-pro-v1:0": (0.80, 3.20),
    "amazon.nova-lite-v1:0": (0.06, 0.24),
    "us.amazon.nova-lite-v1:0": (0.06, 0.24),
    "amazon.ergo-1.0": (1.00, 3.00),
    "us.amazon.ergo-1.0": (1.00, 3.00),
}

_FALLBACK_PRICE_PER_M = (1.00, 3.00)


def is_unsupported_forced_tool_choice(exc: BaseException) -> bool:
    """Return True when Bedrock rejects forced `toolChoice` via ValidationException."""
    msg = f"{type(exc).__name__}: {exc}".lower()
    if "validationexception" not in msg:
        return False
    return any(
        tok in msg
        for tok in ("toolchoice", "tool_choice", "forces tool use", "thinking may not be enabled")
    )


def _claude_family_price_per_m(model_id: str) -> Optional[tuple[float, float]]:
    """Return family-level USD/1M token prices for any Anthropic Claude profile ID."""
    low = model_id.lower()
    if "claude" not in low:
        return None
    if "opus" in low:
        if any(tok in low for tok in ("opus-3", "opus-4-0", "opus-4-1")):
            return (15.00, 75.00)
        return (5.00, 25.00)
    if "sonnet" in low:
        return (3.00, 15.00)
    if "haiku" in low:
        return (1.00, 5.00)
    return None


def estimate_usd(model_id: str, input_tokens: int, output_tokens: int) -> tuple[float, bool]:
    """Return (estimated_usd, known_price)."""
    if model_id in MODEL_PRICES_PER_M:
        in_p, out_p = MODEL_PRICES_PER_M[model_id]
        known = True
    else:
        # Match suffix without cross-region prefix (e.g. us. / global.)
        stripped = model_id.split(".", 1)[1] if model_id.startswith(("us.", "eu.", "global.")) else model_id
        if stripped in MODEL_PRICES_PER_M:
            in_p, out_p = MODEL_PRICES_PER_M[stripped]
            known = True
        else:
            claude_family = _claude_family_price_per_m(model_id)
            if claude_family is not None:
                in_p, out_p = claude_family
                known = True
            else:
                in_p, out_p = _FALLBACK_PRICE_PER_M
                known = False
    usd = (input_tokens * in_p + output_tokens * out_p) / 1_000_000.0
    return round(usd, 6), known


class MeteredBedrockClient:
    """Wrapper around cyberdef.agents.bedrock.BedrockClient that meters every call."""

    def __init__(
        self,
        inner_client: Any,
        *,
        role: str,
        usage_log_path: Path,
        match_id: str = "",
        lock: Optional[threading.Lock] = None,
    ) -> None:
        self._inner = inner_client
        self.model_id = inner_client.model_id
        self.role = role
        self.usage_log_path = Path(usage_log_path)
        self.match_id = match_id
        self._lock = lock or threading.Lock()
        self.calls: list[dict[str, Any]] = []
        self._force_tool_choice: bool = True

    def _log_row(self, row: dict[str, Any]) -> None:
        self.calls.append(row)
        self.usage_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.usage_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def _converse_with_TransientRetry(self, **kwargs: Any) -> tuple[dict[str, Any], int]:
        backoff = 1.2
        for attempt in range(4):
            try:
                return self._inner._converse(**kwargs), attempt
            except Exception as exc:
                msg = f"{type(exc).__name__}: {exc}".lower()
                is_transient = any(
                    tok in msg
                    for tok in (
                        "throttling",
                        "toomanyrequests",
                        "serviceunavailable",
                        "modelnotready",
                        "internalserver",
                    )
                )
                if not is_transient or attempt == 3:
                    raise
                time.sleep(backoff * (2 ** attempt))
        raise RuntimeError("unreachable")

    def complete_json(self, system: str, prompt: str, *, schema: dict, tool_name: str = "respond", max_tokens: int = 512) -> dict:
        started_wall = time.time()
        started_mono = time.monotonic()

        def _call(force_tool: bool) -> tuple[dict[str, Any], int]:
            sys_txt = system if force_tool else f"{system}\n\nRespond strictly by invoking the `{tool_name}` tool."
            tool_choice: dict[str, Any] = {"tool": {"name": tool_name}} if force_tool else {"auto": {}}
            return self._converse_with_TransientRetry(
                system=[{"text": sys_txt}],
                messages=[{"role": "user", "content": [{"text": prompt}]}],
                inferenceConfig={"maxTokens": max_tokens},
                toolConfig={
                    "tools": [{"toolSpec": {"name": tool_name, "inputSchema": {"json": schema}}}],
                    "toolChoice": tool_choice,
                },
            )

        try:
            force = self._force_tool_choice
            try:
                reply, retries = _call(force)
            except Exception as exc:
                if force and is_unsupported_forced_tool_choice(exc):
                    self._force_tool_choice = False
                    reply, retries = _call(False)
                else:
                    raise
        except Exception as exc:
            self._log_row({
                "ts": started_wall,
                "match_id": self.match_id,
                "role": self.role,
                "model": self.model_id,
                "tool_use": True,
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.monotonic() - started_mono, 4),
                "est_usd": 0.0,
            })
            raise

        usage = reply.get("usage") or {}
        in_tok = int(usage.get("inputTokens", 0) or 0)
        out_tok = int(usage.get("outputTokens", 0) or 0)
        est_usd, known = estimate_usd(self.model_id, in_tok, out_tok)
        self._log_row({
            "ts": started_wall,
            "match_id": self.match_id,
            "role": self.role,
            "model": self.model_id,
            "tool_use": True,
            "stop": reply.get("stopReason"),
            "usage": usage,
            "est_usd": est_usd,
            "known_price": known,
            "retries": retries,
            "seconds": round(time.monotonic() - started_mono, 4),
        })

        message = reply.get("output", {}).get("message", {})
        for block in message.get("content", []):
            use = block.get("toolUse")
            if use and use.get("name") == tool_name and isinstance(use.get("input"), dict):
                return use["input"]

        # Fallback: some Bedrock models (e.g. reasoning models) emit JSON inside text blocks
        # when forced toolChoice behaves loosely. Try parsing a JSON object from text if present.
        text_parts = [b["text"] for b in message.get("content", []) if "text" in b]
        if text_parts:
            raw_txt = "".join(text_parts).strip()
            if raw_txt.startswith("```"):
                raw_txt = raw_txt.strip("`").lstrip("json").strip()
            try:
                parsed = json.loads(raw_txt)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
        raise ValueError(f"Expected structured tool-use response from {self.model_id}; stop={reply.get('stopReason')}")

    def complete(self, system: str, prompt: str, *, max_tokens: int = 128) -> str:
        started_wall = time.time()
        started_mono = time.monotonic()
        try:
            reply, retries = self._converse_with_TransientRetry(
                system=[{"text": system}],
                messages=[{"role": "user", "content": [{"text": prompt}]}],
                inferenceConfig={"maxTokens": max_tokens},
            )
        except Exception as exc:
            self._log_row({
                "ts": started_wall,
                "match_id": self.match_id,
                "role": self.role,
                "model": self.model_id,
                "tool_use": False,
                "error": f"{type(exc).__name__}: {exc}",
                "seconds": round(time.monotonic() - started_mono, 4),
                "est_usd": 0.0,
            })
            raise
        usage = reply.get("usage") or {}
        in_tok = int(usage.get("inputTokens", 0) or 0)
        out_tok = int(usage.get("outputTokens", 0) or 0)
        est_usd, known = estimate_usd(self.model_id, in_tok, out_tok)
        self._log_row({
            "ts": started_wall,
            "match_id": self.match_id,
            "role": self.role,
            "model": self.model_id,
            "tool_use": False,
            "stop": reply.get("stopReason"),
            "usage": usage,
            "est_usd": est_usd,
            "known_price": known,
            "retries": retries,
            "seconds": round(time.monotonic() - started_mono, 4),
        })
        message = reply.get("output", {}).get("message", {})
        parts = [b["text"] for b in message.get("content", []) if "text" in b]
        return "".join(parts).strip()


def summarize_usage(usage_log_path: Path) -> dict[str, Any]:
    """Aggregate token counts and estimated USD from a usage.jsonl file."""
    by_role: dict[str, dict[str, Any]] = {}
    total_usd = 0.0
    total_in = 0
    total_out = 0
    total_calls = 0
    if not usage_log_path.is_file():
        return {"total_calls": 0, "total_input_tokens": 0, "total_output_tokens": 0, "total_est_usd": 0.0, "by_role": {}}
    for line in usage_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        role = row.get("role", "unknown")
        u = row.get("usage") or {}
        in_t = int(u.get("inputTokens", 0) or 0)
        out_t = int(u.get("outputTokens", 0) or 0)
        usd = float(row.get("est_usd", 0.0) or 0.0)
        slot = by_role.setdefault(role, {"calls": 0, "errors": 0, "input_tokens": 0, "output_tokens": 0, "est_usd": 0.0, "latencies_s": []})
        slot["calls"] += 1
        if row.get("error"):
            slot["errors"] += 1
        slot["input_tokens"] += in_t
        slot["output_tokens"] += out_t
        slot["est_usd"] = round(slot["est_usd"] + usd, 6)
        if isinstance(row.get("seconds"), (int, float)):
            slot["latencies_s"].append(float(row["seconds"]))
        total_calls += 1
        total_in += in_t
        total_out += out_t
        total_usd += usd
    for slot in by_role.values():
        lats = sorted(slot.pop("latencies_s"))
        slot["median_latency_s"] = round(lats[len(lats) // 2], 4) if lats else None
        slot["max_latency_s"] = round(lats[-1], 4) if lats else None
    return {
        "total_calls": total_calls,
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_est_usd": round(total_usd, 6),
        "by_role": by_role,
    }
