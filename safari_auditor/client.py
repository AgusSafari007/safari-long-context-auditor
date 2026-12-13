"""SubQ Savant client (OpenAI-compatible chat completions, stdlib only).

The API key is read from the SUBQ_API_KEY environment variable, or from an
env file passed explicitly. It is never printed, logged, or written anywhere
by this module.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

DEFAULT_BASE_URL = "https://api.subq.ai/v1"
DEFAULT_MODEL = "subq-savant-latest"


class SubQError(RuntimeError):
    pass


@dataclass
class ChatResult:
    content: str
    model: str
    usage: dict
    raw: dict


def load_env_file(path: str | Path) -> dict[str, str]:
    """Parse KEY=VALUE lines from an env file (comments and blanks skipped)."""
    values: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


class SubQClient:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str = DEFAULT_MODEL,
        timeout: int = 600,
        max_retries: int = 3,
    ):
        self.api_key = api_key or os.environ.get("SUBQ_API_KEY", "")
        if not self.api_key:
            raise SubQError(
                "SUBQ_API_KEY is not set. Export it or pass --env-file."
            )
        self.base_url = (base_url or os.environ.get("SUBQ_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries

    @classmethod
    def from_env_file(cls, env_file: str | Path, **kwargs) -> "SubQClient":
        values = load_env_file(env_file)
        return cls(
            api_key=values.get("SUBQ_API_KEY") or None,
            base_url=values.get("SUBQ_BASE_URL") or None,
            **kwargs,
        )

    def chat(
        self, prompt: str, temperature: float | None = None, stream: bool = True
    ) -> ChatResult:
        # Streaming by default: a whole-repo prompt can take minutes to
        # generate over, and a silent non-streaming connection gets dropped
        # by proxies long before the answer is ready.
        payload: dict = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": stream,
        }
        if stream:
            payload["stream_options"] = {"include_usage": True}
        # Savant currently accepts only temperature=1; omit unless asked.
        if temperature is not None:
            payload["temperature"] = temperature
        body = json.dumps(payload).encode("utf-8")
        url = f"{self.base_url}/chat/completions"

        last_error: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            request = urllib.request.Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                    if stream:
                        return self._read_stream(resp)
                    raw = json.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")[:500]
                last_error = SubQError(f"HTTP {exc.code}: {detail}")
                if exc.code in (400, 401, 403, 404):
                    raise last_error from exc
            except (urllib.error.URLError, TimeoutError, OSError,
                    json.JSONDecodeError) as exc:
                # OSError covers RemoteDisconnected/ConnectionResetError,
                # which can escape urlopen unwrapped on long generations.
                last_error = SubQError(f"request failed: {exc}")
            if attempt < self.max_retries:
                time.sleep(min(30, 2 ** attempt))
        else:
            raise last_error or SubQError("request failed")

        try:
            content = raw["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise SubQError(f"unexpected response shape: {str(raw)[:300]}") from exc
        return ChatResult(
            content=content or "",
            model=raw.get("model", self.model),
            usage=raw.get("usage", {}) or {},
            raw=raw,
        )

    def _read_stream(self, resp) -> ChatResult:
        """Consume an OpenAI-style SSE stream into one ChatResult."""
        parts: list[str] = []
        usage: dict = {}
        model = self.model
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            model = chunk.get("model", model)
            if chunk.get("usage"):
                usage = chunk["usage"]
            choices = chunk.get("choices") or []
            if choices:
                delta = choices[0].get("delta") or {}
                if delta.get("content"):
                    parts.append(delta["content"])
        content = "".join(parts)
        if not content:
            raise SubQError("stream ended with no content")
        return ChatResult(content=content, model=model, usage=usage, raw={})
