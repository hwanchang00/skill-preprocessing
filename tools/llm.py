"""Shared client for the LLM server (any OpenAI-compatible endpoint; we use vLLM + DeepSeek-V4.1-Flash-1017).

The endpoint is described by one JSON file: $SPX_ENDPOINT, else serving/endpoint.json (copy
serving/endpoint.example.json). Fields:
    kind            "chat"
    base_url        e.g. "http://127.0.0.1:8041/v1"
    model           the served model name
    api_key | api_key_file | api_key_env     optional (default "EMPTY")
    sampling        request fields pinned for every call, e.g. {"temperature": 1.0, "top_p": 1.0}
    thinking_on / thinking_off               request fields that switch reasoning on / off for this model

    from tools.llm import Chat, run_jsonl, parse_json
    chat = Chat()
    text, meta = await chat.complete(messages, thinking=False, max_tokens=2048)
    await run_jsonl(items, worker, "out.jsonl", key="uid", concurrency=128)   # resumable
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import re
import time
from pathlib import Path

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
ENDPOINT = Path(os.environ.get("SPX_ENDPOINT") or ROOT / "serving" / "endpoint.json")


class BadRequest(Exception):
    """4xx from the server (e.g. prompt longer than max_model_len). Not retried."""


def endpoint(kind: str) -> dict:
    if not Path(ENDPOINT).exists():
        raise RuntimeError(f"no endpoint file at {ENDPOINT}: copy serving/endpoint.example.json to "
                           "serving/endpoint.json (or set SPX_ENDPOINT) and point it at your server")
    ep = json.loads(Path(ENDPOINT).read_text())
    if ep.get("kind", "chat") != kind:
        raise RuntimeError(f"endpoint kind is {ep.get('kind')!r}, need {kind!r}")
    if not ep.get("api_key"):
        if ep.get("api_key_file"):
            ep["api_key"] = Path(ep["api_key_file"]).expanduser().read_text().strip()
        elif ep.get("api_key_env"):
            ep["api_key"] = os.environ.get(ep["api_key_env"], "")
    ep["api_key"] = ep.get("api_key") or "EMPTY"
    ep.setdefault("sampling", {})
    ep.setdefault("thinking_on", {})
    ep.setdefault("thinking_off", {})
    return ep


class _Client:
    kind = ""

    def __init__(self, timeout: float = 3600, retries: int = 6):
        self.ep = endpoint(self.kind)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.retries = retries
        self._session: aiohttp.ClientSession | None = None

    async def _sess(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=self.timeout,
                                                  connector=aiohttp.TCPConnector(limit=0))
        return self._session

    async def post(self, path: str, payload: dict) -> dict:
        url = self.ep["base_url"] + path
        headers = {"Authorization": f"Bearer {self.ep['api_key']}"}
        err = ""
        for attempt in range(self.retries):
            try:
                s = await self._sess()
                async with s.post(url, json=payload, headers=headers) as r:
                    body = await r.text()
                    if r.status == 200:
                        return json.loads(body)
                    if 400 <= r.status < 500 and r.status != 429:
                        raise BadRequest(f"{r.status}: {body[:800]}")
                    err = f"{r.status}: {body[:300]}"
            except BadRequest:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError) as e:
                err = repr(e)
            await asyncio.sleep(min(90, 3 * 2 ** attempt) + random.random() * 3)
        raise RuntimeError(f"POST {path} failed after {self.retries} tries: {err}")

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()


class Chat(_Client):
    kind = "chat"

    async def complete(self, messages: list[dict], thinking: bool = False, max_tokens: int = 4096,
                       json_mode: bool = False, **extra) -> tuple[str, dict]:
        """Returns (content, meta). meta: finish_reason, usage, reasoning (thinking text), sec."""
        p = {"model": self.ep["model"], "messages": messages, "max_tokens": max_tokens,
             **self.ep["sampling"], **(self.ep["thinking_on"] if thinking else self.ep["thinking_off"]),
             **extra}
        if json_mode:
            p["response_format"] = {"type": "json_object"}
        t = time.time()
        r = await self.post("/chat/completions", p)
        ch = r["choices"][0]
        msg = ch.get("message") or {}
        meta = {"finish_reason": ch.get("finish_reason"), "usage": r.get("usage"),
                "reasoning": msg.get("reasoning_content") or msg.get("reasoning"),
                "sec": round(time.time() - t, 2)}
        return msg.get("content") or "", meta


_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


_ESC = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')


def _fix_escapes(s: str) -> str:
    """Double every backslash that does not start a valid JSON escape. Models copying code or LaTeX into a
    JSON string often leave a lone backslash before { or ( (both unparsable answers stored from S4 runs)."""
    return _ESC.sub(lambda m: m.group(0) if m.group(1) else "\\\\", s)


def _loads(s: str):
    try:
        return json.loads(s)
    except Exception:
        return json.loads(_fix_escapes(s), strict=False)   # only when the strict parse failed


def parse_json(text: str):
    """Parse a JSON object/array from model output (tolerates ```json fences, leading prose, raw control
    characters and invalid backslash escapes inside strings)."""
    text = (text or "").strip()
    for cand in [text, *[m.group(1).strip() for m in _FENCE.finditer(text)]]:
        try:
            return _loads(cand)
        except Exception:
            pass
    for open_c, close_c in (("{", "}"), ("[", "]")):
        i, j = text.find(open_c), text.rfind(close_c)
        if 0 <= i < j:
            try:
                return _loads(text[i:j + 1])
            except Exception:
                pass
    raise ValueError(f"no JSON in output: {text[:200]!r}")


async def run_jsonl(items: list[dict], worker, out_path, key: str, concurrency: int = 64,
                    progress_every: int = 200) -> dict:
    """Run `await worker(item) -> dict | None` over items with bounded concurrency, appending one JSON
    line per result to out_path. Items whose key is already in out_path are skipped (resume).
    Exceptions go to <out_path>.errors.jsonl and are NOT marked done, so a rerun retries them."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        with out.open() as fh:
            for line in fh:
                try:
                    done.add(json.loads(line)[key])
                except Exception:
                    pass
    todo = [it for it in items if it[key] not in done]
    sem, lock = asyncio.Semaphore(concurrency), asyncio.Lock()
    stats = {"todo": len(todo), "ok": 0, "err": 0}
    t0 = time.time()
    f = out.open("a", buffering=1)
    ferr = out.with_suffix(out.suffix + ".errors.jsonl").open("a", buffering=1)

    async def one(it):
        async with sem:
            try:
                rec, e = await worker(it), None
            except Exception as ex:  # noqa: BLE001
                rec, e = None, ex
        async with lock:
            if e is not None:
                stats["err"] += 1
                ferr.write(json.dumps({key: it[key], "error": repr(e)[:1000], "t": time.time()}) + "\n")
            elif rec is not None:
                rec.setdefault(key, it[key])
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                stats["ok"] += 1
            n = stats["ok"] + stats["err"]
            if n % progress_every == 0:
                print(f"[run_jsonl] {n}/{len(todo)} ok={stats['ok']} err={stats['err']} "
                      f"{time.time() - t0:.0f}s", flush=True)

    await asyncio.gather(*(one(it) for it in todo))
    f.close()
    ferr.close()
    stats["sec"] = round(time.time() - t0, 1)
    return stats
