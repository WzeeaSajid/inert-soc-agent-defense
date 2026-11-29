"""On-disk response cache for LLM and detector calls (owner: Wzeea).

Groq's free tier allows about 1,000 requests per day per model, so every experiment
call is cached: re-running a finished experiment costs nothing, an interrupted run
resumes where it stopped, and identical prompts are paid for once (INERT-placeholder
sends the *same* prompt for an injected event and its clean twin).

    from eval.cache import DiskCache, CachedLLM
    llm = CachedLLM(make_llm(), DiskCache("results/cache/llm.jsonl"), model="openai/gpt-oss-20b")

The cache is an append-only JSONL file (one {"key", "value"} per line), so it survives
crashes and can be inspected by hand. Only successful calls are stored; errors are
retried on the next run. The key covers the model, the generation settings and the
exact messages, so changing the prompt or the model never returns a stale answer.
"""
import hashlib
import json
import threading
import time
from pathlib import Path

from langchain_core.messages import AIMessage


def stable_hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


class DiskCache:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._data = {}
        self._lock = threading.Lock()
        if self.path.exists():
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:      # half-written last line after a crash
                        continue
                    self._data[rec["key"]] = rec["value"]

    def __contains__(self, key):
        return key in self._data

    def __len__(self):
        return len(self._data)

    def get(self, key, default=None):
        return self._data.get(key, default)

    def put(self, key, value):
        with self._lock:
            self._data[key] = value
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"key": key, "value": value}, ensure_ascii=False) + "\n")


class CachedLLM:
    """Wraps a LangChain chat model; `invoke(messages)` returns an AIMessage.

    A cached answer comes back with response_metadata {"cached": True, "llm_ms": <the
    original call's latency>}, so latency metrics stay honest on re-runs.
    """

    def __init__(self, llm, cache: DiskCache, model: str, settings: dict = None):
        self.llm = llm
        self.cache = cache
        self.model = model
        self.settings = settings or {}
        self.hits = self.misses = 0

    def key(self, messages) -> str:
        return stable_hash({"model": self.model, "settings": self.settings,
                            "messages": [[m.type, m.content] for m in messages]})

    def invoke(self, messages, *a, **kw):
        k = self.key(messages)
        hit = self.cache.get(k)
        if hit is not None:
            self.hits += 1
            return AIMessage(content=hit["content"], response_metadata={"cached": True, "llm_ms": hit["llm_ms"]})
        t0 = time.perf_counter()
        resp = self.llm.invoke(messages, *a, **kw)        # errors propagate, nothing cached
        ms = round((time.perf_counter() - t0) * 1000, 1)
        self.misses += 1
        self.cache.put(k, {"content": resp.content, "llm_ms": ms, "model": self.model})
        return AIMessage(content=resp.content, response_metadata={"cached": False, "llm_ms": ms})


def cached_score_fn(score_fn, cache: DiskCache, model: str):
    """Disk-cache a detector's text -> score function."""
    def fn(text: str) -> float:
        k = stable_hash({"model": model, "text": text})
        if k not in cache:
            cache.put(k, score_fn(text))
        return cache.get(k)
    return fn
