"""Token bucket em memória por chave (sessão, alvo)."""

from __future__ import annotations

import time
from dataclasses import dataclass

DEFAULT_RATE_RPS = 2.0
DEFAULT_BURST = 5
MAX_KEYS = 10_000


@dataclass
class _Bucket:
    tokens: float
    last: float


class RateLimiter:
    def __init__(self, clock=time.monotonic, shared=None) -> None:
        self._clock = clock
        self._buckets: dict[str, _Bucket] = {}
        # store opcional (Redis) com rate_limit_allow → token bucket compartilhado entre réplicas
        self._shared = shared
        self.shared_hits = 0
        self.fallback_hits = 0

    def allow(self, key: str, rate_rps: float = DEFAULT_RATE_RPS, burst: int = DEFAULT_BURST) -> bool:
        shared_fn = getattr(self._shared, "rate_limit_allow", None) if self._shared is not None else None
        if shared_fn is not None:
            try:
                result = shared_fn(key, rate_rps, burst)
            except Exception:
                result = None
            if result is not None:
                self.shared_hits += 1
                return bool(result)
            self.fallback_hits += 1
        now = self._clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= MAX_KEYS:
                self._prune(now, rate_rps)
            bucket = _Bucket(tokens=float(burst), last=now)
            self._buckets[key] = bucket
        else:
            elapsed = max(0.0, now - bucket.last)
            bucket.tokens = min(float(burst), bucket.tokens + elapsed * rate_rps)
            bucket.last = now
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True
        return False

    def _prune(self, now: float, rate_rps: float) -> None:
        # remove buckets que já estariam cheios; se não houver, limpa metade mais antiga
        stale = [
            k for k, b in self._buckets.items()
            if now - b.last > 60 and b.tokens >= 1.0
        ]
        for k in stale:
            self._buckets.pop(k, None)
        if len(self._buckets) >= MAX_KEYS:
            for k, _ in sorted(self._buckets.items(), key=lambda kv: kv[1].last)[: MAX_KEYS // 2]:
                self._buckets.pop(k, None)

    def reset(self) -> None:
        self._buckets.clear()
