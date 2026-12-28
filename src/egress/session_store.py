"""Store opcional de sessões em Redis (persistência entre restarts e réplicas do broker).

Ativado por ``REDIS_URL`` (ex.: ``redis://redis:6379/0``). Sem a variável, o egress continua 100%
em memória. As chaves são ``egress:session:<id>`` com JSON do estado completo da sessão
(inclui credenciais de isolamento) e EXPIRE igual a ``SESSION_TTL_SECONDS`` renovado a cada uso.
Se o Redis estiver configurado mas inacessível, o broker registra o erro e segue em memória.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .sessions import Session

log = logging.getLogger("egress.session_store")

PREFIX = "egress:session:"
RATE_PREFIX = "egress:ratelimit:"
BURN_KEY = "egress:burnlist"

_RATE_LUA = """
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil or ts == nil then
  tokens = burst
  ts = now
end
local elapsed = math.max(0, now - ts)
tokens = math.min(burst, tokens + elapsed * rate)
local allowed = 0
if tokens >= 1.0 then
  tokens = tokens - 1.0
  allowed = 1
end
redis.call('HSET', key, 'tokens', tokens, 'ts', now)
local ttl = math.ceil(((burst / math.max(rate, 0.001)) + 5) * 1000)
redis.call('PEXPIRE', key, ttl)
return allowed
"""


def mask_url(url: str) -> str:
    """Esconde a senha da URL do Redis para logs."""
    try:
        parts = urlsplit(url)
        if parts.password:
            host = parts.hostname or ""
            if parts.port:
                host = f"{host}:{parts.port}"
            netloc = f"{parts.username}:***@{host}" if parts.username else host
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return url


def make_session_store(url: str | None) -> Any:
    """Retorna RedisSessionStore se ``url`` estiver definido, senão None (memória)."""
    if not url or not str(url).strip():
        return None
    return RedisSessionStore(str(url).strip())


class RedisSessionStore:
    def __init__(self, url: str, prefix: str = PREFIX, socket_timeout: float = 2.0) -> None:
        self.url = mask_url(url)
        self.prefix = prefix
        self._r: Any = None
        self.last_error: str | None = None
        try:
            import redis  # type: ignore
        except Exception as exc:  # pragma: no cover - dependência declarada no pyproject
            self.last_error = f"pacote redis não instalado: {exc}"
            log.error("Redis desativado: %s", self.last_error)
            return
        try:
            self._r = redis.Redis.from_url(
                url,
                socket_timeout=socket_timeout,
                socket_connect_timeout=socket_timeout,
                decode_responses=True,
            )
            self._r.ping()
            log.info("Redis de sessões conectado (%s)", self.url)
        except Exception as exc:
            self.last_error = str(exc)
            self._r = None
            log.error(
                "não foi possível conectar ao Redis (%s): %s — sessões ficarão somente em memória",
                self.url,
                exc,
            )

    @property
    def available(self) -> bool:
        return self._r is not None

    def info(self) -> dict[str, Any]:
        return {"enabled": True, "connected": self.available, "url": self.url, "error": self.last_error}

    def _key(self, session_id: str) -> str:
        return f"{self.prefix}{session_id}"

    def save(self, session: Session, ttl_seconds: float = 0.0) -> None:
        if self._r is None:
            return
        key = self._key(session.id)
        pipe = self._r.pipeline()
        pipe.set(key, json.dumps(session.to_state(), ensure_ascii=False))
        if ttl_seconds and ttl_seconds > 0:
            pipe.expire(key, max(60, int(ttl_seconds)))
        else:
            pipe.persist(key)
        pipe.execute()

    def delete(self, session_id: str) -> None:
        if self._r is not None:
            self._r.delete(self._key(session_id))

    @staticmethod
    def _decode(raw: Any) -> Session | None:
        if not raw:
            return None
        try:
            return Session.from_state(json.loads(raw))
        except Exception:
            return None

    def load(self, session_id: str) -> Session | None:
        if self._r is None:
            return None
        return self._decode(self._r.get(self._key(session_id)))

    def load_all(self) -> list[Session]:
        if self._r is None:
            return []
        out: list[Session] = []
        for key in self._r.scan_iter(match=f"{self.prefix}*", count=200):
            session = self._decode(self._r.get(key))
            if session is not None:
                out.append(session)
        return out

    def ping(self) -> bool:
        if self._r is None:
            return False
        try:
            self._r.ping()
            return True
        except Exception:
            return False

    # -------------------------------------------- Fase 4A: rate limit compartilhado
    def rate_limit_allow(self, key: str, rate_rps: float, burst: int) -> bool | None:
        """Token bucket atômico no Redis (compartilhado entre réplicas). None se Redis indisponível."""
        if self._r is None:
            return None
        try:
            import time as _time

            result = self._r.eval(
                _RATE_LUA,
                1,
                f"{RATE_PREFIX}{key}",
                float(rate_rps),
                int(burst),
                _time.time(),
            )
            return bool(int(result))
        except Exception as exc:
            self.last_error = str(exc)
            return None

    # -------------------------------------------- Fase 4A: burnlist compartilhada
    @staticmethod
    def _burn_member(host: str, exit_ip: str) -> str:
        return f"{(host or '').strip().lower().rstrip('.')}|{str(exit_ip).strip()}"

    def burn_exit(self, host: str, exit_ip: str, ttl_seconds: float) -> bool:
        if self._r is None:
            return False
        try:
            now = __import__("time").time()
            member = self._burn_member(host, exit_ip)
            pipe = self._r.pipeline()
            pipe.zadd(BURN_KEY, {member: now + float(ttl_seconds)})
            pipe.zremrangebyscore(BURN_KEY, "-inf", now)
            pipe.execute()
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def is_burned(self, host: str, exit_ip: str) -> bool | None:
        if self._r is None:
            return None
        try:
            now = __import__("time").time()
            score = self._r.zscore(BURN_KEY, self._burn_member(host, exit_ip))
            return bool(score is not None and float(score) > now)
        except Exception as exc:
            self.last_error = str(exc)
            return None

    def burned_count(self) -> int | None:
        if self._r is None:
            return None
        try:
            now = __import__("time").time()
            pipe = self._r.pipeline()
            pipe.zremrangebyscore(BURN_KEY, "-inf", now)
            pipe.zcard(BURN_KEY)
            _, count = pipe.execute()
            return int(count or 0)
        except Exception as exc:
            self.last_error = str(exc)
            return None

    def prune_burned(self) -> bool:
        if self._r is None:
            return False
        try:
            self._r.zremrangebyscore(BURN_KEY, "-inf", __import__("time").time())
            return True
        except Exception:
            return False
