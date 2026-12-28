"""Sessões do broker: plano proxy (Tor) e plano L3 (gateways VPN).

O estado vive em memória no processo, com store opcional (ex.: Redis) para persistir e compartilhar
sessões entre réplicas do broker. O audit log registra toda a atividade.
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field, fields
from typing import Any, Literal

from .geo_options import pref_label

log = logging.getLogger("egress.sessions")

Plane = Literal["proxy", "l3"]


class SessionError(ValueError):
    pass


@dataclass
class Session:
    id: str
    plane: Plane
    label: str = ""
    created_at: float = field(default_factory=time.time)
    last_used_at: float = 0.0
    generation: int = 1
    isolation_user: str = ""
    isolation_password: str = ""
    gateway: str | None = None
    # Fase 3: nome do proxy SOCKS5 estático para sessões proxy (None = Tor)
    upstream: str | None = None
    # Fase 4: preferência de localização da saída (None = qualquer/tudo)
    exit_pref: dict[str, Any] | None = None
    # pools compatíveis com a preferência (usados na rotação; vazio = pool padrão)
    gateway_pool: list[str] = field(default_factory=list)
    upstream_pool: list[str] = field(default_factory=list)
    requests: int = 0
    last_target: str | None = None
    last_exit: dict[str, Any] | None = None
    # Fase 4A: engajamento ativo no momento da criação (agrupa escopo/sessões/relatório)
    engagement_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Visão pública da sessão (API/MCP) — sem credenciais de isolamento."""
        return {
            "id": self.id,
            "plane": self.plane,
            "label": self.label,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "generation": self.generation,
            "gateway": self.gateway,
            "upstream": self.upstream,
            "exit_pref": self.exit_pref,
            "exit_label": pref_label(self.exit_pref),
            "requests": self.requests,
            "last_target": self.last_target,
            "last_exit": self.last_exit,
            "engagement_id": self.engagement_id,
        }

    def to_state(self) -> dict[str, Any]:
        """Estado completo (inclui credenciais de isolamento) — usado só no store de sessões."""
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_state(cls, data: dict[str, Any]) -> "Session":
        if not isinstance(data, dict):
            raise ValueError("estado de sessão inválido")
        plane = data.get("plane")
        if plane not in ("proxy", "l3"):
            raise ValueError("plane inválido no estado da sessão")
        sid = data.get("id")
        if not isinstance(sid, str) or not sid:
            raise ValueError("id inválido no estado da sessão")
        session = cls(
            id=sid,
            plane=plane,  # type: ignore[arg-type]
            label=str(data.get("label") or ""),
            created_at=float(data.get("created_at") or time.time()),
            last_used_at=float(data.get("last_used_at") or 0.0),
            generation=int(data.get("generation") or 1),
            isolation_user=str(data.get("isolation_user") or ""),
            isolation_password=str(data.get("isolation_password") or ""),
            gateway=data.get("gateway") or None,
            upstream=(str(data.get("upstream")).strip().lower() or None) if data.get("upstream") else None,
            exit_pref=dict(data["exit_pref"]) if isinstance(data.get("exit_pref"), dict) else None,
            gateway_pool=[str(x) for x in data.get("gateway_pool") or [] if x],
            upstream_pool=[str(x).strip().lower() for x in data.get("upstream_pool") or [] if x],
            requests=int(data.get("requests") or 0),
            last_target=data.get("last_target") or None,
            last_exit=data.get("last_exit") if isinstance(data.get("last_exit"), dict) else None,
            engagement_id=str(data.get("engagement_id")).strip() or None if data.get("engagement_id") else None,
        )
        return session


def _apply_state(target: Session, source: Session) -> None:
    """Copia o estado de ``source`` para ``target`` preservando a identidade do objeto local."""
    for f in fields(Session):
        setattr(target, f.name, getattr(source, f.name))


class SessionManager:
    """Sessões em memória + store opcional (duck-typed: save/delete/load/load_all)."""

    def __init__(
        self,
        gateways: list[str] | None = None,
        store: Any = None,
        default_ttl: float = 0.0,
        static_upstreams: list[str] | None = None,
    ) -> None:
        self.gateways: list[str] = list(gateways or [])
        self.static_upstreams: list[str] = list(static_upstreams or [])
        self.store = store
        self.default_ttl = max(0.0, float(default_ttl or 0.0))
        # filtro opcional de saúde dos proxies estáticos (lista -> lista); ex.: remove unhealthy
        self.upstream_health: Any = None
        self._sessions: dict[str, Session] = {}
        self._last_store_error_log = 0.0

    # ------------------------------------------------------------ store helpers
    def _store_error(self, action: str, exc: Exception) -> None:
        now = time.time()
        if now - self._last_store_error_log > 60.0:
            self._last_store_error_log = now
            log.warning("falha no store de sessões (%s): %s — seguindo em memória", action, exc)

    def _persist(self, session: Session) -> None:
        if self.store is None:
            return
        try:
            self.store.save(session, self.default_ttl)
        except Exception as exc:  # store fora do ar não derruba o broker
            self._store_error("save", exc)

    def _delete(self, session_id: str) -> None:
        if self.store is None:
            return
        try:
            self.store.delete(session_id)
        except Exception as exc:
            self._store_error("delete", exc)

    def _load_one(self, session_id: str) -> Session | None:
        if self.store is None:
            return None
        try:
            remote = self.store.load(session_id)
        except Exception as exc:
            self._store_error("load", exc)
            # store fora do ar: degrada para a cópia local (se houver) em vez de perder a sessão
            return self._sessions.get(session_id)
        if not isinstance(remote, Session):
            return None
        local = self._sessions.get(session_id)
        if local is not None:
            # última escrita vence (last_used_at; generation desempata rotações no mesmo instante)
            if (remote.last_used_at, remote.generation) >= (local.last_used_at, local.generation):
                _apply_state(local, remote)
            return local
        self._sessions[remote.id] = remote
        return remote

    def sync(self) -> None:
        """Sincroniza com o store (se houver): traz mudanças de outras réplicas e remove fechadas."""
        if self.store is None:
            return
        try:
            remote_list = self.store.load_all()
        except Exception as exc:
            self._store_error("load_all", exc)
            return
        if not isinstance(remote_list, list):
            return
        remote = {s.id: s for s in remote_list if isinstance(s, Session)}
        for sid, rs in remote.items():
            local = self._sessions.get(sid)
            if local is None:
                self._sessions[sid] = rs
            elif (rs.last_used_at, rs.generation) >= (local.last_used_at, local.generation):
                _apply_state(local, rs)
        for sid in list(self._sessions):
            if sid not in remote:
                self._sessions.pop(sid, None)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _new_isolation(session_id: str, generation: int) -> tuple[str, str]:
        # credenciais SOCKS arbitrárias: o Tor usa (user, pass) como chave de isolamento
        # de circuito (IsolateSOCKSAuth). A autenticação real é feita pelo broker.
        username = f"egress-{session_id}-g{generation}"
        password = secrets.token_hex(12)
        return username, password

    def _pick_gateway(self, gateway: str | None, pool: list[str] | None = None) -> str | None:
        allowed = list(pool) if pool else self.gateways
        if not allowed:
            return None
        if gateway:
            if gateway not in allowed:
                raise SessionError(
                    f"gateway desconhecido ou incompatível com a preferência: {gateway!r} "
                    f"(disponíveis: {', '.join(allowed)})"
                )
            return gateway
        return allowed[0]

    # ------------------------------------------------------------------- CRUD
    def create(
        self,
        plane: str = "proxy",
        label: str = "",
        gateway: str | None = None,
        upstream: str | None = None,
        exit_pref: dict[str, Any] | None = None,
        gateway_pool: list[str] | None = None,
        upstream_pool: list[str] | None = None,
        engagement_id: str | None = None,
    ) -> Session:
        if plane not in ("proxy", "l3"):
            raise SessionError("plane deve ser 'proxy' ou 'l3'")
        upstream = (str(upstream).strip().lower() or None) if upstream else None
        if upstream and plane != "proxy":
            raise SessionError("upstream SOCKS5 estático só é suportado em sessões proxy")
        if upstream and upstream not in self.static_upstreams:
            raise SessionError(
                f"egress estático desconhecido: {upstream!r} (disponíveis: {', '.join(self.static_upstreams) or 'nenhum'})"
            )
        label = (label or "").strip()[:80]
        session_id = secrets.token_hex(4)  # 8 hex chars
        while session_id in self._sessions:
            session_id = secrets.token_hex(4)

        now = time.time()
        if exit_pref is not None and not isinstance(exit_pref, dict):
            raise SessionError("exit_pref inválido")
        session = Session(  # type: ignore[arg-type]
            id=session_id,
            plane=plane,
            label=label,
            last_used_at=now,
            upstream=upstream,
            exit_pref=dict(exit_pref) if exit_pref else None,
            engagement_id=(str(engagement_id).strip() or None) if engagement_id else None,
        )
        if plane == "proxy":
            if upstream_pool:
                pool = [str(x).strip().lower() for x in upstream_pool if str(x).strip().lower() in self.static_upstreams]
                if pool:
                    session.upstream_pool = list(dict.fromkeys(pool))
            session.isolation_user, session.isolation_password = self._new_isolation(
                session_id, session.generation
            )
        else:
            if gateway_pool is not None:
                pool = [g for g in gateway_pool if g in self.gateways]
                if not pool:
                    raise SessionError("nenhum gateway L3 compatível com a preferência de saída")
                session.gateway_pool = list(dict.fromkeys(pool))
            chosen = self._pick_gateway(gateway, pool=session.gateway_pool or None)
            if chosen is None:
                raise SessionError(
                    "nenhum gateway L3 configurado (suba gw-1/toolbox-1 com --profile vpn e defina GATEWAY_SLOTS)"
                )
            session.gateway = chosen
        self._sessions[session_id] = session
        self._persist(session)
        return session

    def get(self, session_id: str) -> Session | None:
        if self.store is not None:
            # com store compartilhado, sempre busca a versão mais nova (outra réplica pode ter
            # rotacionado/fechado); se o store estiver fora do ar, _load_one devolve a cópia local.
            session = self._load_one(session_id)
            if session is None:
                self._sessions.pop(session_id, None)
            return session
        return self._sessions.get(session_id)

    def require(self, session_id: str) -> Session:
        session = self.get(session_id)
        if session is None:
            raise SessionError(f"sessão não encontrada: {session_id!r}")
        return session

    def list(self) -> list[Session]:
        self.sync()
        return sorted(self._sessions.values(), key=lambda s: s.created_at, reverse=True)

    def close(self, session_id: str) -> bool:
        removed = self._sessions.pop(session_id, None) is not None
        if not removed and self.store is not None:
            removed = self._load_one(session_id) is not None
            self._sessions.pop(session_id, None)
        if removed:
            self._delete(session_id)
        return removed

    def rotate(self, session_id: str) -> Session:
        # se o store tem uma versão mais nova (ex.: rotate feito por outra réplica), aplica antes
        if self.store is not None:
            self._load_one(session_id)
        session = self.require(session_id)
        if session.plane == "proxy":
            session.generation += 1
            session.isolation_user, session.isolation_password = self._new_isolation(
                session.id, session.generation
            )
            if session.upstream:
                pool = session.upstream_pool or self.static_upstreams
                if self.upstream_health is not None and pool:
                    try:
                        pool = list(self.upstream_health(pool))
                    except Exception:
                        pass
                if not pool:
                    raise SessionError("nenhum egress estático saudável compatível com a preferência")
                current = session.upstream
                if current in pool:
                    session.upstream = pool[(pool.index(current) + 1) % len(pool)]
                else:
                    session.upstream = pool[0]
        else:
            pool = session.gateway_pool or self.gateways
            if not pool:
                raise SessionError("nenhum gateway L3 configurado")
            if len(pool) < 2:
                raise SessionError(
                    "rotação L3 exige pelo menos dois gateways compatíveis com a preferência; "
                    "cada gateway precisa de um perfil VPN próprio"
                )
            current = session.gateway or pool[0]
            idx = pool.index(current) if current in pool else -1
            session.gateway = pool[(idx + 1) % len(pool)]
            session.generation += 1
        session.last_exit = None
        session.last_used_at = time.time()
        self._persist(session)
        return session

    def touch(self, session: Session) -> None:
        """Marca a sessão como usada agora (reinicia o contador de inatividade)."""
        session.last_used_at = time.time()
        self._persist(session)

    def expire_idle(self, ttl_seconds: float, now: float | None = None) -> list[Session]:
        """Remove e retorna as sessões inativas há >= ``ttl_seconds`` (0/negativo desativa)."""
        if not ttl_seconds or ttl_seconds <= 0:
            return []
        if self.store is not None:
            self.sync()  # sessões criadas/usadas em outra réplica também entram na expiração
        current = time.time() if now is None else now
        expired: list[Session] = []
        for sid, session in list(self._sessions.items()):
            last = session.last_used_at or session.created_at
            if current - last >= ttl_seconds:
                expired.append(self._sessions.pop(sid))
                self._delete(sid)
        expired.sort(key=lambda s: s.created_at)
        return expired

    def gateway_slot(self, session: Session) -> int:
        if session.plane != "l3" or not session.gateway:
            raise SessionError("sessão não é do plano L3")
        prefix, _, slot = session.gateway.partition("-")
        if prefix != "gw" or not slot.isdigit():
            raise SessionError(f"gateway inválido: {session.gateway!r}")
        return int(slot)
