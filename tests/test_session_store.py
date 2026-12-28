from __future__ import annotations

import time

from egress.session_store import RedisSessionStore, make_session_store, mask_url
from egress.sessions import Session, SessionError, SessionManager


class FakeStore:
    """Store em memória que serializa/desserializa como o Redis (simula réplicas compartilhando sessões)."""

    def __init__(self) -> None:
        self.items: dict[str, str] = {}
        self.ttls: dict[str, float] = {}

    def save(self, session: Session, ttl_seconds: float = 0.0) -> None:
        import json

        self.items[session.id] = json.dumps(session.to_state())
        self.ttls[session.id] = ttl_seconds

    def delete(self, session_id: str) -> None:
        self.items.pop(session_id, None)

    def load(self, session_id: str) -> Session | None:
        import json

        raw = self.items.get(session_id)
        return Session.from_state(json.loads(raw)) if raw else None

    def load_all(self) -> list[Session]:
        import json

        return [Session.from_state(json.loads(raw)) for raw in self.items.values()]


def test_session_state_roundtrip():
    s = Session(id="abcd1234", plane="l3", label="x", gateway="gw-2", generation=3, last_used_at=123.0)
    st = s.to_state()
    assert st["isolation_password"] == "" and st["gateway"] == "gw-2"
    s2 = Session.from_state(st)
    assert s2 == s
    assert "isolation_password" not in s.to_dict()  # visão pública não vaza credenciais
    for bad in ({}, {"id": "x", "plane": "udp"}, {"id": "", "plane": "proxy"}, "nope"):
        try:
            Session.from_state(bad)  # type: ignore[arg-type]
            raise AssertionError("deveria rejeitar")
        except ValueError:
            pass


def test_two_managers_share_sessions_through_store():
    store = FakeStore()
    mgr1 = SessionManager(["gw-1", "gw-2"], store=store, default_ttl=7200)
    mgr2 = SessionManager(["gw-1", "gw-2"], store=store, default_ttl=7200)

    s = mgr1.create("proxy", "compartilhada")
    assert s.id in store.items and store.ttls[s.id] == 7200
    # réplica 2 enxerga a sessão criada pela réplica 1
    assert [x.id for x in mgr2.list()] == [s.id]
    seen_by_2 = mgr2.require(s.id)
    assert seen_by_2.isolation_user == s.isolation_user and seen_by_2.generation == 1

    # réplica 2 rotaciona (novo circuito) → réplica 1 sincroniza e vê a nova geração
    rotated = mgr2.rotate(s.id)
    assert rotated.generation == 2
    mgr1.sync()
    assert mgr1.require(s.id).generation == 2
    assert mgr1.require(s.id).isolation_user == rotated.isolation_user

    # l3: réplica 2 alterna o gateway → réplica 1 enxerga
    l3 = mgr1.create("l3", "l3-shared")
    assert l3.gateway == "gw-1"
    mgr2.rotate(l3.id)
    mgr1.sync()
    assert mgr1.require(l3.id).gateway == "gw-2"

    # fechar em uma réplica remove na outra
    assert mgr2.close(s.id) is True
    assert s.id not in store.items
    mgr1.sync()
    assert mgr1.get(s.id) is None

    # get em réplica que ainda não sincronizou carrega direto do store
    mgr3 = SessionManager(["gw-1", "gw-2"], store=store, default_ttl=7200)
    assert mgr3.get(l3.id) is not None and mgr3.require(l3.id).gateway == "gw-2"


def test_touch_and_expire_persist_to_store():
    store = FakeStore()
    mgr = SessionManager([], store=store, default_ttl=600)
    s = mgr.create("proxy")
    mgr.touch(s)
    assert store.load(s.id) is not None
    s.last_used_at = time.time() - 1000
    store.save(s, 600)
    expired = mgr.expire_idle(600)
    assert [x.id for x in expired] == [s.id]
    assert store.load(s.id) is None
    assert mgr.list() == []


def test_store_failures_do_not_break_manager():
    class BrokenStore:
        def save(self, *a, **k):
            raise RuntimeError("redis down")

        def delete(self, *a, **k):
            raise RuntimeError("redis down")

        def load(self, *a, **k):
            raise RuntimeError("redis down")

        def load_all(self, *a, **k):
            raise RuntimeError("redis down")

    mgr = SessionManager([], store=BrokenStore(), default_ttl=600)
    s = mgr.create("proxy")  # não explode mesmo com store fora do ar
    assert mgr.get(s.id) is s
    assert [x.id for x in mgr.list()] == [s.id]
    assert mgr.rotate(s.id).generation == 2
    assert mgr.close(s.id) is True
    assert mgr.get(s.id) is None


def test_redis_store_config_and_unavailable():
    assert make_session_store("") is None
    assert make_session_store(None) is None
    assert mask_url("redis://user:secret@redis:6379/0") == "redis://user:***@redis:6379/0"
    assert mask_url("redis://redis:6379/0") == "redis://redis:6379/0"
    # porta fechada: não levanta exceção; fica indisponível e opera como no-op
    store = make_session_store("redis://127.0.0.1:1/0")
    assert isinstance(store, RedisSessionStore)
    assert store.available is False
    info = store.info()
    assert info["enabled"] is True and info["connected"] is False
    s = Session(id="deadbeef", plane="proxy", isolation_user="u", isolation_password="p")
    store.save(s, 60)
    assert store.load("deadbeef") is None and store.load_all() == []
    store.delete("deadbeef")
    assert store.ping() is False


def test_get_refreshes_from_store_without_explicit_sync():
    """Réplica com cópia local antiga precisa enxergar rotate/close feitos em outra réplica via get()."""
    store = FakeStore()
    mgr1 = SessionManager(["gw-1", "gw-2"], store=store, default_ttl=7200)
    mgr2 = SessionManager(["gw-1", "gw-2"], store=store, default_ttl=7200)
    s = mgr1.create("proxy", "sync-on-get")
    # mgr2 carrega a sessão localmente (fica com generation 1 em cache)
    local_copy = mgr2.get(s.id)
    assert local_copy is not None and local_copy.generation == 1
    first_user = local_copy.isolation_user
    # mgr1 rotaciona → nova geração/credenciais no store
    rotated = mgr1.rotate(s.id)
    assert rotated.generation == 2 and rotated.isolation_user != first_user
    # sem chamar list()/sync(), o get() de mgr2 já devolve a versão nova
    fresh = mgr2.get(s.id)
    assert fresh is local_copy  # preserva a identidade local, mas com estado atualizado
    assert fresh.generation == 2 and fresh.isolation_user == rotated.isolation_user
    # mgr1 fecha → mgr2 deixa de enxergar a sessão (mesmo com cópia local)
    assert mgr1.close(s.id) is True
    assert mgr2.get(s.id) is None
    try:
        mgr2.rotate(s.id)
        raise AssertionError("não deveria rotacionar sessão fechada")
    except SessionError:
        pass
