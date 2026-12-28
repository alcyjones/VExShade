from __future__ import annotations

import time

import pytest

from egress.sessions import SessionError, SessionManager


def test_proxy_session_isolation_rotation():
    mgr = SessionManager(["gw-1", "gw-2"])
    s = mgr.create("proxy", label="engajamento")
    assert s.plane == "proxy" and len(s.id) == 8 and s.gateway is None
    first_user, first_pass = s.isolation_user, s.isolation_password
    assert s.id in first_user and "-g1" in first_user

    s2 = mgr.rotate(s.id)
    assert s2.generation == 2
    assert s2.isolation_user != first_user
    assert s2.isolation_password != first_pass
    assert s2.id in s2.isolation_user and "-g2" in s2.isolation_user
    assert s2.last_exit is None


def test_l3_session_gateway_rotation():
    mgr = SessionManager(["gw-1", "gw-2"])
    s = mgr.create("l3")
    assert s.gateway == "gw-1"
    assert mgr.gateway_slot(s) == 1
    s = mgr.rotate(s.id)
    assert s.gateway == "gw-2" and s.generation == 2
    assert mgr.gateway_slot(s) == 2
    s = mgr.rotate(s.id)
    assert s.gateway == "gw-1"

    chosen = mgr.create("l3", gateway="gw-2")
    assert chosen.gateway == "gw-2"
    with pytest.raises(SessionError):
        mgr.create("l3", gateway="gw-9")


def test_l3_requires_gateway_and_two_for_rotation():
    empty = SessionManager([])
    with pytest.raises(SessionError):
        empty.create("l3")

    single = SessionManager(["gw-1"])
    s = single.create("l3")
    assert s.gateway == "gw-1"
    with pytest.raises(SessionError):
        single.rotate(s.id)


def test_invalid_plane_and_missing_session():
    mgr = SessionManager([])
    with pytest.raises(SessionError):
        mgr.create("udp")
    with pytest.raises(SessionError):
        mgr.require("deadbeef")
    with pytest.raises(SessionError):
        mgr.rotate("deadbeef")


def test_close_and_unique_ids():
    mgr = SessionManager([])
    ids = {mgr.create("proxy").id for _ in range(200)}
    assert len(ids) == 200
    target = mgr.create("proxy")
    assert mgr.close(target.id) is True
    assert mgr.close(target.id) is False
    assert mgr.get(target.id) is None


def test_expire_idle_touch_and_rotate():
    mgr = SessionManager(["gw-1", "gw-2"])
    s1 = mgr.create("proxy", "a")
    s2 = mgr.create("proxy", "b")
    s3 = mgr.create("l3", "c")
    now = time.time()
    assert s1.last_used_at > 0
    assert s1.to_dict()["last_used_at"] == s1.last_used_at

    s1.last_used_at = now - 1000
    s2.last_used_at = now - 10
    s3.last_used_at = now - 5
    expired = mgr.expire_idle(600, now=now)
    assert [x.id for x in expired] == [s1.id]
    assert mgr.get(s1.id) is None
    assert mgr.get(s2.id) is s2 and mgr.get(s3.id) is s3

    # 0/negativo desativa a expiração
    s2.last_used_at = 0
    assert mgr.expire_idle(0, now=now) == []
    assert mgr.expire_idle(-5, now=now) == []
    assert mgr.get(s2.id) is s2

    # touch reinicia o contador
    mgr.touch(s2)
    assert time.time() - s2.last_used_at < 5

    # rotate também reinicia o contador
    s2.last_used_at = 0
    rotated = mgr.rotate(s2.id)
    assert rotated.last_used_at > 0 and rotated.generation == 2
