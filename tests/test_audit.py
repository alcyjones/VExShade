from __future__ import annotations

import json

from egress.audit import GENESIS_HASH, AuditLog, entry_hash


def test_chain_and_verify(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    e1 = log.write("session_create", session="abc", plane="proxy")
    e2 = log.write(
        "connect_allow",
        session="abc",
        plane="proxy",
        target="example.com:80",
        exit_ip="1.2.3.4",
        exit_is_tor=True,
    )
    e3 = log.write("session_close", session="abc")

    assert (e1["seq"], e2["seq"], e3["seq"]) == (1, 2, 3)
    assert e1["prev_hash"] == GENESIS_HASH
    assert e2["prev_hash"] == e1["hash"]
    assert e3["prev_hash"] == e2["hash"]
    assert len(e1["hash"]) == 64 and len(e2["hash"]) == 64
    assert e1["hash"] != e2["hash"] and entry_hash(e2) == e2["hash"]

    v = log.verify()
    assert v["ok"] and v["entries"] == 3 and v["hashed"] == 3 and v["legacy"] == 0
    assert v["last_seq"] == 3 and v["last_hash"] == e3["hash"] and v["error"] is None

    # reabrir o arquivo continua a cadeia
    log2 = AuditLog(path)
    e4 = log2.write("session_create", session="def")
    assert e4["seq"] == 4 and e4["prev_hash"] == e3["hash"]
    assert AuditLog(path).verify()["ok"]

    # tail: mais novos primeiro, limite e filtros
    assert [e["event"] for e in log2.tail(2)] == ["session_create", "session_close"]
    assert log2.tail(10, event="connect_allow") == [e2]
    assert [e["seq"] for e in log2.tail(10, session="def")] == [4]
    assert [e["seq"] for e in log2.tail(10, event="session_create,session_close")] == [4, 3, 1]
    assert [e["seq"] for e in log2.tail(10, session="abc", event="connect_allow")] == [2]
    assert log2.export_text().count("\n") == 4


def test_tamper_detection(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.write("connect_allow", session="a", target="example.com:80", exit_ip="1.2.3.4")
    log.write("connect_allow", session="a", target="example.com:443", exit_ip="1.2.3.4")
    log.write("session_close", session="a")
    assert log.verify()["ok"]
    lines = path.read_text().splitlines()

    # alterar o exit_ip da segunda entrada -> hash não confere
    tampered = json.loads(lines[1])
    tampered["exit_ip"] = "9.9.9.9"
    p2 = tmp_path / "t1.jsonl"
    p2.write_text("\n".join([lines[0], json.dumps(tampered), lines[2]]) + "\n")
    v = AuditLog(p2).verify()
    assert not v["ok"] and "hash não confere" in v["error"]

    # remover a segunda linha -> seq/encadeamento não fecham
    p3 = tmp_path / "t2.jsonl"
    p3.write_text("\n".join([lines[0], lines[2]]) + "\n")
    v = AuditLog(p3).verify()
    assert not v["ok"] and "seq" in v["error"]

    # remover a última linha: as restantes continuam íntegras e a próxima gravação
    # continua a partir da última linha restante (truncamento do fim é detectável por backup externo)
    p4 = tmp_path / "t3.jsonl"
    p4.write_text("\n".join(lines[:2]) + "\n")
    assert AuditLog(p4).verify()["ok"] is True
    e = AuditLog(p4).write("x")
    assert e["seq"] == 3 and e["prev_hash"] == json.loads(lines[1])["hash"]

    # linha inválida
    p5 = tmp_path / "t4.jsonl"
    p5.write_text(lines[0] + "\n{nao-json\n")
    v = AuditLog(p5).verify()
    assert not v["ok"] and "JSON inválido" in v["error"]


def test_legacy_prefix_then_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    legacy = [
        {"ts": "2026-01-01T00:00:00+00:00", "event": "broker_start"},
        {"ts": "2026-01-01T00:00:01+00:00", "event": "session_create", "session": "x"},
    ]
    path.write_text("\n".join(json.dumps(x) for x in legacy) + "\n")
    log = AuditLog(path)
    e = log.write("session_close", session="x")
    assert e["seq"] == 1 and e["prev_hash"] == GENESIS_HASH

    v = log.verify()
    assert v["ok"] and v["legacy"] == 2 and v["hashed"] == 1 and v["last_seq"] == 1
    tail = log.tail(10)
    assert tail[0]["seq"] == 1 and tail[1]["event"] == "session_create"
    assert "seq" not in tail[1]

    # entrada legada depois do início da cadeia é rejeitada
    path.write_text(path.read_text() + json.dumps({"ts": "x", "event": "old"}) + "\n")
    v2 = AuditLog(path).verify()
    assert not v2["ok"] and "sem hash" in v2["error"]


def test_verify_missing_and_empty(tmp_path):
    assert AuditLog(tmp_path / "none.jsonl").verify()["ok"] is True
    p = tmp_path / "empty.jsonl"
    p.write_text("")
    v = AuditLog(p).verify()
    assert v["ok"] is True and v["entries"] == 0


def test_multiprocess_replicas_share_chain_and_tail(tmp_path):
    # duas réplicas do broker com o mesmo audit.jsonl (perfil ha): flock + releitura da última linha
    path = tmp_path / "audit.jsonl"
    a = AuditLog(path)
    b = AuditLog(path)
    e1 = a.write("session_create", session="s1", label="via-a")
    e2 = b.write("session_create", session="s2", label="via-b")
    e3 = a.write("session_close", session="s1")
    e4 = b.write("session_close", session="s2")
    assert [e["seq"] for e in (e1, e2, e3, e4)] == [1, 2, 3, 4]
    assert e2["prev_hash"] == e1["hash"] and e3["prev_hash"] == e2["hash"] and e4["prev_hash"] == e3["hash"]
    v = AuditLog(path).verify()
    assert v["ok"] is True and v["hashed"] == 4 and v["last_seq"] == 4
    # cada instância enxerga as entradas gravadas pela outra (tail recarrega do disco quando o arquivo muda)
    assert [e["seq"] for e in a.tail(10)] == [4, 3, 2, 1]
    assert [e["seq"] for e in b.tail(10)] == [4, 3, 2, 1]
    assert b.tail(10, client="unknown")[0]["seq"] == 4
    assert a.export_text().count("\n") == 4


def test_snapshot_context_freezes_reads(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.write("session_create", session="a")
    with log.snapshot():
        v = log.verify()
        text = log.export_text()
        tail = log.tail(10)
        assert v["ok"] and v["hashed"] == 1 and text.count("\n") == 1 and tail[0]["session"] == "a"
    log.write("session_close", session="a")
    assert log.verify()["hashed"] == 2
