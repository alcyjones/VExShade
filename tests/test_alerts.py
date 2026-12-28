from __future__ import annotations

import asyncio

from egress.broker.alerts import AlertDispatcher


def make_sender(calls, fail=False):
    async def sender(url, payload):
        calls.append((url, payload))
        if fail:
            raise RuntimeError("boom")
    return sender


def test_disabled_dispatcher():
    d = AlertDispatcher()
    assert d.enabled is False and d.targets == []
    assert asyncio.run(d.send("x", "y")) == "disabled"
    info = d.info()
    assert info["enabled"] is False and info["targets"] == [] and info["stats"]["sent"] == 0


def test_webhook_payload_cooldown_and_force():
    now = [100.0]
    calls: list = []
    d = AlertDispatcher(
        webhook_url="https://hooks.example/ingest",
        cooldown_seconds=60,
        sender=make_sender(calls),
        clock=lambda: now[0],
    )
    assert d.enabled and d.targets == ["webhook"]
    assert asyncio.run(d.send("policy_update", "Escopo mudou", "warning")) == "sent"
    assert len(calls) == 1
    url, payload = calls[0]
    assert url == "https://hooks.example/ingest"
    assert payload["source"] == "egress" and payload["event"] == "policy_update"
    assert payload["severity"] == "warning" and payload["text"] == "Escopo mudou" and "ts" in payload
    # cooldown suprime a mesma chave
    assert asyncio.run(d.send("policy_update", "de novo")) == "suppressed"
    assert len(calls) == 1
    # outra chave passa
    assert asyncio.run(d.send("health_tor", "Tor caiu", "critical", key="tor_down")) == "sent"
    assert len(calls) == 2
    # após o cooldown volta a enviar
    now[0] += 61
    assert asyncio.run(d.send("policy_update", "depois")) == "sent"
    assert len(calls) == 3
    # force ignora o cooldown
    assert asyncio.run(d.send("policy_update", "forcado", force=True)) == "sent"
    assert len(calls) == 4
    assert d.info()["stats"]["sent"] == 4 and d.info()["stats"]["suppressed"] == 1


def test_telegram_and_failure():
    calls: list = []
    d = AlertDispatcher(
        telegram_bot_token="123:abc",
        telegram_chat_id="999",
        cooldown_seconds=0,
        sender=make_sender(calls),
    )
    assert d.targets == ["telegram"]
    assert asyncio.run(d.send("test", "olá", "info")) == "sent"
    url, payload = calls[0]
    assert url == "https://api.telegram.org/bot123:abc/sendMessage"
    assert payload["chat_id"] == "999"
    assert "[egress/info]" in payload["text"] and "test" in payload["text"] and "olá" in payload["text"]

    d2 = AlertDispatcher(webhook_url="https://x.example/hook", sender=make_sender(calls, fail=True))
    assert asyncio.run(d2.send("x", "y")) == "failed"
    assert d2.info()["stats"]["failed"] == 1


def test_webhook_plus_telegram_and_info_has_no_secrets():
    calls: list = []
    d = AlertDispatcher(
        webhook_url="https://hook.example/secret-path",
        telegram_bot_token="tok-secret",
        telegram_chat_id="chat-1",
        sender=make_sender(calls),
    )
    assert d.targets == ["webhook", "telegram"]
    assert asyncio.run(d.send("e", "t")) == "sent"
    assert len(calls) == 2
    info = d.info()
    text = str(info)
    assert info["enabled"] is True and info["targets"] == ["webhook", "telegram"]
    assert "hook.example" not in text and "tok-secret" not in text and "chat-1" not in text
