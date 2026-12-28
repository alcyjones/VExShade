"""Alertas operacionais via webhook genérico e/ou Telegram, com cooldown por chave."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx

log = logging.getLogger("egress.alerts")

Sender = Callable[[str, dict[str, Any]], Awaitable[None]]


async def http_post(url: str, payload: dict[str, Any]) -> None:
    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.post(url, json=payload)
        resp.raise_for_status()


class AlertDispatcher:
    """Envia alertas para os canais configurados.

    ``send`` retorna: ``"disabled"``, ``"suppressed"`` (cooldown), ``"sent"`` ou ``"failed"``.
    """

    def __init__(
        self,
        webhook_url: str = "",
        telegram_bot_token: str = "",
        telegram_chat_id: str = "",
        cooldown_seconds: float = 300.0,
        sender: Sender | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.webhook_url = (webhook_url or "").strip()
        self.telegram_bot_token = (telegram_bot_token or "").strip()
        self.telegram_chat_id = (telegram_chat_id or "").strip()
        self.cooldown_seconds = max(0.0, float(cooldown_seconds or 0))
        self._sender: Sender = sender or http_post
        self._clock = clock or time.monotonic
        self._last_sent: dict[str, float] = {}
        self.stats = {"sent": 0, "failed": 0, "suppressed": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url or (self.telegram_bot_token and self.telegram_chat_id))

    @property
    def targets(self) -> list[str]:
        out: list[str] = []
        if self.webhook_url:
            out.append("webhook")
        if self.telegram_bot_token and self.telegram_chat_id:
            out.append("telegram")
        return out

    def info(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "targets": self.targets,
            "cooldown_seconds": self.cooldown_seconds,
            "stats": dict(self.stats),
        }

    async def send(
        self,
        event: str,
        text: str,
        severity: str = "warning",
        key: str | None = None,
        force: bool = False,
    ) -> str:
        if not self.enabled:
            return "disabled"
        dedupe_key = key or event
        now = self._clock()
        last = self._last_sent.get(dedupe_key)
        if not force and last is not None and (now - last) < self.cooldown_seconds:
            self.stats["suppressed"] += 1
            return "suppressed"
        self._last_sent[dedupe_key] = now
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        ok = True
        if self.webhook_url:
            payload = {"source": "egress", "event": event, "severity": severity, "text": text, "ts": ts}
            try:
                await self._sender(self.webhook_url, payload)
            except Exception as exc:
                ok = False
                log.warning("falha ao enviar alerta webhook (%s): %s", event, exc)
        if self.telegram_bot_token and self.telegram_chat_id:
            url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            payload = {
                "chat_id": self.telegram_chat_id,
                "text": f"[egress/{severity}] {event}: {text}"[:4000],
                "disable_web_page_preview": True,
            }
            try:
                await self._sender(url, payload)
            except Exception as exc:
                ok = False
                log.warning("falha ao enviar alerta telegram (%s): %s", event, exc)
        if ok:
            self.stats["sent"] += 1
            return "sent"
        self.stats["failed"] += 1
        return "failed"
