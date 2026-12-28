"""Fila de aprovação humana para chamadas MCP de maior risco (ex.: run_tool em L3).

O servidor MCP cria um pedido via API admin, aguarda a decisão (polling) e só executa a ferramenta
se aprovado por admin/operator no dashboard ou API. Estado em memória no broker (TTL curto), com
auditoria de pedido/decisão no audit log.
"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Any

MAX_APPROVALS = 200
DEFAULT_TTL = 180.0


class ApprovalError(ValueError):
    pass


class ApprovalStore:
    def __init__(self, default_ttl: float = DEFAULT_TTL) -> None:
        self.default_ttl = max(10.0, float(default_ttl))
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _refresh(self, item: dict[str, Any], now: float) -> dict[str, Any]:
        if item.get("status") == "pending" and now > float(item.get("expires_at") or 0):
            item["status"] = "expired"
            item["decided_at"] = now
        return item

    def _prune(self, now: float) -> None:
        for key, item in list(self._items.items()):
            self._refresh(item, now)
            if item["status"] != "pending" and now - float(item.get("decided_at") or item.get("created_at") or 0) > 3600:
                self._items.pop(key, None)
        if len(self._items) > MAX_APPROVALS:
            oldest = sorted(self._items.items(), key=lambda kv: kv[1].get("created_at", 0))[: len(self._items) - MAX_APPROVALS]
            for key, item in oldest:
                if item.get("status") != "pending":
                    self._items.pop(key, None)

    def create(
        self,
        *,
        agent: str,
        tool: str,
        session_id: str | None = None,
        summary: dict[str, Any] | None = None,
        ttl: float | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        ttl_s = self.default_ttl if ttl is None else max(10.0, min(float(ttl), 900.0))
        item = {
            "id": "apr-" + secrets.token_hex(4),
            "agent": (agent or "mcp")[:64],
            "tool": (tool or "")[:64],
            "session_id": (session_id or "")[:64] or None,
            "summary": summary or {},
            "status": "pending",
            "created_at": now,
            "expires_at": now + ttl_s,
            "decided_at": None,
            "decided_by": None,
            "note": None,
        }
        with self._lock:
            self._prune(now)
            self._items[item["id"]] = item
        return dict(item)

    def get(self, approval_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            item = self._items.get(approval_id)
            if item is None:
                return None
            self._refresh(item, now)
            return dict(item)

    def list(self, status: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            self._prune(now)
            items = []
            for item in self._items.values():
                self._refresh(item, now)
                if status and item["status"] != status:
                    continue
                items.append(dict(item))
        items.sort(key=lambda x: x.get("created_at", 0), reverse=True)
        return items

    def decide(self, approval_id: str, *, approve: bool, decided_by: str, note: str = "") -> dict[str, Any]:
        now = time.time()
        with self._lock:
            item = self._items.get(approval_id)
            if item is None:
                raise ApprovalError("aprovação não encontrada")
            self._refresh(item, now)
            if item["status"] != "pending":
                raise ApprovalError(f"aprovação já está '{item['status']}'")
            item["status"] = "approved" if approve else "denied"
            item["decided_at"] = now
            item["decided_by"] = (decided_by or "admin")[:64]
            item["note"] = (note or "")[:300]
            return dict(item)

    def pending_count(self) -> int:
        return sum(1 for x in self.list(status="pending"))
