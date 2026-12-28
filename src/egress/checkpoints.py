"""Checkpoints externos da cadeia de auditoria (Fase 4A).

Cada checkpoint fixa o cabeçalho da cadeia (``last_seq``/``last_hash``/``entries``) num instante,
assinado com HMAC-SHA256 + Ed25519 (mesma chave do relatório), e pode ser entregue a um webhook
externo (``AUDIT_CHECKPOINT_URL``) e/ou gravado em ``AUDIT_CHECKPOINT_FILE``. Guardar o cabeçalho
fora do container limita o truncamento silencioso do fim do ``audit.jsonl``: qualquer remoção de
linhas posteriores deixa de bater com o último checkpoint conhecido.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from .broker.report import (
    _canonical,
    _sha256_hex,
    _sign_payload,
    ed25519_public_key_b64,
    verify_ed25519_bytes,
)
from .broker.stats import iso_utc

SCHEMA = "egress-audit-checkpoint/v1"
MAX_MEMORY = 500


def _payload_digest(payload: dict[str, Any]) -> str:
    return _sha256_hex(_canonical(payload))


def build_checkpoint(
    audit_verify: dict[str, Any],
    key: bytes,
    *,
    previous_id: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Monta (sem gravar) um checkpoint assinado a partir do resultado de ``audit.verify()``."""
    ts = time.time() if now is None else now
    payload: dict[str, Any] = {
        "type": SCHEMA,
        "id": "chk-" + secrets.token_hex(6),
        "created_at": iso_utc(ts),
        "last_seq": int(audit_verify.get("last_seq") or 0),
        "last_hash": str(audit_verify.get("last_hash") or ""),
        "entries": int(audit_verify.get("entries") or 0),
        "hashed": int(audit_verify.get("hashed") or 0),
        "legacy": int(audit_verify.get("legacy") or 0),
        "audit_ok": bool(audit_verify.get("ok")),
        "prev_checkpoint": previous_id,
    }
    return {"schema": SCHEMA, "payload": payload, "signature": _sign_payload(payload, key)}


def verify_checkpoint(entry: dict[str, Any], public_key_b64: str | None = None) -> tuple[bool, str | None]:
    """Confere HMAC + Ed25519 do checkpoint (assimétrico se ``public_key_b64`` for informado)."""
    if not isinstance(entry, dict) or not isinstance(entry.get("payload"), dict):
        return False, "checkpoint inválido"
    payload = entry["payload"]
    sig = entry.get("signature")
    if not isinstance(sig, dict):
        return False, "checkpoint sem assinatura"
    digest = _payload_digest(payload)
    if not hmac.compare_digest(str(sig.get("payload_sha256", "")), digest):
        return False, "payload_sha256 não confere"
    ed = sig.get("ed25519")
    if isinstance(ed, dict):
        embedded = str(ed.get("public_key") or "")
        if public_key_b64 and not hmac.compare_digest(embedded, public_key_b64):
            return False, "chave pública Ed25519 não corresponde à esperada"
        if embedded and not verify_ed25519_bytes(
            bytes.fromhex(digest), str(ed.get("signature", "")), embedded
        ):
            return False, "assinatura Ed25519 inválida"
    if public_key_b64 and not isinstance(ed, dict):
        return False, "checkpoint sem assinatura Ed25519"
    return True, None


def checkpoint_public_key(key: bytes) -> str | None:
    return ed25519_public_key_b64(key)


class CheckpointStore:
    """Persistência append-only em JSONL (chmod 600) + cache em memória."""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self.last_error: str | None = None
        self._lock = threading.Lock()
        self._items: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if self.path is None or not self.path.is_file():
            return
        try:
            for line in self.path.read_text(encoding="utf-8").splitlines()[-MAX_MEMORY:]:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    self._items.append(item)
        except OSError as exc:
            self.last_error = str(exc)

    def append(self, entry: dict[str, Any]) -> None:
        with self._lock:
            if self.path is not None:
                try:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    is_new = not self.path.exists()
                    with self.path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
                    if is_new:
                        os.chmod(self.path, 0o600)
                except OSError as exc:
                    self.last_error = str(exc)
            self._items.append(entry)
            if len(self._items) > MAX_MEMORY:
                self._items = self._items[-MAX_MEMORY:]

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), MAX_MEMORY))
        with self._lock:
            return list(reversed(self._items[-limit:]))

    def update_delivery(self, checkpoint_id: str, delivery: dict[str, Any]) -> None:
        with self._lock:
            for item in reversed(self._items):
                if (item.get("payload") or {}).get("id") == checkpoint_id:
                    item["delivery"] = delivery
                    break

    def info(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._items)
        last = items[-1] if items else None
        return {
            "enabled": bool(self.path),
            "path": str(self.path) if self.path else None,
            "count": len(items),
            "last": (
                {
                    "id": (last.get("payload") or {}).get("id"),
                    "created_at": (last.get("payload") or {}).get("created_at"),
                    "last_seq": (last.get("payload") or {}).get("last_seq"),
                    "last_hash": (last.get("payload") or {}).get("last_hash"),
                    "delivered": bool((last.get("delivery") or {}).get("ok")),
                }
                if last
                else None
            ),
            "error": self.last_error,
        }

    def verify_chain(self, public_key_b64: str | None = None) -> dict[str, Any]:
        with self._lock:
            items = list(self._items)
        prev_id = None
        for idx, item in enumerate(items, start=1):
            ok, err = verify_checkpoint(item, public_key_b64)
            if not ok:
                return {"ok": False, "count": len(items), "error": f"checkpoint {idx}: {err}"}
            payload = item["payload"]
            if payload.get("prev_checkpoint") != prev_id:
                return {"ok": False, "count": len(items), "error": f"checkpoint {idx}: prev_checkpoint não encadeia"}
            prev_id = payload.get("id")
        last = items[-1]["payload"] if items else None
        return {
            "ok": True,
            "count": len(items),
            "error": None,
            "last_id": last.get("id") if last else None,
            "last_seq": last.get("last_seq") if last else None,
            "last_hash": last.get("last_hash") if last else None,
        }


def checkpoint_digest(entry: dict[str, Any]) -> str:
    return _payload_digest(entry.get("payload") or {})


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
