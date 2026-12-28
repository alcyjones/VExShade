"""Engajamentos (Fase 4A): agrupam escopo autorizado, janela de validade e identificação do cliente.

Persistência em JSON (chmod 600) em ``ENGAGEMENTS_FILE`` (padrão ``/etc/egress/engagements.json``
no volume de política). O escopo de cada engajamento é validado pelo mesmo ``Scope.from_yaml`` do
broker (allowlist pública, default deny, rate limit). Ativar um engajamento aplica o escopo dele
via ``BrokerState.set_policy``; desativar/expirar aplica escopo vazio (nega tudo, fail-closed).
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .policy import Scope, ScopeError

log = logging.getLogger("egress.engagements")

DEFAULT_SCOPE: dict[str, Any] = {
    "domains": [],
    "cidrs": [],
    "rate_limit": {"per_target_rps": 2.0, "burst": 5},
}


class EngagementError(ValueError):
    pass


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def _parse_when(value: Any, label: str) -> str | None:
    """Aceita None/'' (sem limite), epoch numérico ou ISO 8601 (com ou sem timezone); devolve ISO UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return _iso(float(value))
    text = str(value).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EngagementError(f"{label} inválido: {value!r} (use ISO 8601, ex.: 2026-12-31T23:59)") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _epoch(iso_value: str | None) -> float | None:
    if not iso_value:
        return None
    try:
        return datetime.fromisoformat(str(iso_value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def normalize_scope(raw: Any) -> dict[str, Any]:
    """Valida um escopo (dict ou YAML string) com o Scope e devolve forma canônica sem builtin_deny."""
    if raw is None:
        return json.loads(json.dumps(DEFAULT_SCOPE))
    if isinstance(raw, str):
        yaml_text = raw
    elif isinstance(raw, dict):
        domains = raw.get("domains") if "domains" in raw else (raw.get("allow") or {}).get("domains", [])
        cidrs = raw.get("cidrs") if "cidrs" in raw else (raw.get("allow") or {}).get("cidrs", [])
        rl = raw.get("rate_limit") or {}
        if not isinstance(domains, (list, tuple)) or not isinstance(cidrs, (list, tuple)):
            raise EngagementError("escopo inválido: domains/cidrs devem ser listas")
        rps = rl.get("per_target_rps", raw.get("per_target_rps", 2.0))
        burst = rl.get("burst", raw.get("burst", 5))
        doc = {
            "version": 1,
            "default": "deny",
            "allow": {"domains": list(domains), "cidrs": list(cidrs)},
            "rate_limit": {"per_target_rps": rps, "burst": burst},
        }
        yaml_text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    else:
        raise EngagementError("escopo inválido")
    try:
        scope = Scope.from_yaml(yaml_text)
    except ScopeError as exc:
        raise EngagementError(f"escopo inválido: {exc}") from exc
    return {
        "domains": list(scope.allow_domains),
        "cidrs": [str(n) for n in scope.allow_cidrs],
        "rate_limit": {
            "per_target_rps": float(scope.rate_limit.per_target_rps),
            "burst": int(scope.rate_limit.burst),
        },
    }


def scope_to_yaml(scope: dict[str, Any], header_lines: list[str] | None = None) -> str:
    doc = {
        "version": 1,
        "default": "deny",
        "allow": {"domains": list(scope.get("domains") or []), "cidrs": list(scope.get("cidrs") or [])},
        "rate_limit": {
            "per_target_rps": (scope.get("rate_limit") or {}).get("per_target_rps", 2.0),
            "burst": (scope.get("rate_limit") or {}).get("burst", 5),
        },
    }
    lines = list(header_lines or [])
    lines.append(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True).rstrip())
    return "\n".join(lines) + "\n"


def empty_scope_yaml(reason: str = "nega tudo") -> str:
    return (
        f"# Escopo vazio ({reason}) — default deny.\n"
        "version: 1\n"
        "default: deny\n"
        "allow:\n  domains: []\n  cidrs: []\n"
        "rate_limit:\n  per_target_rps: 2\n  burst: 5\n"
    )


class EngagementStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.last_error: str | None = None
        self._ensure_dir()

    def _ensure_dir(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.last_error = f"não foi possível criar {self.path.parent}: {exc}"

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"version": 1, "active_id": None, "engagements": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.last_error = f"engagements.json inválido: {exc}"
            log.warning("engajamentos: %s", self.last_error)
            return {"version": 1, "active_id": None, "engagements": []}
        if not isinstance(data, dict) or not isinstance(data.get("engagements"), list):
            return {"version": 1, "active_id": None, "engagements": []}
        return data

    def _save(self, data: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.last_error = None

    @staticmethod
    def _status(eng: dict[str, Any], now: float | None = None) -> str:
        now = time.time() if now is None else now
        start = _epoch(eng.get("starts_at"))
        end = _epoch(eng.get("ends_at"))
        if start is not None and now < start:
            return "upcoming"
        if end is not None and now > end:
            return "expired"
        return "open"

    def _public(self, eng: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        out = dict(eng)
        out["window_status"] = self._status(eng, now)
        return out

    def list_public(self, now: float | None = None) -> dict[str, Any]:
        data = self._load()
        active_id = data.get("active_id")
        engagements = [self._public(e, now) for e in data["engagements"] if isinstance(e, dict)]
        active = next((e for e in engagements if e.get("id") == active_id), None)
        backup = data.get("scope_backup") if isinstance(data.get("scope_backup"), dict) else None
        return {
            "engagements": engagements,
            "active_id": active_id,
            "active": active,
            "scope_backup": {"saved_at": backup.get("saved_at"), "engagement_id": backup.get("engagement_id")} if backup else None,
            "error": self.last_error,
        }

    def get(self, engagement_id: str) -> dict[str, Any] | None:
        for e in self._load()["engagements"]:
            if isinstance(e, dict) and e.get("id") == engagement_id:
                return e
        return None

    def active(self, now: float | None = None) -> dict[str, Any] | None:
        data = self._load()
        aid = data.get("active_id")
        if not aid:
            return None
        eng = next((e for e in data["engagements"] if isinstance(e, dict) and e.get("id") == aid), None)
        return self._public(eng, now) if eng else None

    def _validate_fields(self, payload: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
        src: dict[str, Any] = dict(existing or {})
        if "name" in payload or existing is None:
            name = str(payload.get("name") or "").strip()
            if not name or len(name) > 100:
                raise EngagementError("nome do engajamento é obrigatório (1..100 caracteres)")
            src["name"] = name
        if "client" in payload or existing is None:
            src["client"] = str(payload.get("client") or "").strip()[:100]
        if "description" in payload or existing is None:
            src["description"] = str(payload.get("description") or "").strip()[:500]
        if "starts_at" in payload or existing is None:
            src["starts_at"] = _parse_when(payload.get("starts_at"), "início")
        if "ends_at" in payload or existing is None:
            src["ends_at"] = _parse_when(payload.get("ends_at"), "fim")
        start = _epoch(src.get("starts_at"))
        end = _epoch(src.get("ends_at"))
        if start is not None and end is not None and end <= start:
            raise EngagementError("o fim do engajamento deve ser posterior ao início")
        if "scope" in payload or existing is None:
            src["scope"] = normalize_scope(payload.get("scope"))
        return src

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise EngagementError("payload inválido")
        data = self._load()
        fields = self._validate_fields(payload, None)
        now = time.time()
        eng = {
            "id": "eng-" + secrets.token_hex(4),
            "name": fields["name"],
            "client": fields.get("client", ""),
            "description": fields.get("description", ""),
            "starts_at": fields.get("starts_at"),
            "ends_at": fields.get("ends_at"),
            "scope": fields["scope"],
            "created_at": now,
            "updated_at": now,
        }
        data["engagements"].append(eng)
        self._save(data)
        return self._public(eng, now)

    def update(self, engagement_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise EngagementError("payload inválido")
        data = self._load()
        eng = next((e for e in data["engagements"] if isinstance(e, dict) and e.get("id") == engagement_id), None)
        if eng is None:
            raise EngagementError("engajamento não encontrado")
        fields = self._validate_fields(payload, eng)
        eng.update(fields)
        eng["updated_at"] = time.time()
        self._save(data)
        return self._public(eng)

    def delete(self, engagement_id: str) -> None:
        data = self._load()
        if data.get("active_id") == engagement_id:
            raise EngagementError("engajamento ativo não pode ser excluído; desative-o antes")
        before = len(data["engagements"])
        data["engagements"] = [e for e in data["engagements"] if not (isinstance(e, dict) and e.get("id") == engagement_id)]
        if len(data["engagements"]) == before:
            raise EngagementError("engajamento não encontrado")
        self._save(data)

    def activate(self, engagement_id: str, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        data = self._load()
        eng = next((e for e in data["engagements"] if isinstance(e, dict) and e.get("id") == engagement_id), None)
        if eng is None:
            raise EngagementError("engajamento não encontrado")
        status = self._status(eng, now)
        if status == "expired":
            raise EngagementError("engajamento expirado não pode ser ativado")
        if status == "upcoming":
            raise EngagementError("engajamento ainda não começou (starts_at no futuro)")
        data["active_id"] = engagement_id
        self._save(data)
        return self._public(eng, now)

    # ------------------------------------------------- backups / expiração (Fase 4A)
    def scope_backup(self) -> dict[str, Any] | None:
        data = self._load()
        backup = data.get("scope_backup")
        return dict(backup) if isinstance(backup, dict) else None

    def set_scope_backup(self, yaml_text: str, engagement_id: str | None = None) -> None:
        """Guarda o escopo anterior à ativação (para restaurar ao desativar)."""
        data = self._load()
        data["scope_backup"] = {
            "yaml": yaml_text,
            "saved_at": time.time(),
            "engagement_id": engagement_id,
        }
        self._save(data)

    def clear_scope_backup(self) -> None:
        data = self._load()
        if "scope_backup" in data:
            data.pop("scope_backup", None)
            self._save(data)

    def pop_scope_backup(self) -> str | None:
        """Remove e devolve o YAML do escopo salvo em backup (restauração manual)."""
        data = self._load()
        backup = data.pop("scope_backup", None)
        if not isinstance(backup, dict):
            return None
        self._save(data)
        yaml_text = backup.get("yaml")
        return str(yaml_text) if yaml_text else None

    def deactivate(self, restore_backup: bool = True) -> dict[str, Any]:
        data = self._load()
        active_id = data.get("active_id")
        eng = next((e for e in data["engagements"] if isinstance(e, dict) and e.get("id") == active_id), None)
        data["active_id"] = None
        backup = data.get("scope_backup") if restore_backup else None
        if restore_backup:
            data.pop("scope_backup", None)
        self._save(data)
        return {"engagement": eng, "backup": backup}

    def expire_due(self, now: float | None = None) -> dict[str, Any] | None:
        """Se o engajamento ativo expirou, desativa (fail-closed) e devolve o registro."""
        now = time.time() if now is None else now
        data = self._load()
        active_id = data.get("active_id")
        if not active_id:
            return None
        eng = next((e for e in data["engagements"] if isinstance(e, dict) and e.get("id") == active_id), None)
        if eng is None:
            data["active_id"] = None
            self._save(data)
            return None
        if self._status(eng, now) != "expired":
            return None
        data["active_id"] = None
        self._save(data)
        return self._public(eng, now)
