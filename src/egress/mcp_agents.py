"""Agentes MCP com token próprio, allowlist de ferramentas e ferramentas que exigem aprovação.

O broker gera/gerencia os agentes e grava ``mcp_agents.json`` (chmod 600) no volume compartilhado
``/run/egress``. O token em claro é devolvido **uma única vez** (create/rotate); o arquivo guarda
apenas SHA-256 do token. O servidor MCP HTTP lê esse arquivo para autenticar chamadas
(``Authorization: Bearer <token>``) e aplica allowlist/aprovação. O ``MCP_AUTH_TOKEN`` legado
continua aceito como agente padrão com acesso total, para compatibilidade.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Any

from .integrations import MCP_TOOLS

log = logging.getLogger("egress.mcp_agents")

KNOWN_TOOLS = [t["name"] for t in MCP_TOOLS]
MAX_AGENTS = 100


class McpAgentError(ValueError):
    pass


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _normalize_tools(values: Any, *, allow_star: bool = True) -> list[str]:
    if values is None:
        return ["*"] if allow_star else []
    if isinstance(values, str):
        values = [x.strip() for x in values.replace(",", " ").split() if x.strip()]
    if not isinstance(values, (list, tuple)):
        raise McpAgentError("allowed_tools/approval_tools deve ser uma lista")
    out: list[str] = []
    for v in values:
        name = str(v).strip()
        if not name:
            continue
        if name == "*":
            if not allow_star:
                raise McpAgentError("'*' não é permitido em approval_tools")
            if "*" not in out:
                out.append("*")
            continue
        if name not in KNOWN_TOOLS:
            raise McpAgentError(f"ferramenta MCP desconhecida: {name!r}")
        if name not in out:
            out.append(name)
    return out or (["*"] if allow_star else [])


class McpAgentStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.last_error: str | None = None

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"version": 1, "agents": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.last_error = f"mcp_agents.json inválido: {exc}"
            log.warning("agentes MCP: %s", self.last_error)
            return {"version": 1, "agents": []}
        if not isinstance(data, dict) or not isinstance(data.get("agents"), list):
            return {"version": 1, "agents": []}
        return data

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.last_error = None

    def _public(self, a: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": a.get("id"),
            "name": a.get("name"),
            "allowed_tools": list(a.get("allowed_tools") or []),
            "approval_tools": list(a.get("approval_tools") or []),
            "created_at": a.get("created_at"),
            "updated_at": a.get("updated_at"),
            "last_used_at": a.get("last_used_at"),
            "has_token": bool(a.get("token_hash")),
        }

    def list_public(self) -> list[dict[str, Any]]:
        data = self._load()
        return [self._public(a) for a in data["agents"] if isinstance(a, dict)]

    def _validate(self, payload: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
        src = dict(existing or {})
        if "name" in payload or existing is None:
            name = str(payload.get("name") or "").strip()
            if not name or len(name) > 80:
                raise McpAgentError("nome do agente é obrigatório (1..80 caracteres)")
            src["name"] = name
        if "allowed_tools" in payload or existing is None:
            src["allowed_tools"] = _normalize_tools(payload.get("allowed_tools"), allow_star=True)
        if "approval_tools" in payload or existing is None:
            src["approval_tools"] = _normalize_tools(payload.get("approval_tools"), allow_star=False)
        # valida que approval_tools está contido nas permitidas (a menos que allowed tenha '*')
        allowed = src.get("allowed_tools") or []
        if "*" not in allowed:
            bad = [t for t in (src.get("approval_tools") or []) if t not in allowed]
            if bad:
                raise McpAgentError(f"approval_tools contém ferramentas fora de allowed_tools: {', '.join(bad)}")
        return src

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise McpAgentError("payload inválido")
        data = self._load()
        if len(data["agents"]) >= MAX_AGENTS:
            raise McpAgentError(f"limite de {MAX_AGENTS} agentes MCP atingido")
        fields = self._validate(payload, None)
        token = "egress_mcp_" + secrets.token_urlsafe(24)
        now = time.time()
        agent = {
            "id": "agent-" + secrets.token_hex(4),
            "name": fields["name"],
            "allowed_tools": fields["allowed_tools"],
            "approval_tools": fields["approval_tools"],
            "token_hash": hash_token(token),
            "created_at": now,
            "updated_at": now,
            "last_used_at": None,
        }
        data["agents"].append(agent)
        self._save(data)
        log.info("agente MCP criado: %s (%s)", agent["name"], agent["id"])
        return {**self._public(agent), "token": token}

    def update(self, agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise McpAgentError("payload inválido")
        data = self._load()
        agent = next((a for a in data["agents"] if isinstance(a, dict) and a.get("id") == agent_id), None)
        if agent is None:
            raise McpAgentError("agente MCP não encontrado")
        fields = self._validate(payload, agent)
        agent.update(fields)
        agent["updated_at"] = time.time()
        self._save(data)
        return self._public(agent)

    def rotate_token(self, agent_id: str) -> dict[str, Any]:
        data = self._load()
        agent = next((a for a in data["agents"] if isinstance(a, dict) and a.get("id") == agent_id), None)
        if agent is None:
            raise McpAgentError("agente MCP não encontrado")
        token = "egress_mcp_" + secrets.token_urlsafe(24)
        agent["token_hash"] = hash_token(token)
        agent["updated_at"] = time.time()
        self._save(data)
        log.info("token do agente MCP rotacionado: %s (%s)", agent.get("name"), agent_id)
        return {**self._public(agent), "token": token}

    def delete(self, agent_id: str) -> None:
        data = self._load()
        before = len(data["agents"])
        data["agents"] = [a for a in data["agents"] if not (isinstance(a, dict) and a.get("id") == agent_id)]
        if len(data["agents"]) == before:
            raise McpAgentError("agente MCP não encontrado")
        self._save(data)
        log.info("agente MCP removido: %s", agent_id)
