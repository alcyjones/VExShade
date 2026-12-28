"""Plugin de egress via proxies SOCKS5 estáticos (Fase 3).

Permite sair por um SOCKS5 próprio/cliente (ex.: VPS com Dante/3proxy/squid) em sessões do plano
**proxy** (TCP), sem passar pelo Tor. Reaproveita exatamente o mesmo broker: allowlist, rate limit,
auditoria com exit IP, burnlist/auto-rotação e checagem de saída. O arquivo de configuração é
YAML (``STATIC_EGRESS_FILE``, padrão ``/etc/egress/static_egress/proxies.yaml``)::

    version: 1
    proxies:
      - name: cliente-a
        host: 203.0.113.10
        port: 1080
        username: egress
        password: segredo
      - name: cliente-b
        url: socks5h://user:pass@proxy.example.com:1080

Regras:
- nomes únicos (``[a-z0-9][a-z0-9_.-]{0,40}``);
- porta 1..65535; usuário/senha opcionais;
- o IP de saída é o do proxy estático (não anonimiza perante ele — use só proxies confiáveis);
- ``rotate`` em uma sessão com ``upstream`` cicla para o próximo proxy configurado (round-robin);
- se o arquivo não existir/vier vazio, o recurso fica desabilitado e o Tor continua o padrão.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from .geo_options import exit_pref_matches, geo_from_metadata

log = logging.getLogger("egress.static_egress")

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
_ALLOWED_SCHEMES = {"socks5", "socks5h", "http"}


class StaticEgressError(ValueError):
    pass


@dataclass(frozen=True)
class StaticProxy:
    name: str
    host: str
    port: int
    username: str = ""
    password: str = ""
    geo: dict[str, Any] | None = None
    label: str = ""
    kind: str = "socks5"

    @property
    def auth(self) -> tuple[str, str] | None:
        if not self.username:
            return None
        return self.username, self.password

    def public(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "auth": bool(self.username),
            "type": self.kind,
            "geo": self.geo,
            "label": self.label or None,
        }

    def matches(self, pref: dict[str, Any] | None) -> bool:
        return exit_pref_matches(pref, self.geo)

    def geo_label(self) -> str:
        if not self.geo:
            return ""
        bits = []
        if self.geo.get("city"):
            bits.append(str(self.geo["city"]))
        if self.geo.get("country"):
            bits.append(str(self.geo["country"]))
        elif self.geo.get("region_name"):
            bits.append(str(self.geo["region_name"]))
        return " · ".join(bits)


def parse_proxy_entry(entry: Any, index: int = 0) -> StaticProxy:
    if not isinstance(entry, dict):
        raise StaticEgressError(f"proxy #{index}: esperado objeto YAML")
    name = str(entry.get("name") or "").strip().lower()
    if not _NAME_RE.match(name):
        raise StaticEgressError(f"proxy #{index}: nome inválido (use minúsculas, dígitos, _ . -): {name!r}")
    host = str(entry.get("host") or "").strip()
    port_raw = entry.get("port")
    username = str(entry.get("username") or "").strip()
    password = str(entry.get("password") or "")
    url_kind: str | None = None
    if entry.get("url"):
        raw_url = str(entry["url"]).strip()
        parts = urlsplit(raw_url)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise StaticEgressError(f"proxy {name!r}: esquema deve ser socks5://, socks5h:// ou http://")
        if scheme == "http":
            url_kind = "http"
        if not parts.hostname:
            raise StaticEgressError(f"proxy {name!r}: URL sem host")
        host = host or parts.hostname
        if port_raw is None and parts.port is not None:
            port_raw = parts.port
        if not username and parts.username:
            username = unquote(parts.username)
        if not password and parts.password:
            password = unquote(parts.password)
    if not host or any(ch.isspace() for ch in host):
        raise StaticEgressError(f"proxy {name!r}: host inválido")
    try:
        port = int(port_raw)
    except (TypeError, ValueError) as exc:
        raise StaticEgressError(f"proxy {name!r}: porta inválida") from exc
    if not (1 <= port <= 65535):
        raise StaticEgressError(f"proxy {name!r}: porta fora de 1..65535")
    if len(username.encode("utf-8")) > 255 or len(password.encode("utf-8")) > 255:
        raise StaticEgressError(f"proxy {name!r}: credenciais SOCKS muito longas (máx. 255 bytes)")
    try:
        geo = geo_from_metadata(
            {
                "country": entry.get("country"),
                "city": entry.get("city"),
                "region": entry.get("region") or entry.get("continent"),
                "label": entry.get("label"),
            }
        )
    except ValueError as exc:
        raise StaticEgressError(f"proxy {name!r}: {exc}") from exc
    label = str(entry.get("label") or "").strip()[:120]
    kind = str(entry.get("type") or entry.get("kind") or url_kind or "socks5").strip().lower() or "socks5"
    if kind not in ("socks5", "http"):
        raise StaticEgressError(f"proxy {name!r}: tipo inválido (use 'socks5' ou 'http')")
    if url_kind and kind != url_kind:
        raise StaticEgressError(f"proxy {name!r}: URL {url_kind}:// incompatível com type={kind!r}")
    return StaticProxy(name=name, host=host, port=port, username=username, password=password, geo=geo, label=label, kind=kind)


class StaticEgressPool:
    """Carrega e resolve proxies SOCKS5 estáticos a partir de um YAML (recarrega se o mtime mudar)."""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self.proxies: dict[str, StaticProxy] = {}
        self._health: dict[str, dict[str, Any]] = {}
        self.error: str | None = None
        self._sig: tuple[int, int] | None = None
        self._load()

    def _load(self) -> None:
        if self.path is None or str(self.path) == "":
            self.proxies = {}
            self.error = None
            self._sig = None
            return
        try:
            st = self.path.stat()
        except OSError:
            # arquivo ausente = recurso desabilitado (não é erro)
            self.proxies = {}
            self.error = None
            self._sig = None
            return
        sig = (st.st_mtime_ns, st.st_size)
        if self._sig == sig:
            return
        try:
            data = yaml.safe_load(self.path.read_text(encoding="utf-8"))
            if data is None:
                data = {}
            if not isinstance(data, dict):
                raise StaticEgressError("configuração deve ser um objeto YAML")
            version = data.get("version", 1)
            if version != 1:
                raise StaticEgressError(f"version inválida: {version!r} (use 1)")
            raw_list = data.get("proxies") or []
            if not isinstance(raw_list, list):
                raise StaticEgressError("'proxies' deve ser uma lista")
            parsed: dict[str, StaticProxy] = {}
            for idx, raw in enumerate(raw_list):
                proxy = parse_proxy_entry(raw, idx)
                if proxy.name in parsed:
                    raise StaticEgressError(f"nome de proxy duplicado: {proxy.name!r}")
                parsed[proxy.name] = proxy
            self.proxies = parsed
            self.error = None
            self._sig = sig
            if parsed:
                log.info("egress estático: %d proxy(s) SOCKS5 carregado(s): %s", len(parsed), ", ".join(parsed))
        except (OSError, yaml.YAMLError, StaticEgressError) as exc:
            self.proxies = {}
            self.error = str(exc)[:300]
            self._sig = sig
            log.error("configuração de egress estático inválida (%s): %s", self.path, self.error)

    def refresh(self) -> None:
        if self.path is None:
            return
        self._load()

    @property
    def enabled(self) -> bool:
        return bool(self.proxies)

    def names(self) -> list[str]:
        self.refresh()
        return list(self.proxies.keys())

    def get(self, name: str | None) -> StaticProxy | None:
        if not name:
            return None
        self.refresh()
        return self.proxies.get(str(name).strip().lower())

    def next_name(self, current: str | None) -> str | None:
        names = self.names()
        if not names:
            return None
        if current in names:
            return names[(names.index(current) + 1) % len(names)]
        return names[0]

    def matching_names(self, pref: dict[str, Any] | None) -> list[str]:
        """Nomes de proxies estáticos cujos metadados satisfazem a preferência (todos se pref=None)."""
        self.refresh()
        if not pref:
            return list(self.proxies.keys())
        return [name for name, proxy in self.proxies.items() if proxy.matches(pref)]

    def set_health(self, name: str, result: dict[str, Any]) -> None:
        self._health[name] = dict(result)
        # remove saúde de proxies que não existem mais
        for old in list(self._health):
            if old not in self.proxies:
                self._health.pop(old, None)

    def health_of(self, name: str) -> dict[str, Any]:
        return dict(self._health.get(name) or {})

    def healthy_names(self, pref: dict[str, Any] | None = None) -> list[str]:
        """Nomes compatíveis com a preferência e não marcados como unhealthy (health.ok is False)."""
        names = self.matching_names(pref)
        return [n for n in names if (self._health.get(n) or {}).get("ok") is not False]

    def info(self) -> dict[str, Any]:
        self.refresh()
        return {
            "enabled": self.enabled,
            "file": str(self.path) if self.path else None,
            "count": len(self.proxies),
            "names": list(self.proxies.keys()),
            "proxies": [
                {**p.public(), "health": dict(self._health.get(p.name) or {})}
                for p in self.proxies.values()
            ],
            "error": self.error,
        }

    # ------------------------------------------------- gerenciamento (dashboard)
    def _read_doc(self) -> dict[str, Any]:
        if self.path is None:
            raise StaticEgressError("STATIC_EGRESS_FILE não configurado")
        if not self.path.is_file():
            return {"version": 1, "proxies": []}
        try:
            data = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise StaticEgressError(f"não foi possível ler {self.path}: {exc}") from exc
        if data is None:
            return {"version": 1, "proxies": []}
        if not isinstance(data, dict):
            raise StaticEgressError("configuração de egress estático deve ser um objeto YAML")
        proxies = data.get("proxies") or []
        if not isinstance(proxies, list):
            raise StaticEgressError("'proxies' deve ser uma lista")
        return {"version": 1, "proxies": list(proxies)}

    def _write_doc(self, doc: dict[str, Any]) -> None:
        if self.path is None:
            raise StaticEgressError("STATIC_EGRESS_FILE não configurado")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # valida todo o documento antes de gravar (não corrompe o arquivo existente)
        parsed: dict[str, StaticProxy] = {}
        for idx, raw in enumerate(doc.get("proxies") or []):
            proxy = parse_proxy_entry(raw, idx)
            if proxy.name in parsed:
                raise StaticEgressError(f"nome de proxy duplicado: {proxy.name!r}")
            parsed[proxy.name] = proxy
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        text = "# Proxies SOCKS5 estáticos gerenciados pelo dashboard VExShade (não comite credenciais).\n"
        text += yaml.safe_dump({"version": 1, "proxies": doc.get("proxies") or []}, sort_keys=False, allow_unicode=True)
        tmp.write_text(text, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.proxies = parsed
        self.error = None
        try:
            st = self.path.stat()
            self._sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._sig = None

    def admin_list(self) -> list[dict[str, Any]]:
        self.refresh()
        out: list[dict[str, Any]] = []
        for p in self.proxies.values():
            out.append(
                {
                    "name": p.name,
                    "host": p.host,
                    "port": p.port,
                    "username": p.username,
                    "has_password": bool(p.password),
                    "geo": p.geo,
                    "label": p.label or None,
                    "auth": bool(p.username),
                    "type": p.kind,
                    "health": dict(self._health.get(p.name) or {}),
                }
            )
        return out

    def upsert(self, payload: dict[str, Any], name: str | None = None) -> dict[str, Any]:
        """Cria/atualiza um proxy SOCKS5 (dashboard). Senha vazia em edição mantém a atual."""
        if not isinstance(payload, dict):
            raise StaticEgressError("payload inválido")
        doc = self._read_doc()
        key = str(name or payload.get("name") or "").strip().lower()
        if not key:
            raise StaticEgressError("nome do proxy é obrigatório")
        existing_raw = None
        existing_parsed = None
        for raw in doc["proxies"]:
            if isinstance(raw, dict) and str(raw.get("name") or "").strip().lower() == key:
                existing_raw = raw
                break
        if existing_raw is not None:
            existing_parsed = parse_proxy_entry(existing_raw, 0)
        entry: dict[str, Any] = {
            "name": key,
            "host": str(payload.get("host") or "").strip(),
            "port": payload.get("port"),
            "type": str(payload.get("type") or (existing_parsed.kind if existing_parsed else "socks5")).strip().lower() or "socks5",
        }
        if payload.get("url"):
            entry = {"name": key, "url": str(payload["url"]).strip(), "type": entry["type"]}
            if entry["type"] == "socks5":
                entry.pop("type")
        else:
            entry["username"] = str(payload.get("username") or "").strip()
            pw = payload.get("password")
            if pw is None or pw == "":
                entry["password"] = existing_parsed.password if existing_parsed is not None else ""
            else:
                entry["password"] = str(pw)
        # geo/label: campos presentes substituem; vazios removem
        for field in ("country", "city", "region", "continent", "label"):
            if field in payload:
                val = payload.get(field)
                if val is None or str(val).strip() == "":
                    continue
                if field == "region":
                    entry.pop("continent", None)
                elif field == "continent":
                    entry.pop("region", None)
                entry[field] = str(val).strip()
        # se não veio país/cidade/região/label, preserva os metadados antigos
        if existing_raw is not None and not any(k in payload for k in ("country", "city", "region", "continent", "label")):
            for field in ("country", "city", "region", "continent", "label"):
                if existing_raw.get(field):
                    entry[field] = existing_raw[field]
        proxy = parse_proxy_entry(entry, 0)
        new_list: list[Any] = []
        replaced = False
        for raw in doc["proxies"]:
            if isinstance(raw, dict) and str(raw.get("name") or "").strip().lower() == key:
                new_list.append(entry)
                replaced = True
            else:
                new_list.append(raw)
        if not replaced:
            new_list.append(entry)
        doc["proxies"] = new_list
        self._write_doc(doc)
        # devolve no formato admin (sem senha)
        return {
            "name": proxy.name,
            "host": proxy.host,
            "port": proxy.port,
            "username": proxy.username,
            "has_password": bool(proxy.password),
            "geo": proxy.geo,
            "label": proxy.label or None,
            "auth": bool(proxy.username),
            "type": proxy.kind,
            "health": dict(self._health.get(proxy.name) or {}),
        }

    def delete(self, name: str) -> bool:
        doc = self._read_doc()
        key = str(name or "").strip().lower()
        before = len(doc["proxies"])
        doc["proxies"] = [
            raw
            for raw in doc["proxies"]
            if not (isinstance(raw, dict) and str(raw.get("name") or "").strip().lower() == key)
        ]
        if len(doc["proxies"]) == before:
            return False
        self._write_doc(doc)
        return True
