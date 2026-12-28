"""Biblioteca de perfis VPN e aplicação em gateways L3 (dashboard, sem editar arquivos).

Perfis suportados:
  - ``wireguard``: conteúdo de um ``.wg.conf`` (wg-quick) full-tunnel, normalizado/validado pelo
    mesmo parser do ``scripts/import_wireguard.py`` (chaves privadas nunca saem na API);
  - ``openvpn``: conteúdo de um ``.ovpn`` TCP + usuário/senha; normalizado para OpenVPN TCP 443
    sobre o SOCKS5 do tor-core (VPN sobre Tor), usando o mesmo normalizador do ``import_ovpn.py``.

Persistência:
  - ``<vpn_dir>/profiles.json`` (chmod 600; metadados + config/credenciais) — fica em
    ``configs/vpn/active/`` (gitignored). A API pública devolve só metadados (sem config/senha).
  - Aplicar um perfil em ``gw-N`` grava os arquivos ativos que o gateway já entende
    (``gw-N.wg.conf`` OU ``gw-N.ovpn`` + ``gw-N.auth``, e ``gw-N.geo.yaml``) e toca o marcador
    ``gw-N.reload``; o supervisor do gateway observa a pasta e recarrega o túnel sem Docker socket.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

import yaml

from .openvpn_conf import normalize_profile as normalize_ovpn_profile
from .geo_options import geo_from_metadata
from .wireguard_conf import (
    WireGuardConfigError,
    normalize_wg_conf,
    parse_wg_conf,
    summarize,
)

log = logging.getLogger("egress.vpn_profiles")

SLOT_RE = re.compile(r"^gw-[0-9]{1,2}$")
MAX_CONFIG_BYTES = 128 * 1024
MAX_PROFILES = 100


class VpnProfileError(ValueError):
    pass


def _clean_secret(value: Any, label: str) -> str:
    text = str(value or "")
    if "\n" in text or "\r" in text:
        raise VpnProfileError(f"{label} não pode conter quebra de linha")
    return text


def _slot_sort_key(name: str) -> tuple[int, str]:
    try:
        return int(name.split("-", 1)[1]), name
    except (IndexError, ValueError):
        return 999, name


class VpnProfileStore:
    """Gerencia perfis VPN e arquivos ativos dos gateways (``gw-1``, ``gw-2``, ...)."""

    def __init__(self, vpn_dir: str | Path, gateways: list[str] | None = None) -> None:
        self.vpn_dir = Path(vpn_dir)
        self.profiles_file = self.vpn_dir / "profiles.json"
        self.gateways: list[str] = sorted(
            [g for g in (gateways or []) if SLOT_RE.match(g)], key=_slot_sort_key
        )
        self.last_error: str | None = None
        self._ensure_dir()

    # ------------------------------------------------------------ storage
    def _ensure_dir(self) -> None:
        try:
            self.vpn_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.last_error = f"não foi possível criar {self.vpn_dir}: {exc}"

    def _load_raw(self) -> dict[str, Any]:
        if not self.profiles_file.is_file():
            return {"version": 1, "profiles": []}
        try:
            data = json.loads(self.profiles_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.last_error = f"profiles.json inválido: {exc}"
            log.warning("perfis VPN: %s", self.last_error)
            return {"version": 1, "profiles": []}
        if not isinstance(data, dict) or not isinstance(data.get("profiles"), list):
            return {"version": 1, "profiles": []}
        return data

    def _save_raw(self, data: dict[str, Any]) -> None:
        self._ensure_dir()
        tmp = self.profiles_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.profiles_file)
        try:
            os.chmod(self.profiles_file, 0o600)
        except OSError:
            pass
        self.last_error = None

    # ---------------------------------------------------------- validation
    def _validate_config(self, ptype: str, config: Any) -> tuple[str, dict[str, Any], dict[str, Any]]:
        if not isinstance(config, str) or not config.strip():
            raise VpnProfileError("cole o conteúdo do arquivo de configuração VPN")
        raw = config.replace("\r\n", "\n").replace("\r", "\n")
        if len(raw.encode("utf-8")) > MAX_CONFIG_BYTES:
            raise VpnProfileError("configuração VPN muito grande (máx. 128 KiB)")
        if "\x00" in raw:
            raise VpnProfileError("configuração contém byte nulo")
        if ptype == "wireguard":
            try:
                iface, peer, removed = parse_wg_conf(raw)
                normalized = normalize_wg_conf(iface, peer)
                summary = summarize(iface, peer)
            except WireGuardConfigError as exc:
                raise VpnProfileError(f"perfil WireGuard inválido: {exc}") from exc
            meta = {
                "endpoint": summary.get("endpoint"),
                "addresses": summary.get("addresses") or [],
                "dns": summary.get("dns") or [],
                "removed": removed,
            }
            return normalized, summary, meta
        if ptype == "openvpn":
            try:
                normalized, info = normalize_ovpn_profile(raw, host_override=None, port=443)
            except ValueError as exc:
                raise VpnProfileError(f"perfil OpenVPN inválido: {exc}") from exc
            summary = {
                "remote_host": info.get("remote_host"),
                "remote_port": info.get("remote_port", 443),
                "blocks": info.get("blocks") or [],
                "warnings": info.get("warnings") or [],
            }
            meta = {"endpoint": f"{summary['remote_host']}:{summary['remote_port']}", "warnings": summary["warnings"]}
            return normalized, summary, meta
        raise VpnProfileError("tipo de perfil inválido (use 'wireguard' ou 'openvpn')")

    def _validate_geo(self, payload: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any] | None:
        src: dict[str, Any] = {}
        if existing and isinstance(existing.get("geo"), dict):
            src.update(existing["geo"])
        for key in ("country", "city", "region", "continent", "label"):
            if key in payload:
                val = payload.get(key)
                if val is None or str(val).strip() == "":
                    src.pop(key, None)
                    if key == "country":
                        src.pop("region", None)
                        src.pop("continent", None)
                    continue
                if key == "region":
                    src.pop("continent", None)
                if key == "continent":
                    src.pop("region", None)
                src[key] = val
        try:
            return geo_from_metadata(src)
        except ValueError as exc:
            raise VpnProfileError(str(exc)) from exc

    def _public(self, p: dict[str, Any]) -> dict[str, Any]:
        geo = p.get("geo") if isinstance(p.get("geo"), dict) else None
        public_geo = None
        if geo:
            public_geo = {k: geo[k] for k in ("country", "country_name", "city", "region", "region_name", "label") if geo.get(k) is not None}
        return {
            "id": p["id"],
            "name": p.get("name", ""),
            "type": p.get("type", ""),
            "geo": public_geo,
            "summary": p.get("summary") or {},
            "applied_to": list(p.get("applied_to") or []),
            "has_credentials": bool(p.get("username") or p.get("password")),
            "created_at": p.get("created_at"),
            "updated_at": p.get("updated_at"),
        }

    # --------------------------------------------------------------- CRUD
    def list_public(self) -> list[dict[str, Any]]:
        data = self._load_raw()
        return [self._public(p) for p in data["profiles"] if isinstance(p, dict) and p.get("id")]

    def get(self, profile_id: str) -> dict[str, Any] | None:
        for p in self._load_raw()["profiles"]:
            if isinstance(p, dict) and p.get("id") == profile_id:
                return p
        return None

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise VpnProfileError("payload inválido")
        data = self._load_raw()
        if len(data["profiles"]) >= MAX_PROFILES:
            raise VpnProfileError(f"limite de {MAX_PROFILES} perfis VPN atingido")
        name = str(payload.get("name") or "").strip()
        if not name or len(name) > 80:
            raise VpnProfileError("nome do perfil é obrigatório (1..80 caracteres)")
        ptype = str(payload.get("type") or "").strip().lower()
        if ptype not in ("wireguard", "openvpn"):
            raise VpnProfileError("tipo do perfil deve ser 'wireguard' ou 'openvpn'")
        normalized, summary, meta = self._validate_config(ptype, payload.get("config"))
        username = _clean_secret(payload.get("username"), "usuário").strip()
        password = _clean_secret(payload.get("password"), "senha")
        if ptype == "openvpn":
            if not username:
                raise VpnProfileError("OpenVPN exige usuário da VPN")
            if not password:
                raise VpnProfileError("OpenVPN exige senha da VPN")
        geo = self._validate_geo(payload)
        now = time.time()
        profile: dict[str, Any] = {
            "id": "vp-" + secrets.token_hex(4),
            "name": name,
            "type": ptype,
            "config": normalized,
            "username": username,
            "password": password,
            "geo": geo,
            "summary": summary,
            "applied_to": [],
            "created_at": now,
            "updated_at": now,
            "warnings": meta.get("warnings") or meta.get("removed") or [],
        }
        data["profiles"].append(profile)
        self._save_raw(data)
        log.info("perfil VPN criado: %s (%s, %s)", profile["name"], ptype, profile["id"])
        return {**self._public(profile), "warnings": profile.get("warnings") or []}

    def update(self, profile_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise VpnProfileError("payload inválido")
        data = self._load_raw()
        profile = next((p for p in data["profiles"] if isinstance(p, dict) and p.get("id") == profile_id), None)
        if profile is None:
            raise VpnProfileError("perfil VPN não encontrado")
        new_name = payload.get("name")
        if new_name is not None:
            name = str(new_name).strip()
            if not name or len(name) > 80:
                raise VpnProfileError("nome do perfil é obrigatório (1..80 caracteres)")
            profile["name"] = name
        ptype = profile.get("type")
        replacement_config = payload.get("config")
        new_type = str(payload.get("type") or "").strip().lower()
        if new_type and new_type != ptype:
            raise VpnProfileError("não é possível mudar o tipo de um perfil existente; crie outro perfil")
        if replacement_config is not None and str(replacement_config).strip():
            normalized, summary, meta = self._validate_config(ptype, replacement_config)
            profile["config"] = normalized
            profile["summary"] = summary
            profile["warnings"] = meta.get("warnings") or meta.get("removed") or []
        if ptype == "openvpn":
            if "username" in payload and payload.get("username") is not None:
                profile["username"] = _clean_secret(payload.get("username"), "usuário").strip()
            if "password" in payload and payload.get("password"):
                profile["password"] = _clean_secret(payload.get("password"), "senha")
            if not profile.get("username") or not profile.get("password"):
                raise VpnProfileError("OpenVPN exige usuário e senha da VPN")
        elif "username" in payload or "password" in payload:
            if payload.get("username") is not None:
                profile["username"] = _clean_secret(payload.get("username"), "usuário").strip()
            if payload.get("password"):
                profile["password"] = _clean_secret(payload.get("password"), "senha")
        profile["geo"] = self._validate_geo(payload, existing=profile)
        profile["updated_at"] = time.time()
        self._save_raw(data)
        # se aplicado, reaplica para refletir config/geo/credenciais novas
        if profile.get("applied_to"):
            for gw in list(profile.get("applied_to") or []):
                self._write_slot(gw, profile)
        return {**self._public(profile), "warnings": profile.get("warnings") or []}

    def delete(self, profile_id: str) -> None:
        data = self._load_raw()
        profile = next((p for p in data["profiles"] if isinstance(p, dict) and p.get("id") == profile_id), None)
        if profile is None:
            raise VpnProfileError("perfil VPN não encontrado")
        if profile.get("applied_to"):
            raise VpnProfileError(
                "perfil está aplicado em " + ", ".join(profile["applied_to"]) + "; remova do gateway antes de excluir"
            )
        data["profiles"] = [p for p in data["profiles"] if not (isinstance(p, dict) and p.get("id") == profile_id)]
        self._save_raw(data)
        log.info("perfil VPN removido: %s (%s)", profile.get("name"), profile_id)

    # ------------------------------------------------------------- gateway
    def slot_info(self, gateway: str) -> dict[str, Any]:
        dirp = self.vpn_dir
        wg = (dirp / f"{gateway}.wg.conf").is_file()
        ovpn = (dirp / f"{gateway}.ovpn").is_file()
        auth = (dirp / f"{gateway}.auth").is_file()
        mode = "wireguard" if wg else ("openvpn" if ovpn and auth else None)
        data = self._load_raw()
        profile = next(
            (p for p in data["profiles"] if isinstance(p, dict) and gateway in (p.get("applied_to") or [])),
            None,
        )
        geo = None
        try:
            raw = yaml.safe_load((dirp / f"{gateway}.geo.yaml").read_text(encoding="utf-8"))
            geo = geo_from_metadata(raw) if isinstance(raw, dict) else None
        except (OSError, yaml.YAMLError, ValueError):
            geo = None
        return {
            "gateway": gateway,
            "configured": bool(mode),
            "mode": mode,
            "profile_id": profile.get("id") if profile else None,
            "profile_name": profile.get("name") if profile else None,
            "geo": geo,
        }

    def _touch_reload(self, gateway: str) -> None:
        marker = self.vpn_dir / f"{gateway}.reload"
        try:
            marker.write_text(str(time.time_ns()), encoding="utf-8")
            os.chmod(marker, 0o644)
        except OSError as exc:
            log.warning("não foi possível gravar marcador de reload %s: %s", marker, exc)

    def _atomic_write(self, path: Path, content: str, mode: int = 0o600) -> None:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass

    def _write_slot(self, gateway: str, profile: dict[str, Any]) -> None:
        if not SLOT_RE.match(gateway or ""):
            raise VpnProfileError(f"gateway inválido: {gateway!r}")
        self._ensure_dir()
        mode = profile.get("type")
        wg_path = self.vpn_dir / f"{gateway}.wg.conf"
        ovpn_path = self.vpn_dir / f"{gateway}.ovpn"
        auth_path = self.vpn_dir / f"{gateway}.auth"
        geo_path = self.vpn_dir / f"{gateway}.geo.yaml"
        if mode == "wireguard":
            self._atomic_write(wg_path, profile["config"], 0o600)
            for old in (ovpn_path, auth_path):
                try:
                    old.unlink()
                except FileNotFoundError:
                    pass
        elif mode == "openvpn":
            self._atomic_write(ovpn_path, profile["config"], 0o600)
            self._atomic_write(auth_path, f"{profile['username']}\n{profile['password']}\n", 0o600)
            try:
                wg_path.unlink()
            except FileNotFoundError:
                pass
        else:
            raise VpnProfileError("tipo de perfil inválido")
        geo = profile.get("geo")
        if isinstance(geo, dict):
            raw_geo: dict[str, Any] = {}
            for k in ("country", "city", "region", "label"):
                if geo.get(k):
                    raw_geo[k] = geo[k]
            if raw_geo:
                self._atomic_write(geo_path, yaml.safe_dump(raw_geo, allow_unicode=True, sort_keys=False), 0o644)
            else:
                geo_path.unlink(missing_ok=True)
        else:
            geo_path.unlink(missing_ok=True)
        self._touch_reload(gateway)

    def apply_to_gateway(self, profile_id: str, gateway: str) -> dict[str, Any]:
        gateway = str(gateway or "").strip()
        if gateway not in self.gateways:
            raise VpnProfileError(f"gateway desconhecido: {gateway!r} (disponíveis: {', '.join(self.gateways) or 'nenhum'})")
        data = self._load_raw()
        profile = next((p for p in data["profiles"] if isinstance(p, dict) and p.get("id") == profile_id), None)
        if profile is None:
            raise VpnProfileError("perfil VPN não encontrado")
        for p in data["profiles"]:
            if isinstance(p, dict):
                applied = [g for g in (p.get("applied_to") or []) if g != gateway]
                p["applied_to"] = applied
        profile["applied_to"] = sorted(set(list(profile.get("applied_to") or []) + [gateway]), key=_slot_sort_key)
        profile["updated_at"] = time.time()
        self._save_raw(data)
        self._write_slot(gateway, profile)
        log.info("perfil VPN %s aplicado em %s (%s)", profile.get("name"), gateway, profile.get("type"))
        return {"gateway": gateway, "profile": self._public(profile), "slot": self.slot_info(gateway)}

    def detach_gateway(self, gateway: str) -> dict[str, Any]:
        gateway = str(gateway or "").strip()
        if gateway not in self.gateways:
            raise VpnProfileError(f"gateway desconhecido: {gateway!r} (disponíveis: {', '.join(self.gateways) or 'nenhum'})")
        data = self._load_raw()
        for p in data["profiles"]:
            if isinstance(p, dict):
                p["applied_to"] = [g for g in (p.get("applied_to") or []) if g != gateway]
        self._save_raw(data)
        for name in (f"{gateway}.wg.conf", f"{gateway}.ovpn", f"{gateway}.auth", f"{gateway}.geo.yaml"):
            try:
                (self.vpn_dir / name).unlink()
            except FileNotFoundError:
                pass
        self._touch_reload(gateway)
        log.info("perfil VPN removido de %s (gateway entra em lockdown até novo perfil)", gateway)
        return {"gateway": gateway, "slot": self.slot_info(gateway)}

    def info(self) -> dict[str, Any]:
        profiles = self.list_public()
        return {
            "profiles_file": str(self.profiles_file),
            "profiles": profiles,
            "gateways": [self.slot_info(g) for g in self.gateways],
            "error": self.last_error,
        }
