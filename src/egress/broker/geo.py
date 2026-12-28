"""Enriquecimento opcional de exit IPs com bases GeoIP offline (formato MaxMind MMDB).

Nenhuma consulta é feita a serviços externos: os bancos (ex.: GeoLite2-City.mmdb e
GeoLite2-ASN.mmdb, ou DB-IP Lite City/ASN em .mmdb) são lidos localmente de
``/etc/egress/geoip`` (volume ``./configs/geoip``). Sem os arquivos, tudo continua
funcionando e ``enabled`` fica ``False``.
"""

from __future__ import annotations

import ipaddress
import logging
from pathlib import Path
from typing import Any

from ..geo_options import CONTINENT_NAMES, CONTINENT_NAMES_EN, COUNTRIES, continent_of, country_name

log = logging.getLogger("egress.geo")

DEFAULT_CITY_DB = "/etc/egress/geoip/GeoLite2-City.mmdb"
DEFAULT_ASN_DB = "/etc/egress/geoip/GeoLite2-ASN.mmdb"
MAX_CACHE = 4096


class GeoIP:
    def __init__(self, city_db: str | None = None, asn_db: str | None = None) -> None:
        self.city_path = (DEFAULT_CITY_DB if city_db is None else city_db).strip()
        self.asn_path = (DEFAULT_ASN_DB if asn_db is None else asn_db).strip()
        self._city: Any = None
        self._asn: Any = None
        self._cache: dict[str, dict[str, Any] | None] = {}
        self._mmdb: Any = None
        try:
            import maxminddb  # type: ignore
        except Exception as exc:  # pragma: no cover - dependência declarada no pyproject
            log.info("maxminddb não instalado; GeoIP desativado (%s)", exc)
            return
        self._mmdb = maxminddb
        self._city = self._open(self.city_path, "city")
        self._asn = self._open(self.asn_path, "asn")

    def _open(self, path: str, label: str) -> Any:
        if not path:
            return None
        p = Path(path)
        if not p.is_file():
            return None
        try:
            reader = self._mmdb.open_database(str(p))
            log.info("GeoIP %s carregado de %s", label, p)
            return reader
        except Exception as exc:
            log.warning("falha ao abrir GeoIP %s em %s: %s", label, path, exc)
            return None

    @property
    def enabled(self) -> bool:
        return self._city is not None or self._asn is not None

    def info(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "city_db": self._city is not None,
            "asn_db": self._asn is not None,
            "source": "maxminddb" if self.enabled else None,
        }

    def lookup(self, ip: str | None) -> dict[str, Any] | None:
        """Retorna {country, country_name, city?, asn?, org?} ou None (desativado/não achou)."""
        if not ip or not self.enabled:
            return None
        key = str(ip).strip()
        if key in self._cache:
            return self._cache[key]
        result = self._lookup_uncached(key)
        if len(self._cache) >= MAX_CACHE:
            self._cache.clear()
        self._cache[key] = result
        return result

    def _lookup_uncached(self, ip: str) -> dict[str, Any] | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not addr.is_global:
            return None
        target = str(addr)
        out: dict[str, Any] = {}
        if self._city is not None:
            try:
                rec = self._city.get(target)
            except Exception:
                rec = None
            if isinstance(rec, dict):
                country = rec.get("country") or rec.get("registered_country") or {}
                if isinstance(country, dict):
                    iso = country.get("iso_code")
                    if isinstance(iso, str) and iso:
                        iso_up = iso.strip().upper()
                        out["country"] = iso_up
                        # continente + nome pt-BR a partir do catálogo ISO local (independe do banco)
                        cont = continent_of(iso_up)
                        if cont:
                            out["region"] = cont
                            out["region_name"] = CONTINENT_NAMES_EN.get(cont, CONTINENT_NAMES.get(cont, ""))
                            out["region_name_pt"] = CONTINENT_NAMES.get(cont, "")
                    names = country.get("names")
                    if isinstance(names, dict) and names:
                        name_en = names.get("en")
                        name_pt = names.get("pt-BR")
                        if name_en:
                            out["country_name"] = str(name_en)
                        elif name_pt or names:
                            out["country_name"] = str(name_pt or next(iter(names.values()), ""))
                        if name_pt:
                            out["country_name_pt"] = str(name_pt)
                    if out.get("country") and not out.get("country_name"):
                        out["country_name"] = country_name(out["country"], "en")
                    if out.get("country") and not out.get("country_name_pt"):
                        out["country_name_pt"] = country_name(out["country"], "pt")
                city = rec.get("city")
                if isinstance(city, dict):
                    cnames = city.get("names")
                    if isinstance(cnames, dict) and cnames:
                        cname = cnames.get("en") or next(iter(cnames.values()), None)
                        if cname:
                            out["city"] = str(cname)
                loc = rec.get("location")
                if isinstance(loc, dict):
                    lat, lon = loc.get("latitude"), loc.get("longitude")
                    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                        out["lat"] = lat
                        out["lon"] = lon
        if self._asn is not None:
            try:
                rec = self._asn.get(target)
            except Exception:
                rec = None
            if isinstance(rec, dict):
                num = rec.get("autonomous_system_number")
                if num is not None:
                    out["asn"] = f"AS{num}"
                org = rec.get("autonomous_system_organization")
                if org:
                    out["org"] = str(org)
        if not out:
            return None
        return out

    def close(self) -> None:
        for reader in (self._city, self._asn):
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
