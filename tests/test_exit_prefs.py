from __future__ import annotations

import asyncio

import pytest

from egress.broker.core import BrokerSettings, BrokerState, ConnectDenied
from egress.broker.geo import GeoIP
from egress.geo_options import (
    COUNTRIES,
    continent_of,
    exit_pref_matches,
    normalize_exit_pref,
    pref_label,
    pref_summary,
    public_options,
    normalize_text,
)
from egress.sessions import SessionError, SessionManager
from egress.static_egress import StaticEgressError, StaticEgressPool, parse_proxy_entry

POLICY = """\
version: 1
default: deny
allow:
  domains: [example.com, example.org]
rate_limit:
  per_target_rps: 5
  burst: 10
"""


def make_state(tmp_path, **overrides) -> BrokerState:
    tmp_path.mkdir(parents=True, exist_ok=True)
    policy = tmp_path / "scope.yaml"
    policy.write_text(POLICY)
    geo_dir = tmp_path / "vpn"
    geo_dir.mkdir(exist_ok=True)
    (geo_dir / "gw-1.geo.yaml").write_text('country: BR\ncity: "São Paulo"\nlabel: "Mullvad BR São Paulo 201"\n')
    (geo_dir / "gw-2.geo.yaml").write_text("country: BR\ncity: São Paulo\nlabel: Mullvad BR São Paulo 202\n")
    kw = dict(
        token="tok",
        policy_file=str(policy),
        audit_file=str(tmp_path / "audit.jsonl"),
        run_dir=str(tmp_path / "run"),
        gateway_slots=[1, 2],
        check_url="http://127.0.0.1:9/",
        geoip_city_db=str(tmp_path / "no-city.mmdb"),
        geoip_asn_db=str(tmp_path / "no-asn.mmdb"),
        history_db_path=str(tmp_path / "history.db"),
        static_egress_file=str(tmp_path / "no-static.yaml"),
        gateway_geo_dir=str(geo_dir),
        exit_pref_max_attempts=3,
    )
    kw.update(overrides)
    return BrokerState(BrokerSettings(**kw))


class FakeReader:
    def __init__(self, data):
        self.data = data

    def get(self, ip):
        return self.data.get(ip)

    def close(self):
        pass


def test_geo_options_normalize_and_match():
    assert COUNTRIES["BR"]["continent"] == "SA" and COUNTRIES["DE"]["continent"] == "EU"
    assert continent_of("us") == "NA" and continent_of("ZZ") is None
    assert normalize_exit_pref(None) is None
    assert normalize_exit_pref({"mode": "all"}) is None
    assert normalize_exit_pref("tudo") is None
    # países múltiplos, dedupe, ordena por nome
    p = normalize_exit_pref({"mode": "countries", "countries": ["fr", "DE", "de"]})
    assert p["mode"] == "countries" and p["countries"] == ["FR", "DE"]
    assert p["label"] == "Countries: France, Germany"
    assert pref_summary(p) == "countries:FR,DE"
    # atalho sem mode
    assert normalize_exit_pref({"countries": ["BR"]})["countries"] == ["BR"]
    # continente por código/nome/inglês
    for raw in ("EU", "Europa", "europe", " eu "):
        r = normalize_exit_pref({"mode": "region", "region": raw})
        assert r == {"mode": "region", "region": "EU", "label": "Continent: Europe"}
    assert normalize_exit_pref({"mode": "region", "region": "América do Sul"})["region"] == "SA"
    # cidade com e sem país
    c = normalize_exit_pref({"mode": "city", "city": "  São   Paulo ", "country": "br"})
    assert c == {"mode": "city", "city": "São Paulo", "country": "BR", "label": "City: São Paulo (BR)"}
    assert pref_summary(c) == "city:sao paulo@BR"
    assert normalize_exit_pref({"mode": "city", "city": "Berlim"})["label"] == "City: Berlim"
    # erros
    for bad in (
        {"mode": "countries", "countries": []},
        {"mode": "countries", "countries": ["XX"]},
        {"mode": "region", "region": "Marte"},
        {"mode": "city", "city": "  "},
        {"mode": "city", "city": "Berlim", "country": "ZZ"},
        {"mode": "planeta"},
        "formato-invalido",
    ):
        with pytest.raises(ValueError):
            normalize_exit_pref(bad)

    assert pref_label(None) == "Any exit (all)"
    assert pref_label({"label": "Países: Brasil"}) == "Países: Brasil"
    # matching por país/continente/cidade (sem acento)
    geo_sp = {"country": "BR", "country_name": "Brasil", "region": "SA", "region_name": "América do Sul", "city": "São Paulo"}
    geo_ny = {"country": "US", "country_name": "Estados Unidos", "region": "NA", "city": "New York"}
    assert exit_pref_matches(None, None) is True
    assert exit_pref_matches({"mode": "countries", "countries": ["AR", "BR"]}, geo_sp) is True
    assert exit_pref_matches({"mode": "countries", "countries": ["DE"]}, geo_sp) is False
    assert exit_pref_matches({"mode": "region", "region": "SA"}, geo_sp) is True
    assert exit_pref_matches({"mode": "region", "region": "NA"}, geo_sp) is False
    assert exit_pref_matches({"mode": "city", "city": "sao paulo"}, geo_sp) is True
    assert exit_pref_matches({"mode": "city", "city": "São Paulo", "country": "BR"}, geo_sp) is True
    assert exit_pref_matches({"mode": "city", "city": "São Paulo", "country": "US"}, geo_sp) is False
    assert exit_pref_matches({"mode": "city", "city": "New York"}, geo_ny) is True
    assert exit_pref_matches({"mode": "city", "city": "New York"}, None) is False
    # catálogo da UI
    opts = public_options()
    assert len(opts["countries"]) == len(COUNTRIES) and len(opts["continents"]) == 7
    assert any(c["code"] == "BR" and c["continent_name"] == "South America" for c in opts["countries"])
    opts_pt = public_options("pt")
    assert any(c["code"] == "BR" and c["name"] == "Brasil" and c["continent_name"] == "América do Sul" for c in opts_pt["countries"])
    names = [c["name"] for c in opts["countries"]]
    assert names == sorted(names, key=normalize_text)


def test_geoip_lookup_adds_region_from_local_catalog():
    g = GeoIP("", "")
    g._city = FakeReader({
        "8.8.8.8": {"country": {"iso_code": "US", "names": {"en": "United States"}}, "city": {"names": {"en": "Mountain View"}}},
        "200.160.2.3": {"country": {"iso_code": "BR", "names": {"pt-BR": "Brasil", "en": "Brazil"}}, "city": {"names": {"en": "São Paulo"}}},
    })
    us = g.lookup("8.8.8.8")
    assert us["country"] == "US" and us["region"] == "NA" and us["region_name"] == "North America"
    br = g.lookup("200.160.2.3")
    assert br["region"] == "SA" and br["city"] == "São Paulo"
    assert exit_pref_matches({"mode": "countries", "countries": ["US"]}, us) is True
    assert exit_pref_matches({"mode": "region", "region": "SA"}, br) is True


def test_gateway_geo_metadata_and_matching(tmp_path):
    state = make_state(tmp_path)
    gws = state.gateways_info()
    assert gws[0]["geo"]["country"] == "BR" and gws[0]["geo"]["city"] == "São Paulo"
    assert gws[0]["geo"]["region"] == "SA" and gws[0]["geo"]["region_name"] == "South America"
    assert gws[0]["label"] == "Mullvad BR São Paulo 201"
    assert state.gateways_matching(None) == ["gw-1", "gw-2"]
    assert state.gateways_matching({"mode": "countries", "countries": ["BR"]}) == ["gw-1", "gw-2"]
    assert state.gateways_matching({"mode": "region", "region": "SA"}) == ["gw-1", "gw-2"]
    assert state.gateways_matching({"mode": "city", "city": "sao paulo"}) == ["gw-1", "gw-2"]
    assert state.gateways_matching({"mode": "countries", "countries": ["DE"]}) == []
    assert state.gateways_matching({"mode": "region", "region": "EU"}) == []
    # arquivo inválido ou ausente não derruba; apenas sem geo
    (tmp_path / "vpn" / "gw-2.geo.yaml").write_text("country: ZZ\n")
    state._gateway_geo_errors.clear()
    assert state.gateway_geo("gw-2") is None


def test_gateway_pool_selection_and_rotation(tmp_path):
    state = make_state(tmp_path)
    s = state.manager.create("l3", "l3-br", exit_pref={"mode": "countries", "countries": ["BR"]}, gateway_pool=state.gateways_matching({"mode": "countries", "countries": ["BR"]}))
    assert s.gateway == "gw-1" and s.gateway_pool == ["gw-1", "gw-2"]
    s2 = state.manager.rotate(s.id)
    assert s2.gateway == "gw-2" and s2.exit_pref["mode"] == "countries"
    s3 = state.manager.rotate(s.id)
    assert s3.gateway == "gw-1" and s3.generation == 3
    # preferência só com um gateway compatível → não rotaciona para outro país
    mgr = SessionManager(["gw-1", "gw-2", "gw-3"])
    only = mgr.create("l3", gateway_pool=["gw-2"])
    assert only.gateway == "gw-2"
    with pytest.raises(SessionError):
        mgr.rotate(only.id)
    with pytest.raises(SessionError):
        mgr.create("l3", gateway="gw-1", gateway_pool=["gw-2"])
    with pytest.raises(SessionError):
        mgr.create("l3", gateway_pool=[])


def test_static_proxy_metadata_and_matching(tmp_path):
    p = parse_proxy_entry({"name": "de-1", "host": "203.0.113.10", "port": 1080, "country": "DE", "city": "Frankfurt", "label": "VPS Frankfurt"})
    assert p.geo["country"] == "DE" and p.geo["region"] == "EU" and p.geo["city"] == "Frankfurt"
    assert p.matches({"mode": "countries", "countries": ["DE"]}) is True
    assert p.matches({"mode": "region", "region": "EU"}) is True
    assert p.matches({"mode": "city", "city": "frankfurt"}) is True
    assert p.matches({"mode": "city", "city": "Berlim"}) is False
    assert p.public()["geo"]["region_name"] == "Europe"
    assert "password" not in p.public() and p.public()["geo"]["label"] == "VPS Frankfurt"
    with pytest.raises(StaticEgressError):
        parse_proxy_entry({"name": "bad", "host": "h", "port": 1, "country": "ZZ"})

    cfg = tmp_path / "proxies.yaml"
    cfg.write_text(
        "version: 1\nproxies:\n"
        f"  - {{name: de-1, host: 127.0.0.1, port: 1, country: DE, city: Frankfurt}}\n"
        f"  - {{name: fr-1, host: 127.0.0.1, port: 2, country: FR, city: Paris}}\n"
        f"  - {{name: us-1, host: 127.0.0.1, port: 3, country: US, city: New York}}\n"
    )
    pool = StaticEgressPool(cfg)
    assert pool.matching_names(None) == ["de-1", "fr-1", "us-1"]
    assert pool.matching_names({"mode": "countries", "countries": ["DE", "FR"]}) == ["de-1", "fr-1"]
    assert pool.matching_names({"mode": "region", "region": "NA"}) == ["us-1"]
    assert pool.matching_names({"mode": "city", "city": "paris"}) == ["fr-1"]
    # sessão proxy com upstream_pool rotaciona só entre compatíveis
    mgr = SessionManager([], static_upstreams=pool.names())
    s = mgr.create("proxy", upstream="de-1", upstream_pool=["de-1", "fr-1"])
    assert mgr.rotate(s.id).upstream == "fr-1"
    assert mgr.rotate(s.id).upstream == "de-1"
    assert s.upstream_pool == ["de-1", "fr-1"]


def test_tor_exit_preference_rotates_until_match(tmp_path):
    state = make_state(tmp_path)
    state.geo = GeoIP("", "")
    state.geo._city = FakeReader({
        "8.8.8.8": {"country": {"iso_code": "US", "names": {"en": "United States"}}, "city": {"names": {"en": "New York"}}},
        "1.1.1.1": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}, "city": {"names": {"en": "Berlin"}}},
        "9.9.9.9": {"country": {"iso_code": "FR", "names": {"en": "France"}}, "city": {"names": {"en": "Paris"}}},
    })
    mapping = {1: "8.8.8.8", 2: "1.1.1.1", 3: "9.9.9.9"}

    async def fake_resolve(session, force=False):
        ip = mapping.get(session.generation, "9.9.9.9")
        return {"ok": True, "ip": ip, "is_tor": True, "checked_at": 1.0, "cache_key": f"proxy:{session.id}:g{session.generation}"}

    state.resolve_exit_ip = fake_resolve  # type: ignore[method-assign]
    s = state.manager.create("proxy", "de-only", exit_pref={"mode": "countries", "countries": ["DE"], "label": "Países: Alemanha"})
    info, ok, err = asyncio.run(state._ensure_preferred_exit(s, "example.com"))
    assert ok is True and err is None and info["ip"] == "1.1.1.1"
    assert info["geo"]["country"] == "DE"
    assert s.generation == 2 and s.exit_pref["countries"] == ["DE"]
    # país sem match → tenta até max_attempts e falha com mensagem clara
    s2 = state.manager.create("proxy", "br-only", exit_pref={"mode": "countries", "countries": ["BR"], "label": "Países: Brasil"})
    info2, ok2, err2 = asyncio.run(state._ensure_preferred_exit(s2, "example.com"))
    assert ok2 is False and "não corresponde" in (err2 or "") and "Países: Brasil" in (err2 or "")
    assert s2.generation == 1 + (state.settings.exit_pref_max_attempts - 1)
    # check_egress devolve ok=False com motivo (não esconde o IP observado)
    chk = asyncio.run(state.check_egress(s2))
    assert chk["ok"] is False and chk["ip"] and "não corresponde" in chk["error"]
    assert chk["exit_pref"]["countries"] == ["BR"]


def test_tor_exit_preference_blocks_traffic_when_unmatched(tmp_path):
    state = make_state(tmp_path)
    state.geo = GeoIP("", "")
    state.geo._city = FakeReader({
        "8.8.8.8": {"country": {"iso_code": "US", "names": {"en": "United States"}}},
    })

    async def always_us(session, force=False):
        return {"ok": True, "ip": "8.8.8.8", "is_tor": True, "checked_at": 1.0}

    state.resolve_exit_ip = always_us  # type: ignore[method-assign]
    s = state.manager.create("proxy", "blocked", exit_pref={"mode": "countries", "countries": ["DE"], "label": "Países: Alemanha"})
    with pytest.raises(ConnectDenied) as excinfo:
        asyncio.run(state.open_upstream(s, "example.com", 80))
    assert excinfo.value.http_status == 503 and "não corresponde" in str(excinfo.value)
    ev = state.audit.tail(10, event="connect_error")[0]
    assert ev["exit_pref"] == "countries:DE" and "não corresponde" in ev["detail"]
    with pytest.raises(ConnectDenied) as exc2:
        asyncio.run(state.http_request(s, "GET", "https://example.com/"))
    assert exc2.value.http_status == 503
    hev = state.audit.tail(10, event="http_error")[0]
    assert hev["exit_pref"] == "countries:DE" and hev["exit_ip"] == "8.8.8.8"
    # sem GeoIP configurado, preferência no Tor falha fechado com mensagem explicando
    state.geo = GeoIP("", "")
    msg = asyncio.run(state._ensure_preferred_exit(s, "example.com"))
    assert msg[1] is False and "GeoIP" in (msg[2] or "")
