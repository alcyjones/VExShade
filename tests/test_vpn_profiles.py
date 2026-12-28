from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest
import yaml

from egress.gateway.supervisor import detect_mode, profile_signature
from egress.static_egress import StaticEgressError, StaticEgressPool
from egress.vpn_profiles import VpnProfileError, VpnProfileStore

KEY1 = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()
WG_SAMPLE = f"""\
[Interface]
PrivateKey = {KEY1}
Address = 10.77.0.2/32
DNS = 10.64.0.1
PostUp = /tmp/evil.sh

[Peer]
PublicKey = {KEY2}
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
"""
OVPN_SAMPLE = """\
client
dev tun
proto udp
remote vpn.example.com 1194
script-security 2
up /tmp/evil.sh
<ca>
-----BEGIN CERTIFICATE-----
TEST
-----END CERTIFICATE-----
</ca>
"""


def test_wireguard_profile_create_apply_update_delete(tmp_path):
    vpn_dir = tmp_path / "vpn"
    store = VpnProfileStore(vpn_dir, ["gw-1", "gw-2"])
    prof = store.create({
        "name": "Mullvad Alemanha",
        "type": "wireguard",
        "config": WG_SAMPLE,
        "country": "DE",
        "city": "Frankfurt",
        "label": "Mullvad DE",
    })
    pid = prof["id"]
    assert prof["name"] == "Mullvad Alemanha" and prof["type"] == "wireguard"
    assert prof["geo"]["country"] == "DE" and prof["geo"]["region"] == "EU" and prof["geo"]["city"] == "Frankfurt"
    assert prof["summary"]["endpoint"] == "203.0.113.10:51820"
    assert "PostUp" not in prof["summary"] and KEY1 not in json.dumps(prof)
    # listagem pública nunca devolve config/senha/chaves
    public = store.list_public()
    assert len(public) == 1 and "config" not in public[0] and "password" not in public[0] and "username" not in public[0]
    raw = json.loads((vpn_dir / "profiles.json").read_text())
    assert "[Interface]" in raw["profiles"][0]["config"] and KEY1 in raw["profiles"][0]["config"]
    assert oct(stat.S_IMODE((vpn_dir / "profiles.json").stat().st_mode)) == "0o600"
    # nada aplicado ainda
    assert store.slot_info("gw-1")["configured"] is False
    # aplicar em gw-2
    res = store.apply_to_gateway(pid, "gw-2")
    assert res["gateway"] == "gw-2" and res["profile"]["applied_to"] == ["gw-2"]
    wg = vpn_dir / "gw-2.wg.conf"
    assert wg.is_file() and KEY1 in wg.read_text() and oct(stat.S_IMODE(wg.stat().st_mode)) == "0o600"
    geo_text = (vpn_dir / "gw-2.geo.yaml").read_text()
    assert "country: DE" in geo_text and "city: Frankfurt" in geo_text and "region: EU" in geo_text
    assert (vpn_dir / "gw-2.reload").is_file()
    slot = store.slot_info("gw-2")
    assert slot["configured"] is True and slot["mode"] == "wireguard" and slot["profile_id"] == pid
    assert slot["profile_name"] == "Mullvad Alemanha" and slot["geo"]["country"] == "DE"
    # editar nome/geo mantendo config; reaplica automaticamente no slot
    upd = store.update(pid, {"name": "Mullvad Frankfurt", "city": "Berlim", "label": "novo rótulo"})
    assert upd["name"] == "Mullvad Frankfurt" and upd["geo"]["city"] == "Berlim"
    assert "city: Berlim" in (vpn_dir / "gw-2.geo.yaml").read_text()
    # não pode excluir enquanto aplicado
    with pytest.raises(VpnProfileError):
        store.delete(pid)
    # detach remove arquivos e deixa slot sem perfil
    store.detach_gateway("gw-2")
    assert not wg.exists() and not (vpn_dir / "gw-2.geo.yaml").exists()
    assert store.slot_info("gw-2")["configured"] is False and store.list_public()[0]["applied_to"] == []
    store.delete(pid)
    assert store.list_public() == []


def test_openvpn_profile_validation_apply_and_replace(tmp_path):
    vpn_dir = tmp_path / "vpn"
    store = VpnProfileStore(vpn_dir, ["gw-1", "gw-2"])
    wg = store.create({"name": "WG", "type": "wireguard", "config": WG_SAMPLE})
    store.apply_to_gateway(wg["id"], "gw-1")
    # OpenVPN exige usuário e senha
    with pytest.raises(VpnProfileError):
        store.create({"name": "OVPN sem auth", "type": "openvpn", "config": OVPN_SAMPLE})
    with pytest.raises(VpnProfileError):
        store.create({"name": "OVPN sem pass", "type": "openvpn", "config": OVPN_SAMPLE, "username": "u"})
    ov = store.create({
        "name": "IVPN Frankfurt", "type": "openvpn", "config": OVPN_SAMPLE,
        "username": "user-ovpn", "password": "secret-pass", "country": "DE", "city": "Frankfurt",
    })
    assert ov["has_credentials"] is True and "secret-pass" not in json.dumps(ov) and "config" not in ov
    assert ov["summary"]["remote_host"] == "vpn.example.com" and ov["summary"]["remote_port"] == 443
    # normalização força tcp/443 e remove diretivas perigosas
    raw = json.loads((vpn_dir / "profiles.json").read_text())
    stored = next(p for p in raw["profiles"] if p["id"] == ov["id"])
    assert "proto tcp" in stored["config"] and "remote vpn.example.com 443" in stored["config"]
    assert "script-security" not in stored["config"] and "up /tmp/evil.sh" not in stored["config"]
    # aplicar no gw-1 substitui o WireGuard anterior
    res = store.apply_to_gateway(ov["id"], "gw-1")
    assert res["profile"]["applied_to"] == ["gw-1"]
    assert not (vpn_dir / "gw-1.wg.conf").exists()
    assert (vpn_dir / "gw-1.ovpn").is_file() and (vpn_dir / "gw-1.auth").is_file()
    assert (vpn_dir / "gw-1.auth").read_text() == "user-ovpn\nsecret-pass\n"
    assert oct(stat.S_IMODE((vpn_dir / "gw-1.auth").stat().st_mode)) == "0o600"
    assert store.slot_info("gw-1")["mode"] == "openvpn"
    assert store.list_public()[0]["applied_to"] == []  # WG foi substituído
    # update de credenciais sem trocar config
    store.update(ov["id"], {"password": "nova-senha"})
    assert (vpn_dir / "gw-1.auth").read_text() == "user-ovpn\nnova-senha\n"
    # payload inválido não corrompe o arquivo existente
    with pytest.raises(VpnProfileError):
        store.update(ov["id"], {"country": "ZZ"})
    assert len(store.list_public()) == 2
    with pytest.raises(VpnProfileError):
        store.create({"name": "bad", "type": "wireguard", "config": "[Interface]\nPrivateKey = x\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.1:51820\n"})
    with pytest.raises(VpnProfileError):
        store.create({"name": "x", "type": "pptp", "config": "x"})
    with pytest.raises(VpnProfileError):
        store.apply_to_gateway(ov["id"], "gw-9")
    with pytest.raises(VpnProfileError):
        store.detach_gateway("gw-9")


def test_supervisor_signature_and_mode_detection(tmp_path):
    vpn = tmp_path / "vpn"
    vpn.mkdir()
    assert detect_mode(vpn, "gw-1") is None
    s0 = profile_signature(vpn, "gw-1")
    (vpn / "gw-1.wg.conf").write_text("[Interface]\n")
    assert detect_mode(vpn, "gw-1") == "wireguard"
    s1 = profile_signature(vpn, "gw-1")
    assert s1 != s0
    # mudança de conteúdo/mtime altera assinatura; marcador reload também
    (vpn / "gw-1.wg.conf").write_text("[Interface]\n# mudou\n")
    s2 = profile_signature(vpn, "gw-1")
    assert s2 != s1
    (vpn / "gw-1.reload").write_text("1")
    assert profile_signature(vpn, "gw-1") != s2
    # openvpn só é detectado com .ovpn + .auth
    (vpn / "gw-1.wg.conf").unlink()
    (vpn / "gw-1.ovpn").write_text("client\n")
    assert detect_mode(vpn, "gw-1") is None
    (vpn / "gw-1.auth").write_text("u\np\n")
    assert detect_mode(vpn, "gw-1") == "openvpn"
    assert detect_mode(vpn, "gw-1", "wireguard") is None
    assert detect_mode(vpn, "gw-1", "openvpn") == "openvpn"


def test_static_egress_dashboard_crud(tmp_path):
    cfg = tmp_path / "proxies.yaml"
    pool = StaticEgressPool(cfg)
    assert pool.admin_list() == [] and pool.enabled is False
    p = pool.upsert({
        "host": "203.0.113.10", "port": 1080, "username": "u1", "password": "s1",
        "country": "DE", "city": "Frankfurt", "label": "VPS DE",
    }, name="Cliente-DE")
    assert p["name"] == "cliente-de" and p["has_password"] is True and p["geo"]["country"] == "DE"
    assert "password" not in p and "s1" not in json.dumps(p)
    listed = pool.admin_list()
    assert listed[0]["username"] == "u1" and "password" not in listed[0] and listed[0]["has_password"] is True
    assert pool.enabled and pool.names() == ["cliente-de"] and pool.get("cliente-de").password == "s1"
    assert oct(stat.S_IMODE(cfg.stat().st_mode)) == "0o600"
    doc = yaml.safe_load(cfg.read_text())
    assert doc["version"] == 1 and doc["proxies"][0]["country"] == "DE" and doc["proxies"][0]["password"] == "s1"
    # editar sem senha preserva a senha; geo/label atualizam
    p2 = pool.upsert({"host": "203.0.113.11", "port": 1081, "username": "u1", "country": "DE", "city": "Berlim", "label": "VPS DE 2"}, name="cliente-de")
    assert p2["port"] == 1081 and p2["geo"]["city"] == "Berlim" and pool.get("cliente-de").password == "s1"
    # trocar senha
    pool.upsert({"host": "203.0.113.11", "port": 1081, "username": "u1", "password": "s2"}, name="cliente-de")
    assert pool.get("cliente-de").password == "s2"
    # segundo proxy + matching
    pool.upsert({"host": "198.51.100.20", "port": 1080, "country": "US", "city": "New York"}, name="us-1")
    assert pool.matching_names({"mode": "region", "region": "NA"}) == ["us-1"]
    # inválidos não corrompem o arquivo
    with pytest.raises(StaticEgressError):
        pool.upsert({"host": "203.0.113.1", "port": 70000}, name="bad")
    with pytest.raises(StaticEgressError):
        pool.upsert({"host": "203.0.113.1", "port": 1080, "country": "ZZ"}, name="bad2")
    assert pool.names() == ["cliente-de", "us-1"]
    assert pool.delete("cliente-de") is True and pool.delete("cliente-de") is False
    assert pool.names() == ["us-1"]
    # pool novo relê do disco (persistência)
    fresh = StaticEgressPool(cfg)
    assert fresh.names() == ["us-1"] and fresh.get("us-1").geo["country"] == "US"
