from __future__ import annotations

import base64
import importlib.util
import stat
from pathlib import Path

import pytest

from egress.wireguard_conf import (
    WireGuardConfigError,
    killswitch_rules,
    normalize_wg_conf,
    parse_addresses,
    parse_endpoint,
    parse_wg_conf,
    render_wg_setconf,
    resolve_endpoint_ip,
    summarize,
)

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "import_wireguard.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("import_wireguard", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


KEY1 = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()
PKEY = base64.b64encode(bytes(range(2, 34))).decode()

SAMPLE = f"""\
[Interface]
# Device: Test Router
PrivateKey = {KEY1}
Address = 10.76.79.102/32,fc00:bbbb:bbbb:bb01::d:4f65/128
DNS = 10.64.0.1
ListenPort = 51820
PostUp = /tmp/evil.sh
PreUp = /tmp/evil.sh
PostDown = /tmp/evil.sh
SaveConfig = true

[Peer]
PublicKey = {KEY2}
PresharedKey = {PKEY}
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 169.150.198.66:51820
"""


def test_parse_and_normalize_strips_dangerous_directives():
    iface, peer, removed = parse_wg_conf(SAMPLE)
    joined = " ".join(removed)
    assert "[Interface] postup" in joined and "[Interface] preup" in joined
    assert "[Interface] postdown" in joined and "[Interface] saveconfig" in joined
    assert "listenport" not in iface
    assert iface["address"].startswith("10.76.79.102/32")
    assert peer["endpoint"] == "169.150.198.66:51820"

    s = summarize(iface, peer)
    assert s["endpoint"] == "169.150.198.66:51820"
    assert s["addresses"] == ["10.76.79.102/32", "fc00:bbbb:bbbb:bb01::d:4f65/128"]
    assert s["dns"] == ["10.64.0.1"]
    assert s["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert s["mtu"] == 1420 and s["persistent_keepalive"] == "25" and s["has_preshared_key"] is True
    # nenhum segredo no resumo
    assert KEY1 not in str(s) and KEY2 not in str(s) and PKEY not in str(s)

    out = normalize_wg_conf(iface, peer)
    assert "PostUp" not in out and "PreUp" not in out and "SaveConfig" not in out and "ListenPort" not in out
    assert f"PrivateKey = {KEY1}" in out and f"PublicKey = {KEY2}" in out and f"PresharedKey = {PKEY}" in out
    assert "PersistentKeepalive = 25" in out
    assert out.endswith("\n")

    setconf = render_wg_setconf(iface, peer)
    assert "Address" not in setconf and "DNS" not in setconf and "MTU" not in setconf
    assert "PrivateKey" in setconf and "Endpoint = 169.150.198.66:51820" in setconf
    assert "Fwmark = 51820" in setconf
    setconf6 = render_wg_setconf(iface, peer, endpoint_override="[2001:db8::1]:51820")
    assert "Endpoint = [2001:db8::1]:51820" in setconf6


@pytest.mark.parametrize(
    "text, needle",
    [
        ("", "precisa conter as seções"),
        ("[Interface]\nAddress = 10.0.0.1/32\n", "precisa conter as seções"),
        (f"[Interface]\nPrivateKey = {KEY1}\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "sem Address"),
        (f"[Interface]\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "sem PrivateKey"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "sem PublicKey"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nEndpoint = 1.2.3.4:51820\n", "sem AllowedIPs"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\n", "sem Endpoint"),
        (f"[Interface]\nPrivateKey = not-a-key\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "PrivateKey com formato inválido"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 10.0.0.0/8\nEndpoint = 1.2.3.4:51820\n", "0.0.0.0/0"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = fc00::1/128\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "IPv4"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\nDNS = nao-e-ip\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "DNS inválido"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\nMTU = 99\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "MTU inválido"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4\n", "Endpoint inválido"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:99999\n", "porta inválida"),
        (f"[Interface]\nPrivateKey = {KEY1}\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = {KEY2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", "chave duplicada"),
        (f"PrivateKey = x\n[Interface]\nAddress = 10.0.0.1/32\n", "fora de uma seção"),
        (f"[Interface]\nPrivateKey = {KEY1}\nAddress = 10.0.0.1/32\n[Interface]\n[Peer]\n", "duplicada"),
    ],
)
def test_invalid_profiles_rejected(text, needle):
    with pytest.raises(WireGuardConfigError) as exc:
        parse_wg_conf(text)
    assert needle in str(exc.value)


def test_endpoint_parsing_and_resolution():
    assert parse_endpoint("169.150.198.66:51820") == ("169.150.198.66", 51820)
    assert parse_endpoint("[2001:db8::1]:51820") == ("2001:db8::1", 51820)
    assert parse_endpoint("se.example.net:51820") == ("se.example.net", 51820)
    assert resolve_endpoint_ip("169.150.198.66", 51820) == "169.150.198.66"
    assert resolve_endpoint_ip("2001:db8::1", 51820) == "2001:db8::1"
    resolved = resolve_endpoint_ip("localhost", 51820, timeout=2)
    assert resolved in ("127.0.0.1", "::1")
    with pytest.raises(WireGuardConfigError):
        parse_endpoint("bad host:51820")


def test_killswitch_rules_v4_v6_and_validation():
    r4 = killswitch_rules("169.150.198.66", 51820)
    assert "policy drop" in r4 and 'oifname "lo" accept' in r4
    assert "ip daddr 169.150.198.66 udp dport 51820 accept" in r4
    assert 'oifname "wg0" accept' in r4 and "tor-core" not in r4
    r6 = killswitch_rules("2001:db8::1", 51820)
    assert "ip6 daddr 2001:db8::1 udp dport 51820 accept" in r6
    with pytest.raises(WireGuardConfigError):
        killswitch_rules("not-an-ip", 51820)
    with pytest.raises(WireGuardConfigError):
        killswitch_rules("1.2.3.4", 70000)
    with pytest.raises(WireGuardConfigError):
        killswitch_rules("1.2.3.4", 51820, iface="bad iface")


def test_parse_addresses():
    a = parse_addresses("10.0.0.1/32, fc00::1/128")
    assert [str(x) for x in a] == ["10.0.0.1/32", "fc00::1/128"]
    with pytest.raises(WireGuardConfigError):
        parse_addresses("10.0.0.1/32,bad")


def test_import_script_writes_file_and_hides_secrets(tmp_path, capsys):
    mod = _load_script()
    src = tmp_path / "br-sao-wg-201.conf"
    src.write_text(SAMPLE)
    out_dir = tmp_path / "active"
    rc = mod.main(["--name", "gw-1", "--input", str(src), "--out-dir", str(out_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "169.150.198.66:51820" in out and "WireGuard direto" in out
    assert KEY1 not in out and KEY2 not in out and PKEY not in out
    dst = out_dir / "gw-1.wg.conf"
    assert dst.exists() and stat.S_IMODE(dst.stat().st_mode) == 0o600
    saved = dst.read_text()
    assert "PostUp" not in saved and "PrivateKey =" in saved and "Address = 10.76.79.102/32" in saved

    # erros: nome inválido e arquivo inexistente retornam 1 com mensagem
    assert mod.main(["--name", "../evil", "--input", str(src), "--out-dir", str(out_dir)]) == 1
    assert "nome do gateway inválido" in capsys.readouterr().err
    assert mod.main(["--name", "gw-2", "--input", str(tmp_path / "nao-existe.conf"), "--out-dir", str(out_dir)]) == 1
    assert "não foi possível ler o perfil" in capsys.readouterr().err
    # perfil inválido pelo conteúdo
    bad = tmp_path / "bad.conf"
    bad.write_text("[Interface]\nAddress = 10.0.0.1/32\n")
    assert mod.main(["--name", "gw-2", "--input", str(bad), "--out-dir", str(out_dir)]) == 1
    assert "erro:" in capsys.readouterr().err
