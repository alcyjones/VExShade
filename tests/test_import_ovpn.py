from __future__ import annotations

import importlib.util
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "import_ovpn.py"


def _load():
    spec = importlib.util.spec_from_file_location("import_ovpn", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


mod = _load()

SAMPLE = """\
client
dev tun
proto udp
remote se-got-ovpn-001.mullvad.net 1194
resolv-retry infinite
nobind
persist-key
persist-tun
verb 3
cipher AES-256-GCM
auth SHA512
remote-cert-tls server
auth-user-pass
up /tmp/evil.sh
down /tmp/evil.sh
plugin /tmp/evil.so
script-security 3
socks-proxy 1.2.3.4 1080
block-outside-dns
register-dns
route-method exe
<ca>
-----BEGIN CERTIFICATE-----
FAKECA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
FAKECERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
FAKEKEY
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
FAKETA
-----END OpenVPN Static key V1-----
</tls-auth>
key-direction 1
"""


def test_normalize_forces_tcp_443_and_strips_dangerous():
    normalized, info = mod.normalize_profile(SAMPLE)
    lines = normalized.splitlines()
    assert "proto tcp" in lines and not any(l.startswith("proto udp") for l in lines)
    assert "remote se-got-ovpn-001.mullvad.net 443" in lines
    for banned in (
        "up ", "down ", "plugin ", "script-security", "socks-proxy", "auth-user-pass",
        "block-outside-dns", "register-dns", "route-method",
    ):
        assert not any(l.startswith(banned) for l in lines if not l.startswith("#"))
    assert info["remote_host"] == "se-got-ovpn-001.mullvad.net"
    assert info["original_remote_port"] == 1194
    assert info["protos"] == ["udp"]
    assert info["has_inline_ca"] and info["has_inline_cert"] and info["has_inline_key"]
    assert "<ca>" in normalized and "FAKECA" in normalized and "key-direction 1" in lines
    # blocos inline preservados
    assert normalized.index("<ca>") < normalized.index("<cert>") < normalized.index("<key>") < normalized.index("<tls-auth>")
    assert any("substituído por tcp" in w for w in info["warnings"])
    assert any("porta original 1194" in w for w in info["warnings"])
    assert any("script/plugin" in w for w in info["warnings"])
    assert any("auth-user-pass" in w for w in info["warnings"])
    assert any("Windows" in w for w in info["warnings"])


def test_host_override_and_port():
    normalized, info = mod.normalize_profile(SAMPLE, host_override="198.51.100.7", port=8443)
    assert "remote 198.51.100.7 8443" in normalized.splitlines()
    assert info["remote_host"] == "198.51.100.7"


def test_invalid_profile():
    with pytest.raises(ValueError):
        mod.normalize_profile("client\ndev tun\nproto tcp\n")
    with pytest.raises(ValueError):
        mod.normalize_profile(SAMPLE, host_override="bad host name")


def test_credentials_mullvad_default_and_ivpn_requires_password():
    assert mod.resolve_credentials("mullvad", "1234567890123456", None, None) == ("1234567890123456", "m")
    with pytest.raises(ValueError):
        mod.resolve_credentials("ivpn", "user", None, None)
    assert mod.resolve_credentials("ivpn", "user", "secret", None) == ("user", "secret")
    with pytest.raises(ValueError):
        mod.resolve_credentials("ivpn", None, "secret", None)
    assert mod.resolve_credentials("ivpn", None, None, None) is None


def test_auth_file_and_write_outputs(tmp_path):
    auth = tmp_path / "cred.txt"
    auth.write_text("conta-ivpn\nsenha-ivpn\n\n")
    assert mod.resolve_credentials("ivpn", None, None, str(auth)) == ("conta-ivpn", "senha-ivpn")

    normalized, info = mod.normalize_profile(SAMPLE)
    out = mod.write_outputs(tmp_path / "active", "gw-1", normalized, ("12345", "m"), info)
    ovpn = Path(out["ovpn"])
    auth_out = Path(out["auth"])
    assert ovpn.name == "gw-1.ovpn" and auth_out.name == "gw-1.auth"
    assert auth_out.read_text() == "12345\nm\n"
    assert stat.S_IMODE(ovpn.stat().st_mode) == 0o600
    assert stat.S_IMODE(auth_out.stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        mod.write_outputs(tmp_path / "active", "../evil", normalized, None, info)
    with pytest.raises(ValueError):
        mod.write_outputs(tmp_path / "active", "gw 1", normalized, None, info)


def test_cli_without_credentials(tmp_path, capsys):
    src = tmp_path / "in.ovpn"
    src.write_text(SAMPLE)
    rc = mod.main(["--provider", "mullvad", "--name", "gw-2", "--input", str(src), "--out-dir", str(tmp_path / "out")])
    assert rc == 0
    assert (tmp_path / "out" / "gw-2.ovpn").exists()
    assert not (tmp_path / "out" / "gw-2.auth").exists()
    assert "credenciais não fornecidas" in capsys.readouterr().out
