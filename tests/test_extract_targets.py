from __future__ import annotations

from egress.broker.core import extract_targets, parse_exit_payload
from egress.policy import Scope

SCOPE = Scope.from_yaml(
    """
version: 1
default: deny
allow:
  domains: [example.com, "*.example.com"]
  cidrs: [93.184.216.0/24]
"""
)


def test_extract_targets_nmap_with_output_file():
    argv = ["nmap", "-sS", "-Pn", "-oN", "scan.txt", "-p", "443", "example.com"]
    targets = extract_targets(argv)
    assert targets == ["example.com"]
    assert SCOPE.check(targets[0])[0]


def test_extract_targets_url_and_cidr_and_hostport():
    argv = ["curl", "-sS", "https://api.example.com/v1?x=1", "--connect-timeout", "5"]
    assert extract_targets(argv) == ["api.example.com"]
    assert extract_targets(["ping", "-c", "1", "93.184.216.34"]) == ["93.184.216.34"]
    assert extract_targets(["nmap", "-sS", "93.184.216.0/28"]) == ["93.184.216.0/28"]
    assert extract_targets(["curl", "example.com:8443"]) == ["example.com"]
    # flag com '=' não vira alvo
    assert extract_targets(["curl", "--output=/tmp/out.json", "example.com"]) == ["example.com"]


def test_extract_targets_empty_and_flags_only():
    assert extract_targets(["nmap", "-sV", "-Pn"]) == []
    assert extract_targets(["curl", "-sS", "--max-time", "5"]) == []


def test_extract_targets_dedupes():
    assert extract_targets(["curl", "example.com", "example.com:443"]) == ["example.com"]


def test_parse_exit_payload_variants():
    r = parse_exit_payload('{"IsTor": true, "IP": "185.220.101.1"}')
    assert r["ip"] == "185.220.101.1" and r["is_tor"] is True

    r = parse_exit_payload("93.184.216.34\n")
    assert r["ip"] == "93.184.216.34" and r["is_tor"] is None

    r = parse_exit_payload('{"origin": "1.1.1.1, 2.2.2.2"}')
    assert r["ip"] == "1.1.1.1"

    r = parse_exit_payload("not an ip")
    assert r["ip"] is None
