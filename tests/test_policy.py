from __future__ import annotations

import pytest

from egress.policy import RateLimiter, Scope, ScopeError

VALID = """
version: 1
default: deny
allow:
  domains:
    - example.com
    - "*.example.com"
  cidrs:
    - 93.184.216.0/24
rate_limit:
  per_target_rps: 2
  burst: 3
"""


def test_valid_scope_and_domain_matching():
    scope = Scope.from_yaml(VALID)
    assert scope.check("example.com")[0]
    assert scope.check("www.example.com")[0]
    assert scope.check("a.b.example.com")[0]
    assert scope.check("EXAMPLE.COM.")[0]
    assert scope.check("https://www.example.com/path?q=1")[0]
    assert scope.check("www.example.com:8080")[0]
    # wildcard não casa o apex; domínio fora da allowlist é negado
    assert not scope.check("notexample.com")[0]
    assert not scope.check("example.com.evil.net")[0]
    assert not scope.check("example.org")[0]


def test_wildcard_does_not_match_apex():
    scope = Scope.from_yaml("allow:\n  domains: ['*.example.com']\n")
    assert not scope.check("example.com")[0]
    assert scope.check("api.example.com")[0]
    assert not scope.check("badexample.com")[0]


def test_ip_and_cidr():
    scope = Scope.from_yaml(VALID)
    assert scope.check("93.184.216.34")[0]
    assert not scope.check("93.184.217.1")[0]
    assert scope.check_cidr("93.184.216.0/28")[0]
    assert not scope.check_cidr("93.184.216.0/23")[0]
    assert scope.check_cidr("93.184.216.34/32")[0]


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "172.16.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
        "203.0.113.10",
    ],
)
def test_private_and_reserved_always_denied(target):
    scope = Scope.from_yaml(VALID)
    ok, _ = scope.check(target)
    assert not ok


@pytest.mark.parametrize("name", ["localhost", "foo.local", "db.internal", "printer.lan", "metadata.google.internal", "intranet"])
def test_local_names_denied(name):
    scope = Scope.from_yaml(VALID)
    assert not scope.check(name)[0]


def test_empty_scope_denies_everything():
    scope = Scope.from_yaml("version: 1\ndefault: deny\nallow:\n  domains: []\n  cidrs: []\n")
    assert not scope.check("example.com")[0]
    assert not scope.check("93.184.216.34")[0]
    assert not scope.check("")[0]
    assert not scope.check("singlelabel")[0]


@pytest.mark.parametrize(
    "yaml_text",
    [
        "",
        "version: 2\nallow: {}\n",
        "default: allow\nallow: {}\n",
        "allow:\n  cidrs: ['10.0.0.0/8']\n",
        "allow:\n  cidrs: ['127.0.0.1/32']\n",
        "allow:\n  cidrs: ['203.0.113.0/24']\n",
        "allow:\n  cidrs: ['0.0.0.0/0']\n",
        "allow:\n  cidrs: ['::/0']\n",
        "allow:\n  cidrs: ['not-a-cidr']\n",
        "allow:\n  domains: ['http://example.com']\n",
        "allow:\n  domains: ['*example.com']\n",
        "allow:\n  domains: ['localhost']\n",
        "allow:\n  domains: ['.example.com']\n",
        "allow:\n  domains: ['1.2.3.4']\n",
        "allow:\n  domains: ['*.com']\n",  # TLD único não é FQDN válido? "com" não tem ponto -> inválido
        "allow:\n  extra: []\n",
        "rate_limit:\n  per_target_rps: 0\n",
        "rate_limit:\n  burst: 0\n",
        "foo: bar\n",
    ],
)
def test_invalid_scopes_rejected(yaml_text):
    with pytest.raises(ScopeError):
        Scope.from_yaml(yaml_text)


def test_to_dict():
    scope = Scope.from_yaml(VALID)
    d = scope.to_dict()
    assert d["allow"]["domains"] == ["example.com", "*.example.com"]
    assert d["allow"]["cidrs"] == ["93.184.216.0/24"]
    assert d["rate_limit"] == {"per_target_rps": 2.0, "burst": 3}
    assert d["default"] == "deny"


def test_rate_limiter_token_bucket():
    now = [0.0]
    limiter = RateLimiter(clock=lambda: now[0])
    assert limiter.allow("k", rate_rps=1.0, burst=2)
    assert limiter.allow("k", rate_rps=1.0, burst=2)
    assert not limiter.allow("k", rate_rps=1.0, burst=2)
    assert limiter.allow("other", rate_rps=1.0, burst=2)
    now[0] = 1.0
    assert limiter.allow("k", rate_rps=1.0, burst=2)
    assert not limiter.allow("k", rate_rps=1.0, burst=2)
    now[0] = 100.0
    assert limiter.allow("k", rate_rps=1.0, burst=2)
