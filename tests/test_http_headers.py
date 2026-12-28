from __future__ import annotations

import pytest

from egress.broker.core import PolicyError, sanitize_http_headers


def test_sanitize_headers_drops_framing_and_hop_by_hop():
    clean = sanitize_http_headers(
        {
            "Content-Length": "999",
            "Transfer-Encoding": "chunked",
            "Host": "evil.example",
            "Connection": "keep-alive",
            "Keep-Alive": "timeout=5",
            "Proxy-Connection": "keep-alive",
            "Upgrade": "h2c",
            "TE": "trailers",
            "Trailer": "Expires",
            "X-Teste": "1",
            "User-Agent": "egress-test/1.0",
            "Accept": "application/json",
        }
    )
    assert clean == {"X-Teste": "1", "User-Agent": "egress-test/1.0", "Accept": "application/json"}
    assert sanitize_http_headers(None) == {}
    assert sanitize_http_headers({}) == {}


@pytest.mark.parametrize(
    "bad",
    [
        {"X-Test\n": "1"},
        {"X-Test": "a\r\nX-Injected: 1"},
        {"Bad Name": "x"},
        {"Bad:Name": "x"},
        {"Content-Length ": "10"},
        {"": "x"},
        {"X-Test": "valor\nquebrado"},
    ],
)
def test_sanitize_headers_rejects_invalid(bad):
    with pytest.raises(PolicyError):
        sanitize_http_headers(bad)


def test_sanitize_headers_rejects_non_dict():
    with pytest.raises(PolicyError):
        sanitize_http_headers(["X: 1"])  # type: ignore[arg-type]
