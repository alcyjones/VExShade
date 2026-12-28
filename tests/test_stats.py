from __future__ import annotations

import pytest

from egress.broker.stats import StatsService, compute_stats, iso_utc, norm_target, parse_ts

NOW = 1798500000.0


def iso(offset: float) -> str:
    return iso_utc(NOW + offset)


def entry(offset: float, event: str, **kw) -> dict:
    e = {"ts": iso(offset), "event": event}
    e.update(kw)
    return e


class FakeGeo:
    enabled = True

    def info(self) -> dict:
        return {"enabled": True, "city_db": True, "asn_db": True, "source": "fake"}

    def lookup(self, ip):
        if ip == "203.0.113.10":
            return {"country": "BR", "country_name": "Brazil", "asn": "AS64500", "org": "Example ISP"}
        if ip == "198.51.100.7":
            return {"country": "DE", "country_name": "Germany", "asn": "AS64501", "org": "Other"}
        return None


def sample_entries() -> list[dict]:
    return [
        entry(-30, "session_create", session="s1", plane="proxy", client="mcp-stdio"),
        entry(-20, "connect_allow", session="s1", plane="proxy", target="example.com:443", client="socks5", exit_ip="203.0.113.10", exit_is_tor=True),
        entry(-15, "connect_allow", session="s1", plane="proxy", target="example.com:80", client="socks5", exit_ip="203.0.113.10", exit_is_tor=True),
        entry(-10, "http_request", session="s1", plane="proxy", target="example.com:443", status=200, client="mcp-http", exit_ip="198.51.100.7", exit_is_tor=True),
        entry(-5, "http_request", session="s1", plane="proxy", target="example.org:443", status=403, client="web", exit_ip=None),
        entry(-5, "http_error", session="s1", plane="proxy", target="example.net", client="web"),
        entry(-5, "connect_deny", session="s1", plane="proxy", target="evil.example", client="socks5"),
        entry(-5, "connect_error", session="s1", plane="proxy", target="down.example", client="socks5"),
        entry(-5, "rate_limited", session="s1", plane="proxy", target="slow.example", client="socks5"),
        entry(-5, "exec_allow", session="s2", plane="l3", target="l3.example,other.example", client="mcp-http", exit_ip="203.0.113.10", exit_is_tor=False),
        entry(-5, "exec_deny", session="s2", plane="l3", target="denied.example", client="mcp-http"),
        entry(-5, "egress_check", session="s1", plane="proxy", exit_ip="203.0.113.10", exit_is_tor=True, client="web"),
        entry(-5, "session_close", session="s1", plane="proxy", client="web"),
        entry(-5, "session_expire", session="s2", plane="l3", client="broker"),
        entry(-99999, "connect_allow", session="old", plane="proxy", target="old.example:80", client="socks5", exit_ip="192.0.2.1", exit_is_tor=True),
        {"ts": "invalid", "event": "connect_allow"},
    ]


def test_norm_target_and_parse_ts():
    assert norm_target("example.com:443") == "example.com"
    assert norm_target("example.com") == "example.com"
    assert norm_target("[2001:db8::1]:443") == "[2001:db8::1]"
    assert norm_target("") == "" and norm_target(None) == ""
    assert parse_ts("2026-12-28T10:00:00+00:00") is not None
    assert parse_ts("bad") is None and parse_ts(None) is None


def test_compute_stats_aggregates_window_with_geo():
    res = compute_stats(sample_entries(), window="24h", now=NOW, geo=FakeGeo())
    t = res["totals"]
    assert t["events"] == 14
    assert t["allowed"] == 2 and t["http_requests"] == 2 and t["denied"] == 3 and t["errors"] == 2
    assert t["connect_deny"] == 1 and t["rate_limited"] == 1 and t["exec_denied"] == 1
    assert t["connect_error"] == 1 and t["http_error"] == 1
    assert t["exec_allowed"] == 1
    assert t["sessions_created"] == 1 and t["sessions_closed"] == 1 and t["sessions_expired"] == 1
    assert t["egress_checks"] == 1 and t["exit_ips_distinct"] == 2
    assert res["http_status"] == {"2xx": 1, "3xx": 0, "4xx": 1, "5xx": 0, "other": 0}
    assert res["by_plane"]["proxy"]["allowed"] == 2 and res["by_plane"]["proxy"]["denied"] == 2
    assert res["by_plane"]["l3"]["exec"] == 1 and res["by_plane"]["l3"]["denied"] == 1
    assert res["by_client"]["socks5"] == 5
    assert res["by_client"]["mcp-http"] == 3
    assert res["by_client"]["web"] == 4
    assert res["by_client"]["mcp-stdio"] == 1 and res["by_client"]["broker"] == 1
    assert res["exit_coverage"]["connect_allow"] == {"total": 2, "with_exit_ip": 2}
    assert res["exit_coverage"]["http_request"] == {"total": 2, "with_exit_ip": 1}
    tops = {x["target"]: x["count"] for x in res["top_targets"]}
    assert tops["example.com"] == 3 and tops["example.org"] == 1 and tops["evil.example"] == 1
    assert "old.example" not in tops
    exits = {x["ip"]: x for x in res["exit_ips"]}
    assert set(exits) == {"203.0.113.10", "198.51.100.7"}
    assert exits["203.0.113.10"]["count"] == 3 and exits["203.0.113.10"]["is_tor"] is True
    assert exits["203.0.113.10"]["country"] == "BR" and exits["203.0.113.10"]["asn"] == "AS64500"
    assert exits["198.51.100.7"]["country"] == "DE" and exits["198.51.100.7"]["count"] == 1
    assert res["exit_countries"] == [{"country": "BR", "count": 3}, {"country": "DE", "count": 1}]
    assert res["geo"]["enabled"] is True
    assert sum(b["allow"] for b in res["series"]) == 2
    assert sum(b["http"] for b in res["series"]) == 2
    assert sum(b["deny"] for b in res["series"]) == 3
    assert sum(b["error"] for b in res["series"]) == 2
    assert len(res["series"]) == 24 and res["bucket_seconds"] == 3600


def test_compute_stats_without_geo_and_other_windows():
    entries = sample_entries()
    res = compute_stats(entries, window="1h", now=NOW)
    assert res["geo"]["enabled"] is False
    assert len(res["series"]) == 12 and res["bucket_seconds"] == 300
    assert all("country" not in x for x in res["exit_ips"])
    assert res["exit_countries"] == []
    res7 = compute_stats(entries, window="7d", now=NOW)
    assert len(res7["series"]) == 28 and res7["bucket_seconds"] == 21600
    res6 = compute_stats(entries, window="6h", now=NOW)
    assert len(res6["series"]) == 12 and res6["bucket_seconds"] == 1800


def test_compute_stats_empty_and_invalid_window():
    res = compute_stats([], window="24h", now=NOW)
    assert res["totals"]["events"] == 0 and res["top_targets"] == [] and res["exit_ips"] == []
    assert res["exit_coverage"]["connect_allow"] == {"total": 0, "with_exit_ip": 0}
    with pytest.raises(ValueError):
        compute_stats([], window="2h", now=NOW)


def test_stats_service_reads_file_and_caches(tmp_path):
    import json

    path = tmp_path / "audit.jsonl"
    lines = [json.dumps(e) for e in sample_entries()]
    lines.insert(2, "{ linha invalida")
    path.write_text("\n".join(lines) + "\n")
    svc = StatsService(path, geo=None)
    res = svc.compute("24h", now=NOW)
    assert res["totals"]["events"] == 14 and res["totals"]["allowed"] == 2
    # mudar o arquivo invalida o cache
    path.write_text(json.dumps(entry(-1, "connect_allow", session="s9", plane="proxy", target="new.example:443", exit_ip="203.0.113.10", exit_is_tor=True, client="socks5")) + "\n")
    res2 = svc.compute("24h", now=NOW)
    assert res2["totals"]["events"] == 1 and res2["top_targets"][0]["target"] == "new.example"
    with pytest.raises(ValueError):
        svc.compute("30d", now=NOW)
