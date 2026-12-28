"""Agregação de estatísticas do audit log (JSONL) com cache por mtime.

Usado pelo endpoint ``GET /api/stats?window=1h|6h|24h|7d`` e pelos gráficos do dashboard.
A função ``compute_stats`` é pura (recebe as entradas) para facilitar os testes.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# janela -> (segundos, segundos por bucket)
WINDOWS: dict[str, tuple[int, int]] = {
    "1h": (3600, 300),
    "6h": (6 * 3600, 1800),
    "24h": (24 * 3600, 3600),
    "7d": (7 * 24 * 3600, 21600),
}
DENY_EVENTS = {"connect_deny", "exec_deny", "rate_limited"}
ERROR_EVENTS = {"connect_error", "http_error"}
_HOST_PORT_RE = re.compile(r"^(.*):(\d+)$")


def parse_ts(ts: Any) -> float | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def norm_target(target: Any) -> str:
    """Normaliza alvo para o Top: remove :porta de host:porta (mantém [IPv6])."""
    if not target:
        return ""
    t = str(target).strip()
    if not t:
        return ""
    if t.startswith("["):
        end = t.find("]")
        return t[: end + 1] if end > 0 else t
    m = _HOST_PORT_RE.match(t)
    if m:
        return m.group(1)
    return t


def compute_stats(entries: list[dict[str, Any]], window: str = "24h", now: float | None = None, geo: Any = None) -> dict[str, Any]:
    """Agrega entradas de auditoria na janela pedida (``now`` injetável em testes)."""
    if window not in WINDOWS:
        raise ValueError(f"janela inválida: {window!r} (use {', '.join(WINDOWS)})")
    secs, bucket = WINDOWS[window]
    now = time.time() if now is None else float(now)
    n_buckets = secs // bucket
    start = int(now // bucket) * bucket - (n_buckets - 1) * bucket
    end = start + n_buckets * bucket
    buckets = [{"t": iso_utc(start + i * bucket), "allow": 0, "http": 0, "deny": 0, "error": 0} for i in range(n_buckets)]

    totals: Counter = Counter()
    http_status: Counter = Counter()
    by_plane: dict[str, Counter] = defaultdict(Counter)
    by_client: Counter = Counter()
    targets: Counter = Counter()
    exits: Counter = Counter()
    exit_tor: dict[str, Any] = {}
    coverage = {"connect_allow": [0, 0], "http_request": [0, 0]}
    events_in_window = 0

    for e in entries:
        if not isinstance(e, dict):
            continue
        ts = parse_ts(e.get("ts"))
        if ts is None or ts < start or ts > now + 1:
            continue
        events_in_window += 1
        ev = e.get("event") or ""
        idx = min(n_buckets - 1, max(0, int((ts - start) // bucket)))
        plane = e.get("plane") or "unknown"
        by_client[e.get("client") or "unknown"] += 1
        target = norm_target(e.get("target"))

        if ev == "connect_allow":
            totals["allowed"] += 1
            buckets[idx]["allow"] += 1
            by_plane[plane]["allowed"] += 1
            coverage["connect_allow"][0] += 1
            if target:
                targets[target] += 1
            if e.get("exit_ip"):
                coverage["connect_allow"][1] += 1
        elif ev == "http_request":
            totals["http_requests"] += 1
            buckets[idx]["http"] += 1
            by_plane[plane]["http"] += 1
            coverage["http_request"][0] += 1
            if target:
                targets[target] += 1
            if e.get("exit_ip"):
                coverage["http_request"][1] += 1
            st = e.get("status")
            if isinstance(st, int) and 100 <= st < 600:
                http_status[f"{st // 100}xx"] += 1
            else:
                http_status["other"] += 1
        elif ev in DENY_EVENTS:
            totals["denied"] += 1
            buckets[idx]["deny"] += 1
            by_plane[plane]["denied"] += 1
            if ev == "connect_deny":
                totals["connect_deny"] += 1
                if target:
                    targets[target] += 1
            elif ev == "rate_limited":
                totals["rate_limited"] += 1
            elif ev == "exec_deny":
                totals["exec_denied"] += 1
        elif ev in ERROR_EVENTS:
            totals["errors"] += 1
            buckets[idx]["error"] += 1
            by_plane[plane]["errors"] += 1
            if ev == "connect_error":
                totals["connect_error"] += 1
            elif ev == "http_error":
                totals["http_error"] += 1
        elif ev == "exec_allow":
            totals["exec_allowed"] += 1
            by_plane[plane]["exec"] += 1
            if target:
                targets[target] += 1
        elif ev == "session_create":
            totals["sessions_created"] += 1
        elif ev == "session_close":
            totals["sessions_closed"] += 1
        elif ev == "session_expire":
            totals["sessions_expired"] += 1
        elif ev == "egress_check":
            totals["egress_checks"] += 1
        elif ev == "auto_rotate":
            totals["auto_rotations"] += 1

        if e.get("exit_ip") and ev != "egress_check":
            ip = e["exit_ip"]
            exits[ip] += 1
            tor_val = e.get("exit_is_tor")
            if ip not in exit_tor:
                exit_tor[ip] = tor_val
            elif tor_val is True:
                exit_tor[ip] = True
            elif exit_tor[ip] is None and tor_val is not None:
                exit_tor[ip] = tor_val

    geo_enabled = bool(geo is not None and getattr(geo, "enabled", False))
    exit_list: list[dict[str, Any]] = []
    exit_countries: Counter = Counter()
    if geo_enabled:
        for ip, count in exits.items():
            try:
                g = geo.lookup(ip)
            except Exception:
                g = None
            if g and g.get("country"):
                exit_countries[g["country"]] += count
    for ip, count in exits.most_common(12):
        item: dict[str, Any] = {"ip": ip, "count": count, "is_tor": exit_tor.get(ip)}
        if geo_enabled:
            try:
                g = geo.lookup(ip)
            except Exception:
                g = None
            if g:
                for k in ("country", "country_name", "city", "asn", "org"):
                    if g.get(k):
                        item[k] = g[k]
        exit_list.append(item)

    totals["events"] = events_in_window
    totals["exit_ips_distinct"] = len(exits)

    return {
        "window": window,
        "since": iso_utc(start),
        "until": iso_utc(end),
        "generated_at": iso_utc(now),
        "bucket_seconds": bucket,
        "totals": dict(totals),
        "http_status": {k: http_status.get(k, 0) for k in ("2xx", "3xx", "4xx", "5xx", "other")},
        "series": buckets,
        "by_plane": {p: dict(c) for p, c in sorted(by_plane.items())},
        "by_client": dict(by_client.most_common()),
        "top_targets": [{"target": t, "count": c} for t, c in targets.most_common(10)],
        "exit_ips": exit_list,
        "exit_countries": [{"country": c, "count": n} for c, n in exit_countries.most_common(12)],
        "exit_coverage": {k: {"total": v[0], "with_exit_ip": v[1]} for k, v in coverage.items()},
        "geo": geo.info() if hasattr(geo, "info") else {"enabled": False},
    }


class StatsService:
    """Lê o audit.jsonl sob demanda, recarrega só quando o arquivo muda e cacheia por bucket."""

    def __init__(self, audit_path: str | Path, geo: Any = None) -> None:
        self.path = Path(audit_path)
        self.geo = geo
        self._sig: tuple[int, int] | None = None
        self._entries: list[dict[str, Any]] = []
        self._cache: dict[str, dict[str, Any]] = {}

    def _load(self) -> list[dict[str, Any]]:
        try:
            st = self.path.stat()
        except OSError:
            return []
        sig = (st.st_mtime_ns, st.st_size)
        if sig != self._sig:
            entries: list[dict[str, Any]] = []
            try:
                with self.path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            entries.append(obj)
            except OSError:
                entries = []
            self._entries = entries
            self._sig = sig
            self._cache = {}
        return self._entries

    def compute(self, window: str = "24h", now: float | None = None) -> dict[str, Any]:
        if window not in WINDOWS:
            raise ValueError(f"janela inválida: {window!r} (use {', '.join(WINDOWS)})")
        entries = self._load()
        now = time.time() if now is None else float(now)
        _secs, bucket = WINDOWS[window]
        key = f"{window}:{int(now // bucket)}:{self._sig}"
        cached = self._cache.get(key)
        if cached is not None and now is None:
            return cached
        result = compute_stats(entries, window=window, now=now, geo=self.geo)
        if len(self._cache) > 24:
            self._cache.clear()
        self._cache[key] = result
        return result
