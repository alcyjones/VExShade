"""Histórico persistente em SQLite (Fase 3): amostras de saúde/uptime e rollups horários de eventos.

- ``health_samples``: uma linha por amostra do health monitor (Tor/latência, L3, política); retenção
  configurável (padrão 30 dias). Permite uptime de 7d/30d entre restarts do broker.
- ``hourly_events``: rollup (hora UTC × evento → contagem) recalculado periodicamente a partir do
  audit.jsonl; permite séries diárias de longo prazo sem varrer o JSONL inteiro a cada consulta.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .broker.stats import parse_ts

log = logging.getLogger("egress.history")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS health_samples (
    ts REAL PRIMARY KEY,
    tor INTEGER NOT NULL,
    tor_ms REAL,
    l3 INTEGER NOT NULL,
    gateways INTEGER NOT NULL DEFAULT 0,
    policy INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_ts ON health_samples(ts);
CREATE TABLE IF NOT EXISTS hourly_events (
    hour_ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (hour_ts, event)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


class HistoryStore:
    def __init__(self, db_path: str, retention_days: float = 30.0) -> None:
        self.db_path = str(db_path)
        self.retention_seconds = max(86400.0, float(retention_days or 30.0) * 86400.0)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self.last_error: str | None = None
        try:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(_SCHEMA)
            conn.commit()
            self._conn = conn
            log.info("histórico SQLite habilitado: %s", self.db_path)
        except Exception as exc:
            self.last_error = str(exc)
            self._conn = None
            log.error("não foi possível abrir o histórico SQLite (%s): %s", self.db_path, exc)

    @property
    def available(self) -> bool:
        return self._conn is not None

    def info(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": bool(self.db_path),
            "connected": self.available,
            "db_path": self.db_path,
            "retention_days": round(self.retention_seconds / 86400.0, 1),
            "error": self.last_error,
        }
        if self.available:
            try:
                out.update(self.stats())
            except Exception as exc:
                out["error"] = str(exc)
        return out

    def stats(self) -> dict[str, Any]:
        if self._conn is None:
            return {"samples": 0, "samples_oldest": None, "samples_newest": None, "rollup_hours": 0}
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM health_samples")
            n, oldest, newest = cur.fetchone()
            cur = self._conn.execute("SELECT COUNT(DISTINCT hour_ts) FROM hourly_events")
            hours = cur.fetchone()[0] or 0
        return {
            "samples": int(n or 0),
            "samples_oldest": _iso(oldest) if oldest else None,
            "samples_newest": _iso(newest) if newest else None,
            "rollup_hours": int(hours),
        }

    # --------------------------------------------------------------- saúde
    def save_health_sample(self, sample: dict[str, Any]) -> None:
        if self._conn is None:
            return
        ts = float(sample.get("t") or time.time())
        tor_ms = sample.get("tor_ms")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO health_samples (ts, tor, tor_ms, l3, gateways, policy) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, 1 if sample.get("tor") else 0, float(tor_ms) if tor_ms is not None else None,
                 1 if sample.get("l3") else 0, int(sample.get("gateways") or 0), 1 if sample.get("policy") else 0),
            )
            cutoff = time.time() - self.retention_seconds
            self._conn.execute("DELETE FROM health_samples WHERE ts < ?", (cutoff,))
            self._conn.commit()

    def health_samples(self, since: float, until: float | None = None) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        until = time.time() if until is None else float(until)
        with self._lock:
            cur = self._conn.execute(
                "SELECT ts, tor, tor_ms, l3, gateways, policy FROM health_samples WHERE ts >= ? AND ts <= ? ORDER BY ts ASC",
                (float(since), until),
            )
            rows = cur.fetchall()
        return [
            {"t": r[0], "tor": bool(r[1]), "tor_ms": r[2], "l3": bool(r[3]), "gateways": r[4], "policy": bool(r[5])}
            for r in rows
        ]

    # ------------------------------------------------------------- rollups
    def replace_rollups(self, entries: list[dict[str, Any]]) -> int:
        """Recalcula hourly_events a partir das entradas do audit (hora UTC × evento)."""
        if self._conn is None:
            return 0
        counts: Counter = Counter()
        for e in entries:
            if not isinstance(e, dict):
                continue
            ev = e.get("event") or ""
            ts = parse_ts(e.get("ts"))
            if not ev or ts is None:
                continue
            counts[(int(ts // 3600) * 3600, ev)] += 1
        rows = [(h, ev, c) for (h, ev), c in counts.items()]
        with self._lock:
            self._conn.execute("DELETE FROM hourly_events")
            self._conn.executemany("INSERT INTO hourly_events (hour_ts, event, count) VALUES (?, ?, ?)", rows)
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('rollup_updated_at', ?)", (_iso(time.time()),)
            )
            self._conn.commit()
        return len(rows)

    def event_rollups(self, since_hour: int) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        with self._lock:
            cur = self._conn.execute(
                "SELECT hour_ts, event, count FROM hourly_events WHERE hour_ts >= ? ORDER BY hour_ts ASC, event ASC",
                (int(since_hour),),
            )
            rows = cur.fetchall()
        return [{"hour_ts": r[0], "event": r[1], "count": r[2]} for r in rows]

    def daily_event_counts(self, days: int = 30, now: float | None = None) -> list[dict[str, Any]]:
        """Série diária (UTC) agregada dos rollups horários: allow/http/deny/error/events/auto_rotations."""
        now = time.time() if now is None else float(now)
        days = max(1, min(int(days), 365))
        today = int(now // 86400) * 86400
        start_day = today - (days - 1) * 86400
        buckets: dict[int, Counter] = {start_day + i * 86400: Counter() for i in range(days)}
        for row in self.event_rollups(start_day):
            day = (int(row["hour_ts"]) // 86400) * 86400
            b = buckets.get(day)
            if b is None:
                continue
            ev, c = row["event"], int(row["count"])
            b["events"] += c
            if ev == "connect_allow":
                b["allow"] += c
            elif ev == "http_request":
                b["http"] += c
            elif ev in ("connect_deny", "exec_deny", "rate_limited"):
                b["deny"] += c
            elif ev in ("connect_error", "http_error"):
                b["error"] += c
            elif ev == "auto_rotate":
                b["auto_rotations"] += c
        out = []
        for day in sorted(buckets):
            b = buckets[day]
            out.append({
                "day": _iso(day),
                "events": b["events"], "allow": b["allow"], "http": b["http"],
                "deny": b["deny"], "error": b["error"], "auto_rotations": b["auto_rotations"],
            })
        return out

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
