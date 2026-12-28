"""Núcleo do broker: estado, política, sessões, dial Tor, toolbox L3, checagens."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import re
import time
from collections import Counter, deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import yaml

from .. import __version__
from ..approvals import ApprovalError, ApprovalStore
from ..audit import AuditLog
from ..checkpoints import CheckpointStore, build_checkpoint, verify_checkpoint
from ..engagements import EngagementError, EngagementStore, empty_scope_yaml, scope_to_yaml
from ..mcp_agents import McpAgentError, McpAgentStore
from ..geo_options import (
    exit_pref_matches,
    geo_from_metadata,
    pref_label,
    pref_summary,
)
from ..history import HistoryStore
from ..policy import RateLimiter, Scope, ScopeError
from ..sessions import Session, SessionError, SessionManager
from ..static_egress import StaticEgressPool
from ..vpn_profiles import VpnProfileStore
from ..upstream import SocksConnectError, SocksError, http_connect, socks5_connect
from .alerts import AlertDispatcher
from .geo import GeoIP
from .report import (
    HAVE_ED25519,
    derive_signing_key,
    ed25519_key_id,
    ed25519_public_key_b64,
    report_key_id,
    report_key_source,
)
from ..session_store import make_session_store
from .stats import StatsService, norm_target, parse_ts

log = logging.getLogger("egress.broker")

MAX_HTTP_RESPONSE_BYTES = 256 * 1024
HANDSHAKE_TIMEOUT = 30.0
UPSTREAM_TIMEOUT = 20.0

# flags de ferramentas conhecidas que consomem o próximo token (arquivo/valor, não alvo)
_VALUE_FLAGS = {
    "-on", "-ox", "-og", "-oa", "-om", "--stylesheet", "--datadir", "--servicedb", "--versiondb",
    "-o", "--output", "-w", "--write-out", "-h", "--header", "-d", "--data", "--data-raw",
    "--data-binary", "--data-urlencode", "-a", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar",
    "-d", "--dump-header", "-t", "--upload-file", "-x", "--proxy", "-k", "--config", "-u", "--user",
    "--script", "--exclude", "--excludefile", "-p", "--top-ports", "--min-rate", "--max-rate",
    "--max-retries", "--host-timeout", "--max-scan-delay", "--min-hostgroup", "--max-hostgroup",
    "--output", "-e", "--referer", "--connect-timeout", "--max-time", "-m", "--resolve",
    "--cacert", "--cert", "--key", "-f", "--format", "-t", "--type",
}

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

DEFAULT_TOOLBOX_BINS = [
    "nmap", "curl", "ping", "dig", "host", "nslookup", "nc", "openssl", "whois", "traceroute", "jq",
]
_CLIENT_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")
_audit_client_var: ContextVar[str] = ContextVar("egress_audit_client", default="broker")
_audit_actor_var: ContextVar[str] = ContextVar("egress_audit_actor", default="system")


def sanitize_client(value: str | None, default: str = "admin") -> str:
    """Normaliza o identificador de cliente (header X-Egress-Client): [a-z0-9_.:-], até 32 chars."""
    v = (value or "").strip().lower()
    if not v:
        return default
    return v if _CLIENT_RE.match(v) else "unknown"


def set_audit_client(value: str | None, default: str = "broker") -> str:
    """Define o cliente atribuído aos eventos de auditoria do contexto assíncrono atual."""
    v = sanitize_client(value, default)
    _audit_client_var.set(v)
    return v


def audit_client() -> str:
    return _audit_client_var.get()


def set_audit_actor(value: str | None, default: str = "system") -> str:
    """Define o ator (admin/operator/viewer/mcp/client/system) atribuído aos eventos de auditoria."""
    v = sanitize_client(value, default)
    _audit_actor_var.set(v)
    return v


def audit_actor() -> str:
    return _audit_actor_var.get()


# --------------------------------------------------------------------- erros
class PolicyError(ValueError):
    """Entrada inválida ou operação não permitida para a sessão."""


class ConnectDenied(Exception):
    def __init__(self, reason: str, socks_code: int = 0x02, http_status: int = 403) -> None:
        super().__init__(reason)
        self.reason = reason
        self.socks_code = socks_code
        self.http_status = http_status


class ExecUnavailable(RuntimeError):
    pass


class ExecError(RuntimeError):
    pass


# ------------------------------------------------------------------ settings
@dataclass
class BrokerSettings:
    token: str
    tor_host: str = "tor-core"
    tor_port: int = 9050
    socks_port: int = 1080
    http_port: int = 8080
    policy_file: str = "/etc/egress/scope.yaml"
    audit_file: str = "/var/log/egress/audit.jsonl"
    run_dir: str = "/run/egress"
    gateway_slots: list[int] = field(default_factory=lambda: [1, 2])
    check_url: str = "https://check.torproject.org/api/ip"
    # portas publicadas no host (para exibição na web/snippets); 0 = usar as portas internas
    public_socks_port: int = 0
    public_http_port: int = 0
    # TTL (segundos) do cache de exit IP por (sessão, geração) ou por gateway L3
    exit_ip_ttl: float = 60.0
    # TTL (segundos) de inatividade das sessões; 0 desativa a expiração automática
    session_ttl: float = 7200.0
    # GeoIP offline (MMDB) — vazio desativa o respectivo banco
    geoip_city_db: str = "/etc/egress/geoip/GeoLite2-City.mmdb"
    geoip_asn_db: str = "/etc/egress/geoip/GeoLite2-ASN.mmdb"
    # Monitor de saúde / uptime
    health_sample_seconds: float = 30.0
    health_history_max: int = 2880
    audit_verify_interval_seconds: float = 300.0
    # Alertas (webhook genérico e/ou Telegram)
    alert_webhook_url: str = ""
    alert_telegram_bot_token: str = ""
    alert_telegram_chat_id: str = ""
    alert_cooldown_seconds: float = 300.0
    alert_error_spike_threshold: int = 0
    alert_error_spike_window_seconds: float = 300.0
    # Allowlist de binários exibida no playground L3 (mantida em sincronia com o toolbox)
    toolbox_allowed_bins: list[str] = field(default_factory=lambda: list(DEFAULT_TOOLBOX_BINS))
    # Fase 2: Redis opcional (sessões compartilhadas/persistentes); vazio = memória
    redis_url: str = ""
    admin_socket: str = "/run/egress/admin.sock"
    # Fase 2: métricas Prometheus
    metrics_enabled: bool = True
    metrics_port: int = 9109
    # Fase 2: auto-rotação e burnlist de exits por alvo
    auto_rotate_enabled: bool = True
    auto_rotate_threshold: int = 3
    auto_rotate_window_seconds: float = 300.0
    auto_rotate_statuses: list[int] = field(default_factory=lambda: [403, 429])
    burn_ttl_seconds: float = 3600.0
    # Fase 3: relatório assinado + histórico SQLite
    report_signing_key: str = ""
    history_db_path: str = "/var/log/egress/history.db"
    history_retention_days: float = 30.0
    # Fase 3: plugin de egress via SOCKS5 estático (proxy plane)
    static_egress_file: str = "/etc/egress/static_egress/proxies.yaml"
    # Fase 4: seleção de saída por localização (Tor verificado por GeoIP; metadados p/ L3 e estático)
    exit_pref_max_attempts: int = 10
    gateway_geo_dir: str = "/etc/egress/vpn"
    # URLs internas de MCP HTTP para diagnóstico na aba Integrações (ex.: mcp-http:8765 e alias ARTEX egress-mcp)
    mcp_probe_urls: list[str] = field(default_factory=list)
    # Fase 4A: engajamentos, governança MCP, aprovações, health-check de proxies e checkpoints da auditoria
    engagements_file: str = "/etc/egress/engagements.json"
    mcp_agents_file: str = "/run/egress/mcp_agents.json"
    approval_ttl_seconds: float = 180.0
    static_health_interval_seconds: float = 300.0
    audit_checkpoint_url: str = ""
    audit_checkpoint_interval_seconds: float = 300.0
    audit_checkpoint_file: str = "/var/log/egress/audit_checkpoints.jsonl"

    @classmethod
    def from_env(cls) -> "BrokerSettings":
        token = os.environ.get("BROKER_TOKEN", "")
        if not token:
            raise SystemExit("BROKER_TOKEN não definido (copie .env.example para .env e ajuste)")
        raw_slots = os.environ.get("GATEWAY_SLOTS", "1,2")
        slots: list[int] = []
        for part in raw_slots.split(","):
            part = part.strip()
            if part.isdigit():
                slots.append(int(part))
        socks_port = int(os.environ.get("BROKER_SOCKS_PORT", "1080"))
        http_port = int(os.environ.get("BROKER_HTTP_PORT", "8080"))
        try:
            exit_ttl = float(os.environ.get("EXIT_IP_TTL_SECONDS", "60"))
        except ValueError:
            exit_ttl = 60.0
        exit_ttl = max(5.0, min(exit_ttl, 3600.0))
        try:
            session_ttl = float(os.environ.get("SESSION_TTL_SECONDS", "7200"))
        except ValueError:
            session_ttl = 7200.0
        session_ttl = 0.0 if session_ttl <= 0 else max(60.0, min(session_ttl, 604800.0))

        def _num(name: str, default: float, lo: float, hi: float) -> float:
            try:
                val = float(os.environ.get(name, str(default)))
            except ValueError:
                val = default
            return max(lo, min(val, hi))

        health_sample = _num("HEALTH_SAMPLE_SECONDS", 30.0, 5.0, 3600.0)
        verify_interval = _num("AUDIT_VERIFY_INTERVAL_SECONDS", 300.0, 30.0, 86400.0)
        alert_cooldown = _num("ALERT_COOLDOWN_SECONDS", 300.0, 0.0, 86400.0)
        alert_spike_window = _num("ALERT_ERROR_SPIKE_WINDOW_SECONDS", 300.0, 30.0, 86400.0)
        try:
            alert_spike_threshold = max(0, int(float(os.environ.get("ALERT_ERROR_SPIKE_THRESHOLD", "0"))))
        except ValueError:
            alert_spike_threshold = 0
        raw_bins = os.environ.get("TOOLBOX_ALLOWED_BINS", "")
        bins = [b.strip() for b in raw_bins.split(",") if b.strip()] or list(DEFAULT_TOOLBOX_BINS)

        def _flag(name: str, default: bool = True) -> bool:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return default
            return raw.strip().lower() in ("1", "true", "yes", "on", "sim")

        auto_rotate_window = _num("AUTO_ROTATE_WINDOW_SECONDS", 300.0, 10.0, 86400.0)
        burn_ttl = _num("BURN_TTL_SECONDS", 3600.0, 60.0, 604800.0)
        try:
            auto_rotate_threshold = max(1, min(100, int(float(os.environ.get("AUTO_ROTATE_THRESHOLD", "3")))))
        except ValueError:
            auto_rotate_threshold = 3
        auto_statuses: list[int] = []
        for part in (os.environ.get("AUTO_ROTATE_STATUSES", "403,429") or "").split(","):
            part = part.strip()
            if part.isdigit() and 100 <= int(part) < 600:
                auto_statuses.append(int(part))
        auto_statuses = auto_statuses or [403, 429]
        metrics_enabled = _flag("METRICS_ENABLED", True)
        metrics_port = int(_num("METRICS_PORT", 9109.0, 1.0, 65535.0))
        admin_socket = os.environ.get("ADMIN_SOCKET", "/run/egress/admin.sock").strip() or "/run/egress/admin.sock"
        history_retention = _num("HISTORY_RETENTION_DAYS", 30.0, 1.0, 365.0)
        try:
            exit_pref_attempts = max(1, min(30, int(float(os.environ.get("EXIT_PREF_MAX_ATTEMPTS", "10")))))
        except ValueError:
            exit_pref_attempts = 10
        static_health_interval = _num("STATIC_HEALTH_INTERVAL_SECONDS", 300.0, 15.0, 86400.0)
        checkpoint_interval = _num("AUDIT_CHECKPOINT_INTERVAL_SECONDS", 300.0, 30.0, 86400.0)
        approval_ttl = _num("APPROVAL_TTL_SECONDS", 180.0, 10.0, 900.0)
        return cls(
            token=token,
            tor_host=os.environ.get("TOR_SOCKS_HOST", "tor-core"),
            tor_port=int(os.environ.get("TOR_SOCKS_PORT", "9050")),
            socks_port=socks_port,
            http_port=http_port,
            public_socks_port=int(os.environ.get("PUBLIC_SOCKS_PORT", str(socks_port))),
            public_http_port=int(os.environ.get("PUBLIC_HTTP_PORT", str(http_port))),
            policy_file=os.environ.get("POLICY_FILE", "/etc/egress/scope.yaml"),
            audit_file=os.environ.get("AUDIT_FILE", "/var/log/egress/audit.jsonl"),
            run_dir=os.environ.get("EGRESS_RUN_DIR", "/run/egress"),
            gateway_slots=slots or [1, 2],
            check_url=os.environ.get("EGRESS_CHECK_URL", "https://check.torproject.org/api/ip"),
            exit_ip_ttl=exit_ttl,
            session_ttl=session_ttl,
            geoip_city_db=os.environ.get("GEOIP_CITY_DB", "/etc/egress/geoip/GeoLite2-City.mmdb"),
            geoip_asn_db=os.environ.get("GEOIP_ASN_DB", "/etc/egress/geoip/GeoLite2-ASN.mmdb"),
            health_sample_seconds=health_sample,
            health_history_max=max(10, int(86400.0 / health_sample)),
            audit_verify_interval_seconds=verify_interval,
            alert_webhook_url=os.environ.get("ALERT_WEBHOOK_URL", ""),
            alert_telegram_bot_token=os.environ.get("ALERT_TELEGRAM_BOT_TOKEN", ""),
            alert_telegram_chat_id=os.environ.get("ALERT_TELEGRAM_CHAT_ID", ""),
            alert_cooldown_seconds=alert_cooldown,
            alert_error_spike_threshold=alert_spike_threshold,
            alert_error_spike_window_seconds=alert_spike_window,
            toolbox_allowed_bins=bins,
            redis_url=os.environ.get("REDIS_URL", "").strip(),
            admin_socket=admin_socket,
            metrics_enabled=metrics_enabled,
            metrics_port=metrics_port,
            auto_rotate_enabled=_flag("AUTO_ROTATE_ENABLED", True),
            auto_rotate_threshold=auto_rotate_threshold,
            auto_rotate_window_seconds=auto_rotate_window,
            auto_rotate_statuses=auto_statuses,
            burn_ttl_seconds=burn_ttl,
            report_signing_key=os.environ.get("REPORT_SIGNING_KEY", "").strip(),
            history_db_path=os.environ.get("HISTORY_DB_PATH", "/var/log/egress/history.db").strip(),
            history_retention_days=history_retention,
            static_egress_file=os.environ.get("STATIC_EGRESS_FILE", "/etc/egress/static_egress/proxies.yaml").strip(),
            exit_pref_max_attempts=exit_pref_attempts,
            gateway_geo_dir=os.environ.get("GATEWAY_GEO_DIR", "/etc/egress/vpn").strip(),
            mcp_probe_urls=[
                u.strip()
                for u in (os.environ.get("MCP_PROBE_URLS", "") or "").split(",")
                if u.strip()
            ],
            engagements_file=os.environ.get("ENGAGEMENTS_FILE", "/etc/egress/engagements.json").strip()
            or "/etc/egress/engagements.json",
            mcp_agents_file=os.environ.get("MCP_AGENTS_FILE", "/run/egress/mcp_agents.json").strip()
            or "/run/egress/mcp_agents.json",
            approval_ttl_seconds=approval_ttl,
            static_health_interval_seconds=static_health_interval,
            audit_checkpoint_url=os.environ.get("AUDIT_CHECKPOINT_URL", "").strip(),
            audit_checkpoint_interval_seconds=checkpoint_interval,
            audit_checkpoint_file=os.environ.get(
                "AUDIT_CHECKPOINT_FILE", "/var/log/egress/audit_checkpoints.jsonl"
            ).strip(),
        )


# --------------------------------------------------------- extração de alvos
def _looks_like_host(value: str) -> bool:
    host = value.strip().strip("[]")
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if _IPV4_RE.match(host):
        return True
    if "." not in host:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+", host):
        return False
    labels = host.split(".")
    return not labels[-1].isdigit()


def _looks_like_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def extract_targets(argv: list[str]) -> list[str]:
    """Heurística: extrai tokens de argv que parecem alvos (IP, CIDR, host, URL host:port).

    Flags conhecidas que consomem valor (ex.: -oN out.txt) são ignoradas junto com seu valor.
    """
    targets: list[str] = []
    skip_next = False
    for arg in argv[1:]:
        if skip_next:
            skip_next = False
            continue
        a = (arg or "").strip()
        if not a:
            continue
        if a.startswith("-"):
            low = a.lower()
            if "=" in low:
                key = low.split("=", 1)[0]
                if key in _VALUE_FLAGS:
                    continue
                a = a.split("=", 1)[1]
                if not a or a.startswith("-"):
                    continue
            else:
                if low in _VALUE_FLAGS:
                    skip_next = True
                continue
        if a.startswith(("@", "/", "./", "../", "~")) or a.startswith("\\"):
            continue
        if "://" in a:
            try:
                host = urlsplit(a).hostname
            except ValueError:
                host = None
            if host:
                targets.append(host)
            continue
        if _looks_like_cidr(a):
            targets.append(a)
            continue
        host = a
        if a.startswith("["):
            end = a.find("]")
            if end > 0:
                host = a[1:end]
        elif a.count(":") == 1:
            host = a.split(":", 1)[0]
        if _looks_like_host(host):
            targets.append(host)
    # dedupe preservando ordem
    seen: set[str] = set()
    out: list[str] = []
    for t in targets:
        key = t.lower()
        if key not in seen:
            seen.add(key)
            out.append(t)
    return out


def parse_exit_payload(text: str) -> dict:
    """Interpreta a resposta do endpoint de checagem (JSON IP/IsTor ou texto puro)."""
    raw = (text or "").strip()
    out: dict = {"ip": None, "is_tor": None, "raw": raw[:500]}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        data = None
    if isinstance(data, dict):
        ip = data.get("IP") or data.get("ip") or data.get("origin") or data.get("query")
        if isinstance(ip, str):
            ip = ip.split(",")[0].strip()
            out["ip"] = ip
        is_tor = data.get("IsTor")
        if is_tor is None and "is_tor" in data:
            is_tor = data.get("is_tor")
        if is_tor is not None:
            out["is_tor"] = bool(is_tor)
        if out["ip"]:
            return out
    # texto puro: primeiro token IPv4 ou IPv6 válido
    for token in re.split(r"[\s,;]+", raw):
        token = token.strip().strip('"\'')
        try:
            out["ip"] = str(ipaddress.ip_address(token))
            return out
        except ValueError:
            continue
    return out


# -------------------------------------------------------------------- estado
_FORBIDDEN_REQUEST_HEADERS = {
    "content-length", "transfer-encoding", "host", "connection", "keep-alive",
    "proxy-connection", "upgrade", "te", "trailer",
}


def sanitize_http_headers(headers: dict | None) -> dict[str, str]:
    """Valida cabeçalhos do usuário e remove os que o httpx precisa controlar.

    Cabeçalhos de enquadramento (Content-Length, Transfer-Encoding, Host, ...) são definidos
    pelo httpx/h11 a partir do corpo real. Deixá-los vir do cliente permite dessincronizar o
    framing (ex.: Content-Length maior/menor que o body) e gerar LocalProtocolError no h11.
    Nomes/valores com CR/LF, espaços no nome ou ':' no nome são rejeitados com PolicyError (400).
    """
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise PolicyError("headers deve ser um objeto")
    clean: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = str(raw_name)
        value = str(raw_value)
        if (
            not name
            or any(ch.isspace() for ch in name)
            or ":" in name
            or any(ch in value for ch in "\r\n")
        ):
            raise PolicyError(f"cabeçalho inválido: {name!r}")
        if name.lower() in _FORBIDDEN_REQUEST_HEADERS:
            continue  # httpx define corretamente a partir do corpo/URL
        clean[name] = value
    return clean


class BrokerState:
    def __init__(
        self,
        settings: BrokerSettings,
        manager: SessionManager | None = None,
        audit: AuditLog | None = None,
        limiter: RateLimiter | None = None,
    ) -> None:
        self.settings = settings
        self.gateways = [f"gw-{slot}" for slot in settings.gateway_slots]
        self.run_dir = Path(settings.run_dir)
        self.session_store = make_session_store(settings.redis_url)
        self.static_egress = StaticEgressPool(settings.static_egress_file)
        self.vpn_profiles = VpnProfileStore(settings.gateway_geo_dir, self.gateways)
        # Fase 4A: engajamentos, governança MCP, aprovações, checkpoints e saúde de proxies estáticos
        self.engagements = EngagementStore(settings.engagements_file)
        self.mcp_agents = McpAgentStore(settings.mcp_agents_file)
        self.approvals = ApprovalStore(settings.approval_ttl_seconds)
        self.checkpoints = CheckpointStore(settings.audit_checkpoint_file or None)
        self.static_health_last: dict[str, Any] | None = None
        self.manager = manager or SessionManager(
            self.gateways,
            store=self.session_store,
            default_ttl=settings.session_ttl,
            static_upstreams=self.static_egress.names(),
        )
        if not self.manager.static_upstreams and self.static_egress.names():
            self.manager.static_upstreams = self.static_egress.names()
        self.manager.upstream_health = self._healthy_upstream_filter
        self.audit = audit or AuditLog(settings.audit_file)
        # Fase 4A: rate limiter token bucket compartilhado no Redis (fallback em memória)
        self.limiter = limiter or RateLimiter(shared=self.session_store)
        self.started_at = time.time()
        self.event_counts: Counter = Counter()
        self.http_status_counts: Counter = Counter()
        self.auto_rotate_counts: Counter = Counter()
        self._block_hits: dict[tuple[str, str], list[float]] = {}
        self._burned: dict[tuple[str, str], float] = {}
        self.last_audit_verify_ok: bool | None = None
        self.geo = GeoIP(settings.geoip_city_db, settings.geoip_asn_db)
        self.alerts = AlertDispatcher(
            webhook_url=settings.alert_webhook_url,
            telegram_bot_token=settings.alert_telegram_bot_token,
            telegram_chat_id=settings.alert_telegram_chat_id,
            cooldown_seconds=settings.alert_cooldown_seconds,
        )
        self.stats = StatsService(settings.audit_file, self.geo)
        self.history: HistoryStore | None = (
            HistoryStore(settings.history_db_path, retention_days=settings.history_retention_days)
            if settings.history_db_path
            else None
        )
        self.report_key: bytes = derive_signing_key(settings.report_signing_key, settings.token)
        self.health_history: deque[dict[str, Any]] = deque(maxlen=max(10, int(settings.health_history_max)))
        self._last_policy_alert: str | None = None
        self._gateway_geo_errors: set[str] = set()
        self._policy: Scope | None = None
        self._policy_sig: tuple[int, int] | None = None
        self.policy_error: str | None = None
        self._exit_cache: dict[str, dict] = {}
        self._exit_locks: dict[str, asyncio.Lock] = {}
        self._reload_policy(initial=True)

    # ---------------------------------------------------------------- policy
    def _policy_sig_for(self, path: Path) -> tuple[int, int] | None:
        try:
            st = path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _reload_policy(self, initial: bool = False) -> None:
        path = Path(self.settings.policy_file)
        sig = self._policy_sig_for(path)
        if sig is None:
            msg = f"arquivo de escopo não encontrado: {path}"
            if initial or self._policy is None:
                raise SystemExit(msg)
            if self.policy_error != msg:
                self.policy_error = msg
                self._notify_policy_error(msg)
            return
        if not initial and sig == self._policy_sig:
            return
        try:
            scope = Scope.load(path)
            self._policy = scope
            self._policy_sig = sig
            self.policy_error = None
            self._last_policy_alert = None
        except (ScopeError, OSError, UnicodeDecodeError) as exc:
            msg = str(exc)
            if self.policy_error != msg:
                self.policy_error = msg
                self._notify_policy_error(msg)
            log.warning("escopo inválido em %s (mantendo política anterior): %s", path, exc)

    def _notify_policy_error(self, msg: str) -> None:
        if self._last_policy_alert == msg:
            return
        self._last_policy_alert = msg
        self.notify("policy_error", msg, severity="critical", key="policy_error")

    def static_upstream_names(self) -> list[str]:
        """Recarrega o YAML de egress estático (se mudou) e mantém a lista de upstreams do manager."""
        self.static_egress.refresh()
        names = self.static_egress.names()
        if names != self.manager.static_upstreams:
            self.manager.static_upstreams = names
        return names

    def get_policy(self) -> Scope:
        self._reload_policy()
        self.static_upstream_names()
        if self._policy is None:  # pragma: no cover - protegido pelo __init__
            raise PolicyError("política indisponível")
        return self._policy

    def policy_yaml(self) -> str:
        path = Path(self.settings.policy_file)
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return self.get_policy().raw

    def set_policy(self, yaml_text: str) -> Scope:
        scope = Scope.from_yaml(yaml_text)  # valida antes de gravar (ScopeError)
        path = Path(self.settings.policy_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(yaml_text, encoding="utf-8")
        os.replace(tmp, path)
        self._policy = scope
        self._policy_sig = self._policy_sig_for(path)
        self.policy_error = None
        self._audit(
            "policy_update",
            domains=len(scope.allow_domains),
            cidrs=len(scope.allow_cidrs),
        )
        self.notify(
            "policy_update",
            f"Escopo atualizado: {len(scope.allow_domains)} domínio(s), {len(scope.allow_cidrs)} CIDR(s)",
            severity="warning",
        )
        return scope

    # ------------------------------------------ Fase 4A: engajamentos (escopo + janela)
    def engagements_info(self) -> dict[str, Any]:
        """Lista pública de engajamentos + ativo + backup de escopo + status de expiração."""
        info = self.engagements.list_public()
        info["active_scope_matches"] = None
        active = info.get("active")
        if isinstance(active, dict):
            scope = active.get("scope") or {}
            cur = self.get_policy()
            info["active_scope_matches"] = (
                sorted(cur.allow_domains) == sorted(scope.get("domains") or [])
                and sorted(str(n) for n in cur.allow_cidrs) == sorted(scope.get("cidrs") or [])
            )
        return info

    def activate_engagement(self, engagement_id: str) -> dict[str, Any]:
        """Ativa um engajamento: guarda o escopo atual e aplica o escopo dele (janela validada)."""
        current_yaml = self.policy_yaml()
        if not self.engagements.scope_backup():
            self.engagements.set_scope_backup(current_yaml, engagement_id)
        eng = self.engagements.activate(engagement_id)  # valida existência/janela
        yaml_text = scope_to_yaml(
            eng.get("scope") or {},
            header_lines=[
                f"# Engajamento ativo: {eng['id']} — {eng['name']} (gerenciado pelo dashboard; desative para restaurar)"
            ],
        )
        self.set_policy(yaml_text)
        scope = eng.get("scope") or {}
        self._audit(
            "engagement_activate",
            engagement=eng["id"],
            name=eng["name"],
            client=eng.get("client") or None,
            domains=len(scope.get("domains") or []),
            cidrs=len(scope.get("cidrs") or []),
            starts_at=eng.get("starts_at"),
            ends_at=eng.get("ends_at"),
        )
        return self.engagements_info()["active"] or eng

    def deactivate_engagement(self, restore_previous: bool = True) -> dict[str, Any]:
        """Desativa o engajamento ativo: restaura o escopo anterior (padrão) ou aplica nega tudo."""
        if not self.engagements.active():
            raise EngagementError("nenhum engajamento ativo")
        res = self.engagements.deactivate(restore_backup=restore_previous)
        eng = res.get("engagement") or {}
        backup = res.get("backup") or {}
        restored = False
        if restore_previous and isinstance(backup, dict) and backup.get("yaml"):
            self.set_policy(str(backup["yaml"]))
            restored = True
        else:
            self.set_policy(empty_scope_yaml("engajamento desativado"))
        self._audit(
            "engagement_deactivate",
            engagement=eng.get("id"),
            name=eng.get("name"),
            restored_previous=restored,
        )
        return {"deactivated": bool(eng), "restored_previous": restored, "engagements": self.engagements_info()}

    def restore_scope_backup(self) -> dict[str, Any]:
        """Restaura manualmente o escopo anterior salvo quando um engajamento foi ativado."""
        yaml_text = self.engagements.pop_scope_backup()
        if not yaml_text:
            raise EngagementError("não há escopo salvo em backup")
        self.set_policy(yaml_text)
        self._audit("engagement_restore_backup", detail="escopo restaurado do backup")
        return {"restored": True, "engagements": self.engagements_info()}

    def enforce_engagement_expiry(self, now: float | None = None) -> dict[str, Any] | None:
        """Se o engajamento ativo passou de ``ends_at``, aplica escopo vazio (fail-closed)."""
        expired = self.engagements.expire_due(now)
        if not expired:
            return None
        self.set_policy(empty_scope_yaml(f"engajamento {expired.get('id')} expirado"))
        self._audit(
            "engagement_expire",
            engagement=expired.get("id"),
            name=expired.get("name"),
            ends_at=expired.get("ends_at"),
        )
        self.notify(
            "engagement_expire",
            f"Engajamento '{expired.get('name')}' expirou — escopo fail-closed (nega tudo) até reativar/restaurar",
            severity="critical",
            key="engagement_expire",
        )
        return expired

    # ------------------------------------------ Fase 4A: saúde dos proxies estáticos
    def _healthy_upstream_filter(self, names: list[str]) -> list[str]:
        """Remove proxies marcados como unhealthy pelo último health-check."""
        return [n for n in names if (self.static_egress.health_of(n) or {}).get("ok") is not False]

    @staticmethod
    def _static_httpx_url(proxy: Any) -> str:
        scheme = "http" if getattr(proxy, "kind", "socks5") == "http" else "socks5h"
        cred = ""
        if proxy.username:
            cred = f"{quote(str(proxy.username), safe='')}:{quote(str(proxy.password or ''), safe='')}@"
        return f"{scheme}://{cred}{proxy.host}:{int(proxy.port)}"

    async def check_static_proxies(self, timeout: float = 8.0) -> dict[str, Any]:
        """Testa cada proxy estático (IP/latência via check_url) e marca saúde p/ rotação."""
        self.static_egress.refresh()
        proxies = list(self.static_egress.proxies.values())
        results: dict[str, dict[str, Any]] = {}
        for proxy in proxies:
            started = time.perf_counter()
            result: dict[str, Any]
            try:
                async with httpx.AsyncClient(
                    proxy=self._static_httpx_url(proxy), timeout=timeout, follow_redirects=False
                ) as client:
                    resp = await client.get(self.settings.check_url)
                latency = round((time.perf_counter() - started) * 1000.0, 1)
                ip = None
                try:
                    body = resp.json()
                    if isinstance(body, dict):
                        ip = body.get("IP") or body.get("ip") or body.get("origin")
                except ValueError:
                    ip = None
                ok = resp.status_code == 200
                result = {
                    "ok": ok,
                    "status": resp.status_code,
                    "latency_ms": latency,
                    "exit_ip": ip,
                    "checked_at": time.time(),
                    "error": None if ok else f"HTTP {resp.status_code}",
                }
            except Exception as exc:
                result = {
                    "ok": False,
                    "status": None,
                    "latency_ms": round((time.perf_counter() - started) * 1000.0, 1),
                    "exit_ip": None,
                    "checked_at": time.time(),
                    "error": f"{exc.__class__.__name__}: {str(exc)[:160]}",
                }
            prev = self.static_egress.health_of(proxy.name)
            self.static_egress.set_health(proxy.name, result)
            if prev.get("ok") is not False and result["ok"] is False:
                self.notify(
                    "static_proxy_down",
                    f"Proxy estático '{proxy.name}' falhou no health-check: {result.get('error')}",
                    severity="warning",
                    key=f"static_{proxy.name}",
                )
            elif prev.get("ok") is False and result["ok"] is True:
                self.notify(
                    "static_proxy_up",
                    f"Proxy estático '{proxy.name}' voltou ao normal ({result.get('latency_ms')} ms)",
                    severity="info",
                    key=f"static_{proxy.name}",
                )
            results[proxy.name] = result
        summary = {
            "checked": len(proxies),
            "healthy": sum(1 for r in results.values() if r.get("ok")),
            "unhealthy": sum(1 for r in results.values() if not r.get("ok")),
            "checked_at": time.time(),
            "proxies": results,
        }
        self.static_health_last = summary
        return summary

    # ------------------------------------------ Fase 4A: checkpoints externos da auditoria
    async def create_audit_checkpoint(self, deliver: bool = True) -> dict[str, Any]:
        """Cria checkpoint assinado do cabeçalho da cadeia e tenta entregar ao webhook externo."""
        verify = self.audit.verify()
        last = self.checkpoints.list(limit=1)
        prev_id = ((last[0].get("payload") or {}).get("id")) if last else None
        entry = build_checkpoint(verify, self.report_key, previous_id=prev_id)
        url = self.settings.audit_checkpoint_url
        delivery: dict[str, Any] = {
            "attempted": False,
            "ok": None,
            "url": url or None,
            "status": None,
            "at": None,
            "error": None,
        }
        if deliver and url:
            delivery["attempted"] = True
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        url,
                        json={"type": "egress-audit-checkpoint/v1", "checkpoint": entry},
                    )
                delivery["status"] = resp.status_code
                delivery["ok"] = 200 <= resp.status_code < 300
                delivery["at"] = time.time()
                if not delivery["ok"]:
                    delivery["error"] = f"HTTP {resp.status_code}"
            except Exception as exc:
                delivery["ok"] = False
                delivery["at"] = time.time()
                delivery["error"] = f"{exc.__class__.__name__}: {str(exc)[:160]}"
        entry["delivery"] = delivery
        self.checkpoints.append(entry)
        return entry

    # ----------------------------------------------------------------- auth
    def authenticate_proxy(self, session_id: str, token: str) -> Session | None:
        if not session_id or not token:
            return None
        if not hmac.compare_digest(token.encode(), self.settings.token.encode()):
            return None
        session = self.manager.get(session_id)
        if session is None or session.plane != "proxy":
            return None
        return session

    # ------------------------------------------------- auditoria / atribuição
    def _audit(self, event: str, **fields: Any) -> dict:
        """Escreve no audit log atribuindo o cliente do contexto (web, mcp-stdio, mcp-http, socks5...)."""
        fields.setdefault("client", audit_client())
        fields.setdefault("actor", audit_actor())
        self.event_counts[event] += 1
        return self.audit.write(event, **fields)

    # --------------------------------------------------------------- alertas
    def notify(self, event: str, text: str, severity: str = "warning", key: str | None = None, force: bool = False) -> None:
        """Agenda o envio de um alerta (best-effort, nunca bloqueia o fluxo)."""
        if not self.alerts.enabled:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(self._notify_async(event, text, severity, key, force))

    async def _notify_async(self, event: str, text: str, severity: str, key: str | None, force: bool) -> None:
        try:
            status = await self.alerts.send(event, text, severity=severity, key=key, force=force)
        except Exception as exc:  # pragma: no cover - defesa extra
            log.warning("erro ao enviar alerta %s: %s", event, exc)
            status = "failed"
        if status == "sent":
            self._audit("alert_sent", detail=f"{event}: {text}"[:280], client="broker")
        elif status == "failed":
            self._audit("alert_failed", detail=f"{event}: falha ao enviar alerta", client="broker")

    async def send_test_alert(self) -> dict:
        """Envia um alerta de teste (ignora cooldown). Usado por POST /api/alerts/test."""
        if not self.alerts.enabled:
            return {
                "enabled": False,
                "sent": False,
                "targets": [],
                "detail": "Nenhum canal de alerta configurado (ALERT_WEBHOOK_URL ou ALERT_TELEGRAM_BOT_TOKEN + ALERT_TELEGRAM_CHAT_ID)",
            }
        status = await self.alerts.send("test", "Alerta de teste do egress", severity="info", key="test", force=True)
        self._audit("alert_test", detail=f"status={status}", client="broker")
        return {"enabled": True, "sent": status == "sent", "targets": self.alerts.targets, "detail": None if status == "sent" else status}

    # ------------------------------------------------------ auditoria / exit
    @staticmethod
    def _ctx(session: Session) -> dict:
        """Campos de contexto da sessão incluídos nos eventos de auditoria."""
        return {
            "session": session.id,
            "plane": session.plane,
            "label": session.label or None,
            "gateway": session.gateway,
            "upstream": session.upstream if session.plane == "proxy" else None,
            "exit_pref": pref_summary(session.exit_pref) if session.exit_pref else None,
            "iso_generation": session.generation if session.plane == "proxy" else None,
        }

    @staticmethod
    def _exit_ctx(exit_info: dict | None) -> dict:
        """Campos de exit IP incluídos nos eventos de auditoria."""
        info = exit_info or {}
        checked = info.get("checked_at")
        checked_iso = None
        if isinstance(checked, (int, float)):
            checked_iso = datetime.fromtimestamp(checked, timezone.utc).isoformat(timespec="seconds")
        return {
            "exit_ip": info.get("ip"),
            "exit_is_tor": info.get("is_tor"),
            "exit_checked_at": checked_iso,
            "exit_ip_stale": True if info.get("stale") else None,
            "exit_ip_error": info.get("error"),
        }

    def _proxy_endpoint(self, session: Session) -> dict:
        """Destino SOCKS5 efetivo do plano proxy: egress estático (se session.upstream) ou Tor."""
        if session.upstream:
            proxy = self.static_egress.get(session.upstream)
            if proxy is None:
                raise SocksError(
                    f"egress estático {session.upstream!r} não está configurado/carregado"
                )
            return {
                "host": proxy.host,
                "port": proxy.port,
                "username": proxy.username or None,
                "password": proxy.password or None,
                "is_tor": False,
                "type": proxy.kind,
                "label": f"static:{proxy.name}",
            }
        return {
            "host": self.settings.tor_host,
            "port": self.settings.tor_port,
            "username": session.isolation_user,
            "password": session.isolation_password,
            "is_tor": True,
            "type": "socks5",
            "label": "tor",
        }

    @staticmethod
    def _socks_proxy_url(endpoint: dict) -> str:
        host = str(endpoint["host"])
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        cred = ""
        if endpoint.get("username"):
            cred = f"{quote(str(endpoint['username']), safe='')}:{quote(str(endpoint.get('password') or ''), safe='')}@"
        scheme = "http" if endpoint.get("type") == "http" else "socks5h"
        return f"{scheme}://{cred}{host}:{int(endpoint['port'])}"

    def _exit_cache_key(self, session: Session) -> str:
        if session.plane == "proxy":
            # trocar a geração (rotate) invalida o cache: novo circuito = novo check
            return f"proxy:{session.id}:g{session.generation}"
        return f"l3:{session.gateway}"

    async def _lookup_exit(self, session: Session) -> dict:
        """Consulta o IP de saída real (sem cache).

        proxy: GET no check URL pelo mesmo isolamento SOCKS da sessão (mesmo circuito Tor);
        l3: curl dentro do netns do gateway (com kill switch/VPN).
        """
        checked_at = time.time()
        result: dict = {"ok": False, "ip": None, "is_tor": None, "checked_at": checked_at}
        try:
            if session.plane == "proxy":
                endpoint = self._proxy_endpoint(session)
                proxy_url = self._socks_proxy_url(endpoint)

                async def _do_check() -> httpx.Response:
                    async with httpx.AsyncClient(proxy=proxy_url, timeout=20.0, follow_redirects=True) as client:
                        return await client.get(self.settings.check_url)

                resp = await asyncio.wait_for(_do_check(), timeout=24.0)
                result.update(parse_exit_payload(resp.text))
                if result.get("ip") and result.get("is_tor") is None:
                    result["is_tor"] = endpoint["is_tor"]
                result["ok"] = bool(result.get("ip"))
            else:
                res = await self._toolbox_call(
                    session,
                    ["curl", "-sS", "--max-time", "20", "-A", "egress-check/0.1", self.settings.check_url],
                    30.0,
                )
                if res.get("error"):
                    raise ExecError(str(res["error"]))
                if res.get("exit_code") != 0:
                    raise ExecError((res.get("stderr") or "curl falhou").strip()[:300])
                result.update(parse_exit_payload(res.get("stdout", "")))
                result["ok"] = bool(result.get("ip"))
            if not result["ok"]:
                result["error"] = "não foi possível determinar o IP de saída"
        except asyncio.TimeoutError:
            result["error"] = "timeout na checagem de saída"
        except (ExecUnavailable, ExecError, httpx.HTTPError, OSError, SocksError) as exc:
            result["error"] = (str(exc) or exc.__class__.__name__)[:300]
        result["checked_at"] = checked_at
        return result

    def _remember_exit(self, key: str, entry: dict) -> None:
        if len(self._exit_cache) > 512 and key not in self._exit_cache:
            oldest = sorted(self._exit_cache.items(), key=lambda kv: kv[1].get("checked_at", 0))[:128]
            for old_key, _ in oldest:
                self._exit_cache.pop(old_key, None)
        self._exit_cache[key] = entry

    async def resolve_exit_ip(self, session: Session, *, force: bool = False) -> dict:
        """Retorna o exit IP observado para o isolamento/gateway atual, com cache TTL.

        O check usa as MESMAS credenciais SOCKS da sessão (IsolateSOCKSAuth mantém o mesmo
        circuito para a mesma chave de isolamento) ou o netns do gateway L3. O resultado
        fica em cache por ``EXIT_IP_TTL_SECONDS`` (padrão 60s). Em falha com valor anterior
        conhecido (e sem force), devolve o valor anterior marcado com ``stale=True`` sem
        bloquear a operação; a auditoria registra ``exit_ip_error``.
        """
        key = self._exit_cache_key(session)
        ttl = max(1.0, float(self.settings.exit_ip_ttl))

        def _fresh(entry: dict | None) -> bool:
            return bool(entry and (time.time() - float(entry.get("checked_at", 0))) < ttl)

        entry = self._exit_cache.get(key)
        if not force and _fresh(entry):
            return entry  # type: ignore[return-value]
        lock = self._exit_locks.setdefault(key, asyncio.Lock())
        async with lock:
            entry = self._exit_cache.get(key)
            if not force and _fresh(entry):
                return entry  # type: ignore[return-value]
            fresh = await self._lookup_exit(session)
            fresh["cache_key"] = key
            previous_ok = entry if (entry and entry.get("ok")) else None
            if fresh.get("ok"):
                self._remember_exit(key, fresh)
                return fresh
            if previous_ok is not None:
                if force:
                    # check explícito sempre reporta a falha atual, sem descartar o último valor bom
                    return fresh
                stale = dict(previous_ok)
                stale["stale"] = True
                stale["error"] = fresh.get("error")
                return stale
            self._remember_exit(key, fresh)
            return fresh

    async def _exit_for_audit(self, session: Session) -> dict:
        """Resolve o exit IP para o audit; nunca derruba a operação por falha do check."""
        try:
            return await self.resolve_exit_ip(session)
        except Exception as exc:  # pragma: no cover - defesa extra
            log.warning("falha ao resolver exit IP para auditoria: %s", exc)
            return {"ok": False, "ip": None, "checked_at": time.time(), "error": str(exc)[:200]}

    # -------------------------------------------------------------- conexão
    async def open_upstream(self, session: Session, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Aplica política + rate limit, audita (com exit IP) e conecta via Tor com isolamento."""
        target = f"{host}:{port}"
        policy = self.get_policy()
        ok, reason = policy.check(host)
        if not ok:
            self._audit("connect_deny", **self._ctx(session), target=target, detail=reason)
            raise ConnectDenied(reason, socks_code=0x02, http_status=403)

        key = f"{session.id}:{host.lower()}"
        if not self.limiter.allow(key, policy.rate_limit.per_target_rps, policy.rate_limit.burst):
            self._audit("rate_limited", **self._ctx(session), target=target)
            raise ConnectDenied(
                "rate limit excedido para o alvo", socks_code=0x02, http_status=429
            )

        if session.plane != "proxy":  # defesa em profundidade: open_upstream é só plano proxy
            raise ConnectDenied("sessão não é do plano proxy", socks_code=0x02, http_status=403)

        # burnlist + preferência de localização: pode rotacionar a sessão antes de discar
        exit_info, pref_ok, pref_err = await self._ensure_preferred_exit(session, host)
        if not pref_ok:
            self._audit(
                "connect_error", **self._ctx(session), target=target, detail=(pref_err or "preferência de saída não atendida")[:300]
            )
            raise ConnectDenied(
                pref_err or "não foi possível obter um exit compatível com a preferência",
                socks_code=0x01,
                http_status=503,
            )

        endpoint: dict = {}
        try:
            endpoint = self._proxy_endpoint(session)
            connect_fn = http_connect if endpoint.get("type") == "http" else socks5_connect
            reader, writer = await connect_fn(
                endpoint["host"],
                int(endpoint["port"]),
                host,
                port,
                username=endpoint.get("username"),
                password=endpoint.get("password"),
                timeout=UPSTREAM_TIMEOUT,
            )
        except SocksConnectError as exc:
            self._audit(
                "connect_error", **self._ctx(session), target=target, detail=str(exc)
            )
            code = exc.rep if 1 <= exc.rep <= 8 else 0x01
            label = "upstream estático" if session.upstream else "upstream Tor"
            raise ConnectDenied(f"{label}: {exc}", socks_code=code, http_status=502) from exc
        except SocksError as exc:
            self._audit(
                "connect_error", **self._ctx(session), target=target, detail=str(exc)
            )
            label = "upstream estático" if session.upstream else "upstream Tor"
            raise ConnectDenied(f"{label}: {exc}", socks_code=0x01, http_status=502) from exc

        session.requests += 1
        session.last_target = target
        self.manager.touch(session)
        self._audit(
            "connect_allow",
            **self._ctx(session),
            target=target,
            detail=reason,
            **self._exit_ctx(exit_info),
        )
        return reader, writer

    # -------------------------------------------------------------- toolbox
    def toolbox_socket(self, session: Session) -> Path:
        slot = self.manager.gateway_slot(session)
        return self.run_dir / f"toolbox-{slot}.sock"

    async def _toolbox_call(self, session: Session, argv: list[str], timeout: float) -> dict:
        sock = self.toolbox_socket(session)
        if not sock.exists():
            raise ExecUnavailable(
                f"toolbox do gateway {session.gateway} indisponível (suba com --profile vpn; socket {sock})"
            )
        info = self._gateway_runtime_info(session.gateway or "")
        if info and not info.get("up"):
            raise ExecUnavailable(
                f"gateway {session.gateway} com túnel fora do ar (kill switch ativo) — aguarde reconectar"
            )
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(sock)), 5.0)
        except (OSError, asyncio.TimeoutError) as exc:
            raise ExecUnavailable(f"falha ao conectar ao toolbox {session.gateway}: {exc}") from exc
        try:
            writer.write(json.dumps({"argv": argv, "timeout": timeout}).encode() + b"\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout + 15.0)
        except asyncio.TimeoutError as exc:
            raise ExecError("toolbox não respondeu a tempo") from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        if not line:
            raise ExecError("toolbox encerrou a conexão sem resposta")
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ExecError("resposta inválida do toolbox") from exc
        if not isinstance(data, dict):
            raise ExecError("resposta inválida do toolbox")
        return data

    async def exec_session(self, session: Session, argv: list[str], timeout: float = 120.0) -> dict:
        """Executa ferramenta no netns do gateway L3 da sessão, com checagem de escopo."""
        if session.plane != "l3":
            raise PolicyError("run_tool/exec é apenas para sessões l3; use http_request em sessões proxy")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise PolicyError("argv deve ser uma lista não vazia de strings")
        if "\x00" in "".join(argv):
            raise PolicyError("argv contém byte nulo")
        timeout = max(1.0, min(float(timeout), 1800.0))
        policy = self.get_policy()

        targets = extract_targets(argv)
        if not targets:
            self._audit(
                "exec_deny", **self._ctx(session), argv=argv[:20], detail="nenhum alvo detectado"
            )
            raise PolicyError(
                "nenhum alvo reconhecível em argv; informe o alvo (IP/domínio/CIDR/URL) explicitamente"
            )
        for target in targets:
            if _looks_like_cidr(target):
                ok, reason = policy.check_cidr(target)
            else:
                ok, reason = policy.check(target)
            if not ok:
                self._audit(
                    "exec_deny",
                    **self._ctx(session),
                    target=target,
                    argv=argv[:20],
                    detail=reason,
                )
                raise PolicyError(f"alvo fora do escopo ({target}): {reason}")
            if not self.limiter.allow(
                f"{session.id}:{target.lower()}",
                policy.rate_limit.per_target_rps,
                policy.rate_limit.burst,
            ):
                self._audit("rate_limited", **self._ctx(session), target=target)
                raise PolicyError(f"rate limit excedido para {target}")

        self.manager.touch(session)
        exit_info = await self._ensure_unburned_exit(session, self._burn_host(targets[0]))
        self._audit(
            "exec_allow",
            **self._ctx(session),
            target=",".join(targets[:10]),
            argv=argv[:20],
            **self._exit_ctx(exit_info),
        )
        result = await self._toolbox_call(session, argv, timeout)
        session.requests += 1
        session.last_target = targets[0]
        if result.get("error"):
            raise ExecError(str(result["error"]))
        return {
            "exit_code": result.get("exit_code"),
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
            "timed_out": bool(result.get("timed_out", False)),
            "duration_ms": result.get("duration_ms"),
            "targets": targets,
            "exit_ip": exit_info.get("ip"),
            "exit_is_tor": exit_info.get("is_tor"),
        }

    # ----------------------------------------------------------------- HTTP
    async def http_request(
        self,
        session: Session,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        timeout: float = 30.0,
    ) -> dict:
        if session.plane != "proxy":
            raise PolicyError("http_request é apenas para sessões proxy; use run_tool/exec em sessões l3")
        method = (method or "GET").upper()
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            raise PolicyError(f"método HTTP não permitido: {method}")
        try:
            parsed = urlsplit(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise PolicyError(f"URL inválida: {exc}") from exc
        if parsed.scheme not in ("http", "https") or not host:
            raise PolicyError("URL deve ser http:// ou https:// com host")
        clean_headers = sanitize_http_headers(headers)
        timeout = max(1.0, min(float(timeout), 180.0))
        self.manager.touch(session)

        policy = self.get_policy()
        ok, reason = policy.check(host)
        if not ok:
            self._audit("connect_deny", **self._ctx(session), target=host, detail=reason)
            raise ConnectDenied(reason, http_status=403)
        if not self.limiter.allow(
            f"{session.id}:{host.lower()}", policy.rate_limit.per_target_rps, policy.rate_limit.burst
        ):
            self._audit("rate_limited", **self._ctx(session), target=host)
            raise ConnectDenied("rate limit excedido para o alvo", http_status=429)

        # burnlist + preferência de localização: pode rotacionar a sessão antes de montar a URL do proxy
        exit_info, pref_ok, pref_err = await self._ensure_preferred_exit(session, host)
        if not pref_ok:
            self._audit(
                "http_error",
                **self._ctx(session),
                target=host,
                detail=(pref_err or "preferência de saída não atendida")[:300],
                **self._exit_ctx(exit_info),
            )
            raise ConnectDenied(
                pref_err or "não foi possível obter um exit compatível com a preferência",
                http_status=503,
            )
        exit_generation = session.generation
        try:
            proxy_url = self._socks_proxy_url(self._proxy_endpoint(session))
        except SocksError as exc:
            self._audit(
                "http_error",
                **self._ctx(session),
                target=host,
                detail=str(exc)[:300],
                **self._exit_ctx(exit_info),
            )
            raise ConnectDenied(f"upstream indisponível: {exc}", http_status=502) from exc
        started = time.monotonic()
        content = body.encode("utf-8") if body is not None else None

        async def _do_request() -> httpx.Response:
            async with httpx.AsyncClient(
                proxy=proxy_url, timeout=timeout, follow_redirects=False, verify=True
            ) as client:
                return await client.request(method, url, headers=clean_headers, content=content)

        try:
            # o handshake SOCKS5 com o Tor pode ficar pendurado além do timeout do httpx;
            # o wait_for garante um teto total para a requisição (e o audit registra o timeout)
            resp = await asyncio.wait_for(_do_request(), timeout=timeout + 2.0)
        except asyncio.TimeoutError as exc:
            self._audit(
                "http_error",
                **self._ctx(session),
                target=host,
                detail=f"timeout após {timeout:.0f}s",
                **self._exit_ctx(exit_info),
            )
            raise ConnectDenied(
                f"tempo esgotado na requisição via Tor (>{timeout:.0f}s)", http_status=504
            ) from exc
        except Exception as exc:  # httpx.HTTPError, h11.LocalProtocolError, httpcore.*, OSError, ...
            detail = (str(exc) or exc.__class__.__name__)[:300]
            self._audit(
                "http_error",
                **self._ctx(session),
                target=host,
                detail=detail,
                **self._exit_ctx(exit_info),
            )
            # erros de protocolo/cabeçalho inválido são culpa da requisição (400), não do upstream (502)
            bad_request = isinstance(exc, ValueError) or type(exc).__name__ in {
                "LocalProtocolError", "IllegalHeader", "IllegalHeaderName", "IllegalHeaderValue",
            }
            raise ConnectDenied(
                f"falha na requisição via Tor: {detail}", http_status=400 if bad_request else 502
            ) from exc

        raw_body = resp.content or b""
        truncated = len(raw_body) > MAX_HTTP_RESPONSE_BYTES
        text = raw_body[:MAX_HTTP_RESPONSE_BYTES].decode(resp.encoding or "utf-8", errors="replace")
        elapsed = round((time.monotonic() - started) * 1000)
        session.requests += 1
        session.last_target = f"{host}:{port}"
        if 100 <= resp.status_code < 600:
            self.http_status_counts[f"{resp.status_code // 100}xx"] += 1
        else:
            self.http_status_counts["other"] += 1
        self._audit(
            "http_request",
            **self._ctx(session),
            target=f"{host}:{port}",
            method=method,
            status=resp.status_code,
            **self._exit_ctx(exit_info),
        )
        # auto-rotação reativa: N respostas de bloqueio na janela → queima o exit e troca circuito/gateway
        auto_rot = self._maybe_auto_rotate_after_status(session, host, resp.status_code, exit_info)
        return {
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": text,
            "truncated": truncated,
            "elapsed_ms": elapsed,
            "url": str(resp.url),
            "exit_iso_generation": exit_generation,
            "exit_ip": exit_info.get("ip"),
            "exit_is_tor": exit_info.get("is_tor"),
            "exit_checked_at": exit_info.get("checked_at"),
            "auto_rotated": auto_rot,
        }

    # ------------------------------------------------------------ egress IP
    async def check_egress(self, session: Session) -> dict:
        """Checagem explícita (força novo check, ignora cache) e audita o exit IP observado.

        Em sessões Tor com ``exit_pref``, rotaciona o circuito até o exit observado satisfazer a
        preferência (até EXIT_PREF_MAX_ATTEMPTS); se não conseguir, retorna ok=False com o motivo.
        """
        self.manager.touch(session)
        exit_info, pref_ok, pref_err = await self._ensure_preferred_exit(
            session, "", force=True, check_burnlist=False
        )
        checked_at = exit_info.get("checked_at") or time.time()
        result: dict = {
            "ok": bool(exit_info.get("ok")) and pref_ok,
            "session": session.id,
            "plane": session.plane,
            "ip": exit_info.get("ip"),
            "is_tor": exit_info.get("is_tor"),
            "checked_at": checked_at,
        }
        if exit_info.get("raw") is not None:
            result["raw"] = exit_info.get("raw")
        if session.exit_pref:
            result["exit_pref"] = session.exit_pref
            result["exit_pref_label"] = pref_label(session.exit_pref)
        if not result["ok"]:
            result["error"] = pref_err or exit_info.get("error") or "não foi possível determinar o IP de saída"

        session.last_exit = {
            "ip": result.get("ip"),
            "is_tor": result.get("is_tor"),
            "ok": result["ok"],
            "checked_at": checked_at,
            "error": result.get("error"),
            "generation": session.generation,
            "gateway": session.gateway,
        }
        self._audit(
            "egress_check",
            **self._ctx(session),
            ok=result["ok"],
            detail=result.get("error"),
            **self._exit_ctx(exit_info),
        )
        return result

    # ------------------------------------------ Fase 2: auto-rotação / burnlist
    def _prune_burned(self, now: float | None = None) -> None:
        current = time.time() if now is None else now
        for key in [k for k, exp in self._burned.items() if exp <= current]:
            self._burned.pop(key, None)

    @staticmethod
    def _norm_burn_host(host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    def burn_exit(self, host: str, exit_ip: str | None) -> None:
        """Marca (alvo, exit IP) como queimado por BURN_TTL_SECONDS."""
        if not host or not exit_ip:
            return
        self._prune_burned()
        key = (self._norm_burn_host(host), str(exit_ip))
        if len(self._burned) > 5000 and key not in self._burned:
            for old_key, _ in sorted(self._burned.items(), key=lambda kv: kv[1])[:500]:
                self._burned.pop(old_key, None)
        self._burned[key] = time.time() + self.settings.burn_ttl_seconds
        shared_burn = getattr(self.session_store, "burn_exit", None)
        if shared_burn is not None:
            try:
                shared_burn(key[0], key[1], self.settings.burn_ttl_seconds)
            except Exception:
                pass

    def is_burned(self, host: str, exit_ip: str | None) -> bool:
        if not host or not exit_ip:
            return False
        key = (self._norm_burn_host(host), str(exit_ip))
        shared_check = getattr(self.session_store, "is_burned", None)
        if shared_check is not None:
            try:
                shared = shared_check(key[0], key[1])
            except Exception:
                shared = None
            if shared is not None:
                return bool(shared)
        exp = self._burned.get(key)
        if exp is None:
            return False
        if exp <= time.time():
            self._burned.pop(key, None)
            return False
        return True

    def burned_count(self) -> int:
        shared_count = getattr(self.session_store, "burned_count", None)
        if shared_count is not None:
            try:
                count = shared_count()
            except Exception:
                count = None
            if count is not None:
                return int(count)
        self._prune_burned()
        return len(self._burned)

    def _burn_host(self, target: str) -> str:
        return self._norm_burn_host(norm_target(target or ""))

    def _max_auto_rotations(self, session: Session) -> int:
        if session.plane == "proxy":
            return 3
        return max(0, min(3, len(self.gateways) - 1))

    def _record_auto_rotate(
        self,
        session: Session,
        reason: str,
        target: str,
        old_exit_ip: str | None,
        detail: str,
        extra: dict[str, Any] | None = None,
    ) -> dict:
        self.auto_rotate_counts[reason] += 1
        entry: dict[str, Any] = {
            "reason": reason,
            "old_exit_ip": old_exit_ip,
            "new_gateway": session.gateway,
            "new_generation": session.generation,
            "target": target,
        }
        if extra:
            entry.update(extra)
        self._audit(
            "auto_rotate",
            **self._ctx(session),
            target=target,
            reason=reason,
            detail=detail,
            old_exit_ip=old_exit_ip,
            **(extra or {}),
        )
        self.notify(
            "auto_rotate",
            f"Sessão {session.id} rotacionada automaticamente ({reason}): exit {old_exit_ip or '?'} em {target}",
            severity="warning",
            key=f"auto_rotate:{session.id}",
        )
        return entry

    def _has_unburned_gateway_candidate(self, session: Session, host: str) -> bool:
        """L3: existe outro gateway cujo exit conhecido (cache) não está queimado — ou ainda desconhecido."""
        pool = session.gateway_pool or self.gateways
        if session.plane != "l3" or len(pool) < 2:
            return False
        current = session.gateway or pool[0]
        idx = pool.index(current) if current in pool else -1
        for offset in range(1, len(pool)):
            cand = pool[(idx + offset) % len(pool)]
            entry = self._exit_cache.get(f"l3:{cand}")
            ip = entry.get("ip") if isinstance(entry, dict) else None
            if not ip or not self.is_burned(host, ip):
                return True  # desconhecido (vale tentar) ou sabidamente não queimado
        return False

    def _single_static_upstream(self, session: Session) -> bool:
        """Sessão proxy amarrada a um único egress estático compatível: não há como trocar o exit IP."""
        if not (session.plane == "proxy" and session.upstream):
            return False
        pool = session.upstream_pool or self.static_egress.names()
        usable = [n for n in pool if self.static_egress.get(n) is not None]
        return len(usable) < 2

    @staticmethod
    def _geo_brief(geo: dict | None) -> str:
        if not isinstance(geo, dict):
            return "localização desconhecida"
        bits = []
        if geo.get("city"):
            bits.append(str(geo["city"]))
        if geo.get("country_name") or geo.get("country"):
            bits.append(str(geo.get("country_name") or geo.get("country")))
        elif geo.get("region_name") or geo.get("region"):
            bits.append(str(geo.get("region_name") or geo.get("region")))
        return " · ".join(bits) or "localização desconhecida"

    async def _ensure_preferred_exit(
        self,
        session: Session,
        host: str,
        *,
        force: bool = False,
        check_burnlist: bool = True,
    ) -> tuple[dict, bool, str | None]:
        """Garante que o exit atual satisfaz ``session.exit_pref`` (Tor: rotaciona e verifica via GeoIP).

        - L3 e egress estático têm a preferência validada na criação (metadados); nada a fazer aqui.
        - Tor (proxy sem upstream): resolve o exit IP, consulta o GeoIP offline e, se não corresponder,
          rotaciona o circuito e tenta de novo até ``EXIT_PREF_MAX_ATTEMPTS``. Se não conseguir, devolve
          ``pref_ok=False`` e o chamador bloqueia o tráfego (fail-closed, nenhum tráfego vai para o exit errado).
        """
        if check_burnlist:
            exit_info = await self._ensure_unburned_exit(session, host)
        elif force:
            exit_info = await self.resolve_exit_ip(session, force=True)
        else:
            exit_info = await self._exit_for_audit(session)
        pref = session.exit_pref
        if not pref or session.plane != "proxy" or session.upstream:
            return exit_info, True, None
        if not self.geo.enabled:
            return exit_info, False, (
                "preferência geográfica no Tor exige os bancos GeoIP em configs/geoip/ "
                "(GeoLite2-City.mmdb / GeoLite2-ASN.mmdb)"
            )
        max_attempts = max(1, int(self.settings.exit_pref_max_attempts))
        for attempt in range(max_attempts):
            if attempt > 0:
                try:
                    self.manager.rotate(session.id)
                except SessionError as exc:
                    return exit_info, False, (
                        f"não foi possível rotacionar para {pref_label(pref)}: {exc}"
                    )
            exit_info = await self.resolve_exit_ip(
                session, force=bool(force or (check_burnlist is False) or attempt > 0)
            )
            if not exit_info.get("ok") or not exit_info.get("ip"):
                continue
            geo = self.geo.lookup(exit_info.get("ip"))
            if exit_pref_matches(pref, geo):
                enriched = dict(exit_info)
                enriched["geo"] = geo
                return enriched, True, None
        geo = self.geo.lookup(exit_info.get("ip")) if exit_info else None
        if not exit_info or not exit_info.get("ok"):
            err = (
                f"não foi possível obter saída {pref_label(pref)} após {max_attempts} tentativa(s): "
                f"{(exit_info or {}).get('error') or 'check de saída falhou'}"
            )
        else:
            err = (
                f"exit {exit_info.get('ip')} ({self._geo_brief(geo)}) não corresponde à saída escolhida "
                f"({pref_label(pref)}) após {max_attempts} tentativa(s)"
            )
        return exit_info, False, err

    def _rotate_dest(self, session: Session) -> str:
        if session.plane == "l3":
            return f"novo gateway {session.gateway}"
        if session.upstream:
            return f"egress estático {session.upstream} (g{session.generation})"
        return f"novo circuito g{session.generation}"

    async def _ensure_unburned_exit(self, session: Session, host: str) -> dict:
        """Proativo: resolve o exit IP e, se estiver queimado para o alvo, rotaciona antes de usar."""
        if not self.settings.auto_rotate_enabled:
            return await self._exit_for_audit(session)
        exit_info = await self._exit_for_audit(session)
        attempts = 0
        max_attempts = self._max_auto_rotations(session)
        while attempts < max_attempts and exit_info and exit_info.get("ip") and self.is_burned(host, exit_info["ip"]):
            if self._single_static_upstream(session):
                log.info(
                    "burnlist: único egress estático %s está queimado para %s; mantendo",
                    session.upstream,
                    host,
                )
                break
            if session.plane == "l3" and not self._has_unburned_gateway_candidate(session, host):
                log.info(
                    "burnlist: todos os gateways L3 conhecidos estão queimados para %s; mantendo %s",
                    host,
                    session.gateway,
                )
                break
            old_ip = exit_info["ip"]
            try:
                self.manager.rotate(session.id)
            except SessionError as exc:
                log.info("auto-rotação (burnlist) indisponível para %s: %s", session.id, exc)
                break
            attempts += 1
            dest = self._rotate_dest(session)
            detail = f"exit {old_ip} marcado como bloqueado para {host} (burnlist); {dest}"
            self._record_auto_rotate(session, "burned_exit", host, old_ip, detail)
            exit_info = await self._exit_for_audit(session)
        return exit_info

    def _maybe_auto_rotate_after_status(self, session: Session, host: str, status: int, exit_info: dict | None) -> dict | None:
        """Reativo: N respostas de bloqueio (403/429 por padrão) na janela → queima o exit e rotaciona."""
        if not self.settings.auto_rotate_enabled or status not in self.settings.auto_rotate_statuses:
            return None
        key = (session.id, self._norm_burn_host(host))
        now = time.time()
        window = float(self.settings.auto_rotate_window_seconds)
        hits = [t for t in self._block_hits.get(key, []) if now - t <= window]
        hits.append(now)
        self._block_hits[key] = hits
        if len(self._block_hits) > 5000:
            self._block_hits.clear()
            self._block_hits[key] = hits
        if len(hits) < int(self.settings.auto_rotate_threshold):
            return None
        self._block_hits.pop(key, None)
        old_ip = (exit_info or {}).get("ip")
        if self._single_static_upstream(session):
            self._audit(
                "auto_rotate_failed",
                **self._ctx(session),
                target=host,
                detail=(
                    f"{len(hits)}× HTTP {status} em ≤{int(window)}s; único egress estático "
                    f"{session.upstream} não permite trocar o exit IP"
                ),
            )
            return None
        if old_ip:
            self.burn_exit(host, old_ip)
        try:
            self.manager.rotate(session.id)
        except SessionError as exc:
            self._audit(
                "auto_rotate_failed",
                **self._ctx(session),
                target=host,
                detail=f"{len(hits)}× HTTP {status} em ≤{int(window)}s; rotação indisponível: {exc}",
            )
            return None
        dest = self._rotate_dest(session)
        detail = f"{len(hits)}× HTTP {status} em ≤{int(window)}s para {host}; exit {old_ip or '?'} queimado; {dest}"
        return self._record_auto_rotate(
            session, "blocked_status", host, old_ip, detail, extra={"hits": len(hits), "status": status}
        )

    def render_metrics(self) -> str:
        from .metrics import render_metrics
        return render_metrics(self)

    # ------------------------------------------------------------- sessões TTL
    def expire_idle_sessions(self) -> list[Session]:
        """Expira sessões inativas (SESSION_TTL_SECONDS) e audita cada uma."""
        expired = self.manager.expire_idle(self.settings.session_ttl)
        for session in expired:
            self._audit(
                "session_expire",
                **self._ctx(session),
                detail=f"inatividade >= {int(self.settings.session_ttl)}s",
            )
        return expired

    # ------------------------------------------ Sprint 2: saúde, uptime, erros
    def count_recent_errors(self, window_seconds: float) -> int:
        """Conta eventos de erro/negação nos últimos N segundos (para alerta de pico)."""
        cutoff = time.time() - max(1.0, float(window_seconds))
        events = {"connect_deny", "connect_error", "http_error", "exec_deny", "rate_limited"}
        n = 0
        for e in self.audit.tail(1000):
            if e.get("event") not in events:
                continue
            ts = parse_ts(e.get("ts"))
            if ts is not None and ts >= cutoff:
                n += 1
        return n

    async def _tor_probe(self) -> tuple[bool, float | None]:
        started = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.settings.tor_host, self.settings.tor_port), 2.0
            )
            elapsed = round((time.perf_counter() - started) * 1000.0, 1)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True, elapsed
        except (OSError, asyncio.TimeoutError):
            return False, None

    async def sample_health(self) -> dict:
        """Coleta uma amostra de saúde (Tor + latência TCP, gateways L3, política) para o histórico."""
        tor_ok, tor_ms = await self._tor_probe()
        gws = self.gateways_info()
        sample: dict[str, Any] = {
            "t": time.time(),
            "tor": tor_ok,
            "tor_ms": tor_ms,
            "l3": any(self._gateway_active(g) for g in gws),
            "gateways": sum(1 for g in gws if self._gateway_active(g)),
            "policy": self.policy_error is None,
        }
        self.health_history.append(sample)
        if self.history is not None:
            try:
                self.history.save_health_sample(sample)
            except Exception as exc:  # histórico nunca derruba a amostragem
                log.warning("falha ao salvar amostra no histórico SQLite: %s", exc)
        return sample

    def health_history_payload(self, window: str = "1h") -> dict:
        windows = {"15m": 900, "1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
        if window not in windows:
            raise PolicyError(f"janela inválida: {window!r} (use {', '.join(windows)})")
        now = time.time()
        since = now - windows[window]
        source = "memory"
        samples = [s for s in self.health_history if s.get("t", 0) >= since]
        if self.history is not None and self.history.available:
            try:
                persisted = self.history.health_samples(since, now)
                if persisted:
                    samples = persisted
                    source = "sqlite"
            except Exception as exc:
                log.warning("falha ao ler histórico SQLite (usando memória): %s", exc)

        def pct(n: int) -> float | None:
            return round(100.0 * n / len(samples), 1) if samples else None

        lats = [s["tor_ms"] for s in samples if s.get("tor") and s.get("tor_ms") is not None]
        summary = {
            "samples": len(samples),
            "tor_uptime_pct": pct(sum(1 for s in samples if s.get("tor"))),
            "l3_uptime_pct": pct(sum(1 for s in samples if s.get("l3"))),
            "policy_uptime_pct": pct(sum(1 for s in samples if s.get("policy"))),
            "avg_tor_ms": round(sum(lats) / len(lats), 1) if lats else None,
            "max_tor_ms": max(lats) if lats else None,
        }
        # downsample para no máximo ~600 pontos no JSON (o summary usa todas as amostras)
        max_points = 600
        shown = samples
        if len(samples) > max_points:
            step = (len(samples) + max_points - 1) // max_points
            shown = samples[::step]
            if shown and shown[-1].get("t") != samples[-1].get("t"):
                shown.append(samples[-1])
        return {
            "window": window,
            "since": datetime.fromtimestamp(since, timezone.utc).isoformat(timespec="seconds"),
            "until": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
            "sample_interval": self.settings.health_sample_seconds,
            "source": source,
            "total_samples": len(samples),
            "samples": shown,
            "summary": summary,
        }

    # ------------------------------------------------- Fase 3: histórico/rollups
    def refresh_rollups(self) -> int:
        """Recalcula os rollups horários no SQLite a partir do audit.jsonl."""
        if self.history is None or not self.history.available:
            return 0
        try:
            entries = self.stats._load()
            return self.history.replace_rollups(entries)
        except Exception as exc:
            log.warning("falha ao recalcular rollups do histórico: %s", exc)
            return 0

    def history_events_payload(self, days: int = 30) -> dict:
        days = max(1, min(int(days), 365))
        if self.history is None or not self.history.available:
            return {"enabled": False, "days": days, "daily": [], "summary": None}
        daily = self.history.daily_event_counts(days)
        summary = {
            "events": sum(d["events"] for d in daily),
            "allow": sum(d["allow"] for d in daily),
            "http": sum(d["http"] for d in daily),
            "deny": sum(d["deny"] for d in daily),
            "error": sum(d["error"] for d in daily),
            "auto_rotations": sum(d["auto_rotations"] for d in daily),
        }
        return {"enabled": True, "days": days, "daily": daily, "summary": summary}

    # --------------------------------------------------------------- health
    async def _tor_reachable(self) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.settings.tor_host, self.settings.tor_port), 2.0
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except (OSError, asyncio.TimeoutError):
            return False

    def _gateway_runtime_info(self, name: str) -> dict:
        """Lê /run/egress/gateway-<nome>.json (escrito pelo gateway: modo, endpoint, up)."""
        if not name:
            return {}
        try:
            data = json.loads((self.run_dir / f"gateway-{name}.json").read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _gateway_active(g: dict) -> bool:
        """Toolbox no ar e, quando o gateway informa estado (WireGuard), túnel up."""
        return bool(g.get("agent_ready")) and g.get("gateway_up") is not False

    def gateway_geo(self, name: str) -> dict | None:
        """Metadados geográficos opcionais do gateway em ``<GATEWAY_GEO_DIR>/<gw-N>.geo.yaml``.

        Campos: country (ISO2), city, region (código/nome do continente; derivado do país se omitido), label.
        """
        if not name or not self.settings.gateway_geo_dir:
            return None
        path = Path(self.settings.gateway_geo_dir) / f"{name}.geo.yaml"
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, yaml.YAMLError) as exc:
            if name not in self._gateway_geo_errors:
                self._gateway_geo_errors.add(name)
                log.warning("metadados geográficos inválidos de %s (%s): %s", name, path, exc)
            return None
        if not isinstance(raw, dict):
            return None
        try:
            geo = geo_from_metadata(raw)
        except ValueError as exc:
            if name not in self._gateway_geo_errors:
                self._gateway_geo_errors.add(name)
                log.warning("metadados geográficos inválidos de %s (%s): %s", name, path, exc)
            return None
        if geo is None:
            return None
        geo = dict(geo)
        if raw.get("label") and "label" not in geo:
            geo["label"] = str(raw.get("label"))[:120]
        return geo

    def gateways_matching(self, pref: dict | None) -> list[str]:
        """Gateways L3 cujos metadados geográficos satisfazem a preferência (todos se pref=None)."""
        if not pref:
            return list(self.gateways)
        return [name for name in self.gateways if exit_pref_matches(pref, self.gateway_geo(name))]

    def gateways_info(self) -> list[dict]:
        out = []
        for slot in self.settings.gateway_slots:
            name = f"gw-{slot}"
            info = self._gateway_runtime_info(name)
            geo = self.gateway_geo(name)
            out.append(
                {
                    "name": name,
                    "slot": slot,
                    "toolbox_socket": str(self.run_dir / f"toolbox-{slot}.sock"),
                    "agent_ready": (self.run_dir / f"toolbox-{slot}.sock").exists(),
                    # mode: "wireguard" (VPN direta) | "openvpn" (VPN sobre Tor) | None (gateway ainda não informou)
                    "mode": info.get("mode"),
                    "endpoint": info.get("endpoint"),
                    "gateway_up": bool(info.get("up")) if info else None,
                    "geo": geo,
                    "label": (geo or {}).get("label") if geo else None,
                }
            )
        return out

    async def health(self) -> dict:
        tor_ok = await self._tor_reachable()
        gateways = self.gateways_info()
        return {
            "ok": True,
            "version": __version__,
            "planes": {
                "proxy": tor_ok,
                "l3": any(self._gateway_active(g) for g in gateways),
            },
            "tor": {
                "host": self.settings.tor_host,
                "port": self.settings.tor_port,
                "reachable": tor_ok,
            },
            "gateways": gateways,
            "policy_error": self.policy_error,
            "sessions": len(self.manager.list()),
            "broker_time": time.time(),
        }

    def config_summary(self) -> dict:
        policy = self.get_policy()
        return {
            "version": __version__,
            "ports": {
                "socks": self.settings.public_socks_port or self.settings.socks_port,
                "http": self.settings.public_http_port or self.settings.http_port,
            },
            "check_url": self.settings.check_url,
            "tor": {"host": self.settings.tor_host, "port": self.settings.tor_port},
            "gateway_slots": self.settings.gateway_slots,
            "exit_ip_ttl": self.settings.exit_ip_ttl,
            "session_ttl": self.settings.session_ttl,
            "toolbox_allowed_bins": list(self.settings.toolbox_allowed_bins),
            "geo": self.geo.info(),
            "alerts": self.alerts.info(),
            "health_sample_seconds": self.settings.health_sample_seconds,
            "audit_verify_interval_seconds": self.settings.audit_verify_interval_seconds,
            "alert_error_spike_threshold": self.settings.alert_error_spike_threshold,
            "alert_error_spike_window_seconds": self.settings.alert_error_spike_window_seconds,
            "gateways": self.gateways_info(),
            "redis": (
                self.session_store.info() if self.session_store is not None
                else {"enabled": False, "connected": False}
            ),
            "static_egress": self.static_egress.info(),
            "vpn_profiles": {
                "dir": str(self.vpn_profiles.vpn_dir),
                "count": len(self.vpn_profiles.list_public()),
                "gateways": [self.vpn_profiles.slot_info(g)["gateway"] for g in self.gateways],
            },
            "metrics": {"enabled": self.settings.metrics_enabled, "port": self.settings.metrics_port},
            "exit_pref": {
                "max_attempts": self.settings.exit_pref_max_attempts,
                "tor_requires_geoip": True,
                "geoip_enabled": self.geo.enabled,
            },
            "history": (
                self.history.info() if self.history is not None
                else {"enabled": False, "connected": False}
            ),
            "report": {
                "key_id": report_key_id(self.report_key),
                "key_source": report_key_source(self.settings.report_signing_key),
                "ed25519_enabled": bool(HAVE_ED25519),
                "ed25519_public_key": ed25519_public_key_b64(self.report_key),
                "ed25519_key_id": (
                    ed25519_key_id(ed25519_public_key_b64(self.report_key) or "") if HAVE_ED25519 else None
                ),
            },
            "engagement": self.engagements_info(),
            "approvals": {"pending": self.approvals.pending_count(), "ttl_seconds": self.approvals.default_ttl},
            "mcp_agents": {"count": len(self.mcp_agents.list_public()), "file": self.settings.mcp_agents_file},
            "static_health": {
                "interval_seconds": self.settings.static_health_interval_seconds,
                "last": self.static_health_last,
            },
            "checkpoints": {
                **self.checkpoints.info(),
                "interval_seconds": self.settings.audit_checkpoint_interval_seconds,
                "url_configured": bool(self.settings.audit_checkpoint_url),
            },
            "auto_rotate": {
                "enabled": self.settings.auto_rotate_enabled,
                "threshold": self.settings.auto_rotate_threshold,
                "window_seconds": self.settings.auto_rotate_window_seconds,
                "statuses": list(self.settings.auto_rotate_statuses),
                "burn_ttl_seconds": self.settings.burn_ttl_seconds,
                "burned_exits_active": self.burned_count(),
            },
            "allow": {
                "domains": list(policy.allow_domains),
                "cidrs": [str(n) for n in policy.allow_cidrs],
            },
            "rate_limit": {
                "per_target_rps": policy.rate_limit.per_target_rps,
                "burst": policy.rate_limit.burst,
            },
            "policy_error": self.policy_error,
        }
