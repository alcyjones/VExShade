# Arquitetura — egress

🌐 **Idioma:** [English](ARCHITECTURE.md) · **Português**

Documento de referência da arquitetura. O [README](../README.md) tem o guia de uso.

## 1. Requisitos que moldaram o desenho

1. Apenas alvos **públicos e autorizados**; IPs privados/reservados sempre bloqueados.
2. Cobertura de **todos os tipos de conexão** (TCP, UDP, ICMP, raw scans).
3. Clientes via **proxy SOCKS5/HTTP** e via **MCP** (stdio e HTTP).
4. **Tudo em Python** nos serviços do projeto; Tor/OpenVPN/nftables são binários do sistema
   configurados por Python.
5. Distribuível no GitHub, com exemplos de VPN (Mullvad e IVPN) e página web de configuração.

O requisito (2) não é atendido por Tor puro: o Tor só transporta TCP e não tem UDP/ICMP/raw no exit.
Daí os **dois planos**.

## 2. Plano proxy (TCP, anônimo via Tor)

```
cliente ──SOCKS5/HTTP──▶ broker ──SOCKS5 (user/pass = isolamento)──▶ tor-core ──▶ exit Tor ──▶ alvo
```

- `tor-core` roda Tor com `SocksPort 9050 IsolateSOCKSAuth` e `ControlPort 9051` (senha hasheada no
  entrypoint). Sem porta publicada no host.
- Cada sessão `proxy` recebe credenciais SOCKS arbitrárias (`egress-<id>-g<gen>` + segredo aleatório).
  O Tor usa `(user, pass)` como chave de isolamento de circuito: **N exits simultâneos sem `NEWNYM` global**.
  `rotate` incrementa a geração e troca as credenciais → novo circuito/exit. A autenticação real é do broker
  (`id` da sessão + `BROKER_TOKEN`).
- O broker implementa SOCKS5 (RFC 1928/1929: só `CONNECT`, método usuário/senha) e HTTP proxy
  (`CONNECT` + `http://` absoluto) em `asyncio`, com `upstream.socks5_connect` repassando o **domínio**
  ao Tor (DNS remoto, sem vazamento local).
- `http_request` (API admin / MCP) usa `httpx` com `socks5h://<user>:<pass>@tor-core:9050`.
- `UDP ASSOCIATE`/`BIND` são recusados no plano proxy (o Tor não os suporta).

## 3. Plano L3 (todos os protocolos: WireGuard direto ou OpenVPN sobre Tor)

O comando `egress-gateway` (`gateway/dispatch.py`) escolhe o modo por `GATEWAY_MODE=auto|wireguard|openvpn`
(padrão `auto`: se existir `gw-N.wg.conf` usa WireGuard; senão `gw-N.ovpn` usa OpenVPN sobre Tor).

### 3a. WireGuard direto (ex.: Mullvad — sem salto Tor)

```
toolbox-N (nmap/curl/ping) ──netns de gw-N──▶ gw-N ──wg0 (WireGuard UDP)──▶ servidor Mullvad ──▶ alvo
                                                │ nftables kill switch: drop; lo + udp->endpoint + wg0
```

- O gateway fica nas redes `egress` (interna) + `edge` (saída). `scripts/import_wireguard.py` (usa
  `egress.wireguard_conf`) valida o `.conf` (chaves, `Address` IPv4, `AllowedIPs` full-tunnel `0.0.0.0/0`,
  endpoint), remove `PostUp/PreUp/PostDown/SaveConfig` e chaves desconhecidas e grava `gw-N.wg.conf` (chmod 600).
  A Mullvad removeu o OpenVPN em 15/01/2026 — hoje o perfil dela é WireGuard.
- `gateway/wireguard.py`: resolve o Endpoint para IP e aplica o kill switch (`killswitch_rules`: `policy drop`,
  `oifname lo accept`, `ip/ip6 daddr <endpoint> udp dport <port> accept`, `oifname wg0 accept`); cria `wg0`
  **sem wg-quick/PostUp**: `ip link add ... type wireguard`, `wg setconf` (com `Fwmark = 51820`), adiciona
  `Address`, `ip link set mtu 1420 up` e policy routing (mesma ideia do wg-quick): `ip rule add not fwmark 51820
  table 51820`, `ip rule add table main suppress_prefixlength 0`, `ip route add default dev wg0 table 51820` —
  o UDP do próprio WireGuard (fwmark) sai pela eth0 até o Endpoint; o resto do tráfego sai por wg0.
- DNS do perfil (Mullvad `10.64.0.1`) vai para `/run/egress/dns/gw-N` (o toolbox sincroniza `/etc/resolv.conf`)
  e para `/etc/resolv.conf` do gateway. `PersistentKeepalive = 25`; o supervisor lê `wg show wg0 latest-handshakes`
  e recria o túnel com backoff se `wg0` sumir ou ficar >180 s sem handshake (>120 s no handshake inicial).
  O kill switch permanece ativo em qualquer queda (fail-closed).
- O gateway grava `/run/egress/gateway-<nome>.json` (`mode`, `endpoint`, `up`); o broker lê em `gateways_info()`
  para health/planos (`_gateway_active`), UI (aba Gateways) e para bloquear `run_tool`/`check_egress` com
  “túnel fora do ar” quando `up=false`.
- **Privacidade:** alvo vê o IP do servidor VPN; o provedor vê o IP real do host (VPN comum, com kill switch e
  auditoria do egress). Não há salto Tor.

### 3b. OpenVPN sobre Tor (IVPN/AirVPN — provedores que ainda oferecem OpenVPN TCP 443)

- `gw-N` (root no container, `NET_ADMIN`, `/dev/net/tun`):
  1. resolve o IPv4 do `tor-core` e instala o kill switch `nftables`:
     `chain output { type filter hook output priority 0; policy drop; meta nfproto ipv6 drop;
     oifname "lo" accept; ip daddr <tor_ip> tcp dport 9050 accept; oifname "tun0" accept; }` e desliga IPv6 no netns;
  2. grava credenciais SOCKS aleatórias (`tor-gw-N.auth`) → cada start/reinício pega um circuito novo;
  3. executa `openvpn --config gw-N.ovpn --socks-proxy <tor_ip> 9050 <auth> --auth-user-pass gw-N.auth
     --auth-nocache --redirect-gateway def1 --up egress-openvpn-up --up-restart --script-security 2`;
  4. `egress-openvpn-up` lê `foreign_option_*` (`dhcp-option DNS ...`), grava `/run/egress/dns/gw-N` e `/etc/resolv.conf`;
  5. supervisiona o OpenVPN com backoff. Se cair, o kill switch permanece → **fail-closed**.
- `scripts/import_ovpn.py` normaliza o `.ovpn` (força TCP 443, remove up/down/plugin/script-security) e grava
  `gw-N.ovpn` + `gw-N.auth` (chmod 600). Se o `remote` for resolvido localmente, reimportar com `--host <IP>`.
- **Privacidade:** alvo vê o IP do servidor VPN; o provedor vê um exit Tor, não o IP real.

### Comum aos dois modos

- `toolbox-N` usa `network_mode: "service:gw-N"` (mesmo network namespace), `cap_drop: ALL` +
  `cap_add: NET_RAW` (raw sockets para `nmap -sS`, `ping`) + `DAC_OVERRIDE`, sem portas publicadas.
- `toolbox_agent` escuta em `/run/egress/toolbox-N.sock` (JSON por linha), valida `argv[0]` contra
  `TOOLBOX_ALLOWED_BINS`, executa sem shell, com env mínimo, `start_new_session=True`, timeout com `killpg`,
  saída limitada a 1 MiB e `/etc/resolv.conf` sincronizado com `dns/gw-N` (fallback `1.1.1.1`/`9.9.9.9`).
- Rotação de IP no L3 = `rotate` alterna `gw-1` ↔ `gw-2` (endpoints VPN diferentes; no OpenVPN cada gateway
  tem também seu circuito Tor próprio).
- Healthcheck do gateway (`egress-gateway-health`): `tun0` (OpenVPN) ou `wg0` (WireGuard) com flag `IFF_UP`.

## 4. Controle: broker, API admin, MCP e web

- **Broker** (`egress.broker.app`): um processo asyncio com servidor SOCKS5 (`:1080`), proxy HTTP (`:8080`) e
  API admin FastAPI/uvicorn em **Unix socket** `/run/egress/admin.sock` (volume `egress_run`). No modo padrão, um
  só processo concentra sessões, rate limiter e auditoria; com Redis + perfil `ha` há uma segunda réplica (`broker-2`,
  `admin-2.sock`) e um LB TCP (`lb`).
- **Estado** (`broker/core.py`): `SessionManager` (memória + store opcional em Redis via `session_store.py`),
  `Scope` recarregado quando o mtime de
  `policy/scope.yaml` muda (arquivo inválido → mantém última política válida + `policy_error`), `RateLimiter`
  token bucket por `(sessão, alvo)`, `AuditLog` JSONL encadeado por hash em `/var/log/egress/audit.jsonl`
  e cache de exit IP por `(sessão, geração)`/gateway (`BrokerState.resolve_exit_ip`, TTL `EXIT_IP_TTL_SECONDS=60`).
  `_session_reaper` (a cada 60 s) chama `SessionManager.expire_idle(SESSION_TTL_SECONDS)` e audita `session_expire`
  (padrão 7200 s; `0` desativa). `last_used_at` é renovado em create/rotate/connect_allow/http_request/exec_allow/check.
  Logs: `httpx`/`httpcore` em `WARNING` por padrão (`HTTPX_LOG_LEVEL`) para não poluir o `docker logs` com URLs.
- **Endpoints admin** (`/api`): `health`, `config`, `sessions` (GET/POST), `sessions/{id}` (DELETE),
  `sessions/{id}/rotate|check|http|exec`, `policy` (GET/PUT), `policy/check?host=` (simula a política, sem tráfego),
  `audit?limit=&event=&session=&client=`, `audit/verify`, `audit/export`, `stats?window=1h|6h|24h|7d`,
  `health/history?window=15m|1h|6h|24h|7d|30d`, `history/events?days=1..365`, `report?window=&format=json|md|html|pdf`,
  `report/bundle`, `alerts/test`, `metrics` (texto Prometheus), `geo/options` (catálogo de países/continentes),
  `vpn/profiles` (GET/POST/PUT/DELETE), `vpn/gateways/{gw}/profile` (PUT/DELETE — aplica/remove perfil com hot reload),
  `static-egress` (GET) e `static-egress/proxies/{nome}` (PUT/DELETE — CRUD do YAML de proxies SOCKS5).
  `POST /api/sessions` aceita `upstream` (SOCKS5 estático) e `exit_pref` (localização da saída). Há também um servidor
  HTTP mínimo na porta `METRICS_PORT` (9109, publicada em 127.0.0.1) servindo `GET /metrics`.
- **MCP** (`egress.mcp_server`, FastMCP): 13 ferramentas `session_create(plane,label,gateway,upstream,exit_pref)/list/rotate/close`,
  `check_egress`, `http_request` (proxy), `run_tool` (l3), `get_policy`, `get_audit`, `verify_audit`, `get_report(window)`,
  `get_history(days)`, `get_status` (inclui pool). Usa `BrokerPool` (`ADMIN_SOCKETS`/`ADMIN_SOCKET`) com health-check/failover. Transporte
  `stdio` (padrão, serviço `mcp`) ou `http` Streamable HTTP (serviço `mcp-http`, profile `mcp-http`, `:8765/mcp`).
  Com `MCP_AUTH_TOKEN` definido, o transporte HTTP exige `Authorization: Bearer <token>` (FastMCP
  `StaticTokenVerifier`); sem a variável, fica aberto (use apenas em rede confiável/`127.0.0.1`).
- **Integração ARTEX**: `docker-compose.artex.yml` (override opcional) conecta `broker` e `mcp-http` à rede
  Docker do ARTEX (`ARTEX_NETWORK`, padrão `artex-global_default`) com os aliases `egress-broker` e `egress-mcp`;
  o ARTEX registra o servidor em System → MCP com transporte `http`, URL `http://egress-mcp:8765/mcp` e header
  `Authorization=Bearer <MCP_AUTH_TOKEN>`.
- **Web** (`egress.web`): FastAPI na `:8088` (publicada só em `127.0.0.1`). Autenticação por `X-Admin-Token` com RBAC
  (`manage_connections` só admin para `vpn/*` e `static-egress/*`; GET de status liberado para leitura); a aba
  **Conexões VPN** reúne Tor fixo, status/perfil ativo dos gateways, biblioteca de perfis VPN e CRUD de proxies estáticos.
  (`src/egress/rbac.py`): `WEB_TOKEN`=admin, `WEB_OPERATOR_TOKEN`=operator, `WEB_VIEWER_TOKEN`=viewer; `/api/whoami` e
  `/api/pool` são locais; `/api/*` é proxyado ao broker via `BrokerPool` (Unix socket(s), round-robin/failover) enviando
  `X-Egress-Actor` (vira `actor` na auditoria). Página única (sem build JS/CDN, tema claro/escuro, sidebar,
  login/logout com token em `sessionStorage`), auto-refresh 5 s com detecção de novos eventos de auditoria, drawer de
  sessão (stats, comandos prontos, playground HTTP via `/sessions/{id}/http`, exits observados, timeline), testador de
  escopo (`/api/policy/check`), ações em lote e auditoria com ordenação/paginação/verify/export. Sprint 2: aba
  **Analytics** (KPIs, gráfico SVG, top alvos, status HTTP, por plano/cliente, exits com geo, uptime/faixas de saúde),
  **playground L3** no drawer (`run_tool`), filtro por cliente na auditoria, cards de alertas/GeoIP e flags/ASN.
  Fase 3: papel RBAC na sidebar + UI desabilitada por capacidade, aba **Relatório** (prévia assinada, HTML/MD/PDF/JSON,
  bundle ZIP), uptime `7d`/`30d` e **Histórico diário SQLite** no Analytics, seletor de egress estático nas sessões,
  pill de réplicas do pool, `ator` na auditoria.

## 5. Política, escopo e auditoria

- `policy/scope.yaml` (`version: 1`, `default: deny` obrigatório):
  - `allow.domains`: apex exato (`example.com`) ou wildcard de subdomínios (`*.example.com`, não casa o apex);
  - `allow.cidrs`: apenas redes públicas globais; `check()` de IP literal exige pertencer a uma delas;
  - `check_cidr()`: exige que o CIDR alvo esteja contido em uma allowlist (subnet_of);
  - `rate_limit.per_target_rps`/`burst`.
- Bloqueios embutidos: todas as faixas não globais (RFC1918, loopback, link-local, CGNAT, multicast,
  documentação, benchmark, IPv6 ULA/link-local etc.) + `deny_cidrs` + nomes locais (`localhost`, `*.local`,
  `*.internal`, `*.lan`, `*.home.arpa`, `metadata.google.internal`, ...).
- `http_request` checa o hostname da URL; `run_tool` extrai alvos de `argv` (IP, CIDR, host com ponto,
  `host:port`, URL) ignorando flags conhecidas que consomem valor e exige ≥ 1 alvo, todos no escopo.
- **Exit IP na auditoria**: antes de registrar `connect_allow`, `http_request`/`http_error`, `exec_allow` e
  `egress_check`, o broker resolve o exit IP (`resolve_exit_ip`, best-effort) e grava `exit_ip`, `exit_is_tor`,
  `exit_checked_at`, `exit_ip_stale`, `exit_ip_error` junto com `session`, `plane`, `label`, `gateway`,
  `iso_generation`.
  - proxy: GET em `EGRESS_CHECK_URL` com as mesmas credenciais SOCKS da sessão (mesma chave de isolamento
    `IsolateSOCKSAuth` → mesmo circuito); cache TTL por `(sessão, geração)`; `rotate` invalida (nova geração);
  - l3: `curl` no netns do gateway via toolbox agent (atrás do kill switch); cache TTL por gateway;
  - falha no check não bloqueia tráfego: usa o último valor bom marcado `stale` ou registra `exit_ip: null` + `exit_ip_error`;
  - limite: é o IP observado no check daquele isolamento/gateway, não uma prova por pacote (mudança de circuito
    dentro do TTL ou check fora do ar pode defasar/omitir o registro).
- **Cadeia de hashes**: `AuditLog.write` adiciona `seq` sequencial, `prev_hash` (hash da entrada anterior;
  `GENESIS_HASH = "0"*64` na primeira) e `hash = SHA-256(JSON canônico sem "hash")`; além do lock de thread,
  usa `fcntl.flock` exclusivo no arquivo e relê a última linha sob lock antes de anexar (`a+b`), permitindo duas
  réplicas do broker no mesmo `audit.jsonl` sem duplicar `seq`. `tail()` recarrega a cauda do disco quando
  `(mtime_ns, size)` muda (enxerga escritas de outra réplica). Na inicialização, a cadeia continua a partir da última
  linha (ou recomeça após prefixo legado sem hash). `AuditLog.verify()` relê o arquivo e acusa JSON inválido, `seq`/`prev_hash` quebrados,
  hash divergente ou legado após o início da cadeia. Limite: truncamento do fim não é detectado (ancore
  `last_hash`/`last_seq` fora do container). Exportação: `export_text()` / `/api/audit/export`.
- Eventos auditados: `broker_start`, `session_create/rotate/close/expire`, `connect_allow/deny/error`, `rate_limited`,
  `http_request/http_error`, `exec_allow/deny`, `egress_check`, `policy_update`, `alert_sent/alert_failed/alert_test`, falhas de auth.
- **Atribuição de cliente (Sprint 2)**: `ContextVar` `_audit_client_var` em `core.py`; `set_audit_client()` é chamado no
  middleware da API admin a partir do header `X-Egress-Client` (web envia `web`, MCP stdio `mcp-stdio`, MCP HTTP `mcp-http`,
  handlers SOCKS5/HTTP proxy setam `socks5`/`http-proxy`; padrões `admin`/`broker`). `BrokerState._audit()` injeta
  `client=audit_client()` em todo evento; `AuditLog.tail(client=...)` aceita lista separada por vírgula.
- **Stats (`broker/stats.py`)**: `compute_stats(entries, window, now, geo)` é puro (testável) e `StatsService` lê o JSONL,
  recarrega por `(mtime_ns, size)` e cacheia por `(window, bucket, sig)`. Janelas `1h/6h/24h/7d` com buckets de
  300/1800/3600/21600 s; saída inclui `totals`, `series`, `http_status`, `by_plane`, `by_client`, `top_targets`,
  `exit_ips` (geo), `exit_countries`, `exit_coverage` e `geo`.
- **GeoIP (`broker/geo.py`)**: `GeoIP` abre opcionalmente GeoLite2-City/ASN (ou DB-IP Lite) `.mmdb` via `maxminddb`;
  `lookup(ip)` ignora IPs não globais, usa cache LRU simples e devolve `{country, country_name, city, lat, lon, asn, org}`;
  admin enriquece audit/sessions/check; `config.geo` expõe só flags (sem caminhos).
- **Saúde/uptime**: `_health_monitor` (app.py) chama `sample_health()` a cada `HEALTH_SAMPLE_SECONDS` (deque de 24 h),
  `health_history_payload(window)` calcula uptime Tor/L3/política, latência média/máx; no mesmo loop verifica a cadeia de
  auditoria a cada `AUDIT_VERIFY_INTERVAL_SECONDS` e checa pico de erros (`count_recent_errors`).
- **Fase 2 — auto-rotação/burnlist** (`BrokerState._maybe_auto_rotate_after_status`, `_ensure_unburned_exit`,
  `burn_exit`, `is_burned`): respostas em `AUTO_ROTATE_STATUSES` contam por `(sessão, alvo)` numa janela; ao atingir
  `AUTO_ROTATE_THRESHOLD`, o exit IP vira queimado (`BURN_TTL_SECONDS`), a sessão rotaciona e audita `auto_rotate`
  (`reason=blocked_status`, `hits`, `status`, `old_exit_ip`). Antes de cada tráfego, exits queimados para o alvo são
  evitados com rotação proativa (`reason=burned_exit`; proxy até 3 tentativas; L3 só troca se houver gateway candidato
  conhecido não queimado). Falha de rotação → `auto_rotate_failed`. Estado em memória por broker.
- **Redis (opcional)** (`session_store.py` + `sessions.py`): `REDIS_URL` ativa `RedisSessionStore` (chaves
  `egress:session:<id>`, JSON do estado completo, EXPIRE=`SESSION_TTL_SECONDS`). `SessionManager` persiste em
  create/rotate/close/touch/expire e sincroniza em `list()/get()` (última escrita vence); store fora do ar → broker
  segue em memória. Serviço `redis` no compose fica na rede interna `egress` (sem portas publicadas).
- **Fase 3 — RBAC/ator**: `rbac.py` define papéis/capacidades; a web aplica no proxy e manda `X-Egress-Actor`; o
  middleware admin guarda `X-Egress-Client`/`X-Egress-Actor` em `ContextVar`s e `BrokerState._audit` injeta `client`/`actor`.
- **Fase 3 — relatório** (`broker/report.py`): `build_report_data`/`generate_report` (HMAC-SHA256 sobre SHA-256 do JSON
  canônico; chave de `REPORT_SIGNING_KEY` ou derivada de `BROKER_TOKEN`), `render_markdown`, `render_html`, `render_pdf`
  (PDF A4 puro Python, sem dependências), `build_bundle` (ZIP com relatório JSON/MD/HTML/PDF + `audit.jsonl` +
  `manifest.json` assinado) e `verify_report`/`verify_bundle`/`verify_audit_jsonl`; CLI em `scripts/verify_report.py`.
- **Fase 3 — histórico** (`history.py`): `HistoryStore` SQLite (WAL) em `HISTORY_DB_PATH` com `health_samples`
  (retenção `HISTORY_RETENTION_DAYS`) e `hourly_events` (rollup hora UTC × evento recalculado do audit no start e a
  cada 5 min). `BrokerState.sample_health` grava amostra; `health_history_payload` lê SQLite (janelas `7d`/`30d`)
  com downsample; `history_events_payload(days)` agrega diariamente.
- **Fase 3 — HA/load balancer**: `admin_pool.BrokerPool` (web/MCP) faz round-robin/probe de `/api/health`/failover entre
  `ADMIN_SOCKETS`; `lb.py` (`egress-lb`) é um proxy TCP SOCKS5/HTTP com health-check via sockets admin e seleção de
  backend saudável. Compose: `broker-2` (profile `ha`, `admin-2.sock`, métricas `:9110` internas) e `lb` (portas
  `LB_SOCKS_PORT=1081`/`LB_HTTP_PORT=8081`). `SessionManager.get()` relê o Redis a cada acesso (rotação/fechamento
  propagam entre réplicas); burnlist/cache de exit/métricas continuam por réplica.
- **Pós-Fase 3 — escolha de saída por localização**: `geo_options.py` (249 países ISO + continentes, normalização de
  `exit_pref`: `all`/`countries`/`region`/`city`, matching por país/continente/cidade sem acentos); `GeoIP.lookup` adiciona
  `region`/`region_name`; `Session` ganha `exit_pref`, `gateway_pool`, `upstream_pool` (persistidos no Redis). Tor (proxy sem
  `upstream`): `BrokerState._ensure_preferred_exit` resolve o exit IP, compara com o GeoIP e rotaciona o circuito até casar
  (`EXIT_PREF_MAX_ATTEMPTS`, padrão 10), bloqueando o tráfego (503) se não conseguir. L3: metadados opcionais em
  `configs/vpn/active/gw-N.geo.yaml` (`GATEWAY_GEO_DIR`, campos country/city/region/label); `gateways_matching(pref)` filtra
  o pool e `rotate` só cicla dentro dele. Estático: `parse_proxy_entry` aceita country/city/region/label; criação valida o
  proxy contra `exit_pref` e `upstream_pool` restringe a rotação. Auditoria/sessão/relatório registram `exit_pref`.
- **Pós-Fase 3 — formulário de escopo**: a aba Escopo (HTML/JS puro) edita `policyDraft` (chips de domínios/CIDRs, rps, burst),
  gera o YAML e envia `PUT /api/policy`; o textarea YAML fica no `<details>` “Modo avançado” com botão próprio. Sem mudança
  no backend de política (mesma validação `Scope.from_yaml`).
- **Pós-Fase 3 — Integrações e Documentação**: a aba **Integrações** (antes Clientes & MCP) usa
  `GET /api/integrations/status`: o broker faz probes HTTP leves (`integrations.probe_mcp_endpoint`, sem token) nas URLs de
  `MCP_PROBE_URLS` (padrão `http://mcp-http:8765/mcp` e `http://egress-mcp:8765/mcp`), retorna o catálogo `MCP_TOOLS` (13),
  atividade por cliente em 24h (stats) e estado dos planos/gateways; 401/403 indica Bearer exigido. O front tem seletor de
  sessão ativa que preenche os snippets (proxy/L3/MCP) e a aba **Documentação** é um guia estático de 12 seções com busca
  client-side (`#docsSearch`), sem dependência de backend.
- **Pós-Fase 3 — Conexões VPN/proxies pelo dashboard**: `vpn_profiles.VpnProfileStore` valida/normaliza perfis
  WireGuard (`wireguard_conf`) e OpenVPN (`openvpn_conf.normalize_profile`), guarda em `<VPN_DIR>/profiles.json`
  (600, gitignored; API nunca devolve config/chaves/senha) e aplica em `gw-N` gravando `gw-N.wg.conf` ou
  `gw-N.ovpn`+`gw-N.auth`, `gw-N.geo.yaml` e o marcador `gw-N.reload`. O entrypoint `egress-gateway` agora é
  `gateway/supervisor.py`: mantém lockdown nftables fail-closed sem perfil, roda o worker `egress.gateway.dispatch`
  como subprocesso e observa a assinatura dos arquivos/marcador; em mudança para o worker, reaplica lockdown e sobe o
  novo modo (WireGuard/OpenVPN) sem Docker socket/restart. `StaticEgressPool.upsert/delete/admin_list` gerenciam
  `proxies.yaml` atomicamente (600, senha preservada em edição sem senha). Bind mounts `configs/vpn/active` e
  `configs/static_egress` são **rw** nos brokers e `:ro` nos gateways. Detalhes em `docs/CONNECTIONS.md`.
- **Fase 3 — egress SOCKS5 estático** (`static_egress.py`): YAML `STATIC_EGRESS_FILE` com proxies nomeados
  (`host/port/username/password` ou `url: socks5h://...`), recarregado por mtime, exposto em `config.static_egress`.
  `Session.upstream` escolhe o proxy; `BrokerState._proxy_endpoint` retorna Tor ou proxy estático para
  `open_upstream`/`http_request`/check de exit; `rotate` cicla para o próximo proxy; um único proxy não entra em loop
  de auto-rotação (`auto_rotate_failed`). Auditoria ganha `upstream` e `exit_is_tor:false`.
- **Métricas** (`broker/metrics.py`): `render_metrics(state)` gera o texto Prometheus 0.0.4 (gauges de estado +
  contadores por processo: `event_counts`, `http_status_counts`, `auto_rotate_counts`); exposto em `/api/metrics` e
  na porta 9109. `observability/` traz `prometheus.yml` e o dashboard Grafana; `docs/OBSERVABILITY.md` documenta.
- **Alertas (`broker/alerts.py`)**: `AlertDispatcher.send()` retorna `disabled|suppressed|sent|failed`, aplica cooldown por
  chave, envia webhook genérico e/ou Telegram via `httpx` (timeout 8 s). `BrokerState.notify()` agenda tarefa best-effort;
  `_notify_async` registra `alert_sent`/`alert_failed`. Config exposta em `config.alerts` sem segredos.

## 6. Rede e isolamento (docker-compose.yml)

| Serviço | Redes | Portas no host | Usuário / caps |
|---|---|---|---|
| `tor-core` | `egress` (interna) + `edge` (saída Tor) | — | usuário `tor` (sem root), `cap_drop: ALL` |
| `broker` | `egress` + `edge` (só p/ publicar portas) | `127.0.0.1:1080`, `127.0.0.1:8080`, `127.0.0.1:9109` | uid 10001, read-only, `cap_drop: ALL` |
| `broker-2` (`profile ha`) | `egress` + `edge` (sem portas publicadas) | — (admin-2.sock; métricas :9110 internas) | uid 10001, read-only, `cap_drop: ALL` |
| `lb` (`profile ha`) | `egress` + `edge` (publica portas) | `127.0.0.1:${LB_SOCKS_PORT:-1081}`, `127.0.0.1:${LB_HTTP_PORT:-8081}` | uid 10001, read-only, `cap_drop: ALL` |
| `web` | `egress` + `edge` (só p/ publicar porta) | `127.0.0.1:8088` | uid 10001, read-only, `cap_drop: ALL` |
| `redis` | `egress` (interna) | — | `redis:7-alpine`, sem persistência em disco |
| `mcp` | `egress` + `edge` (só p/ HTTP `run -p`) | — (stdio; HTTP via `run -p`) | uid 10001, read-only, `cap_drop: ALL` |
| `gw-1/2` (`profile vpn`) | `egress` (interna) + `edge` (saída WireGuard; resto bloqueado pelo kill switch) | — | root no container, `NET_ADMIN`, `/dev/net/tun`; supervisor + worker |
| `toolbox-1/2` (`profile vpn`) | `network_mode: service:gw-N` | — | root no container, `cap_drop: ALL` + `NET_RAW`, `DAC_OVERRIDE` |

- `egress` é `internal: true`: toolboxes (netns do gateway) não têm interface própria; no modo OpenVPN o gateway
  alcança a internet apenas via `tor-core` (SOCKS TCP 9050) → `tun0`. No modo WireGuard o gateway usa a rede `edge`
  para o UDP do Endpoint do provedor (marcado com fwmark 51820; regra explícita no kill switch) e `wg0` para o resto
  — qualquer outro destino em `eth0`/IPv6 é descartado por `policy drop`. O toolbox precisa de `NET_RAW` (raw sockets
  de `nmap -sS`/`ping`) e `DAC_OVERRIDE` (criar o socket e reescrever `/etc/resolv.conf` no container root sem root pleno).
- Por que `edge` existe: o Docker Engine **não publica portas** (`ports:`) de containers conectados apenas a
  redes `internal`. Por isso `tor-core`, `broker`, `web` e `mcp` também entram na rede `edge` (não interna),
  com portas publicadas exclusivamente em `127.0.0.1`. O código desses serviços não abre conexões diretas à
  internet: o broker só disca para `tor-core:9050` ou para sockets Unix dos toolboxes; web e mcp só falam com
  o Unix socket do broker. Gateways entram em `edge` só para o túnel WireGuard (kill switch fail-closed); toolboxes
  não têm interface de rede própria (compartilham o netns do gateway).
- Volumes: `egress_run` (sockets Unix, arquivos de DNS e `gateway-<nome>.json`), `egress_logs` (auditoria JSONL + `history.db` SQLite),
  bind `./policy` (rw no broker, editável pela web), bind `./configs/static_egress` (rw nos brokers), bind `./configs/vpn/active` (rw nos brokers; ro nos gateways).
- Sem Docker socket montado. `tor-core` roda como usuário `tor` sem capabilities (entrypoint gera
  `/tmp/torrc` e executa `tor -f /tmp/torrc`; `/var/lib/tor` pertence a `tor` na imagem).
- `egress_run` é inicializado pelo broker (uid 10001); por isso gateway/toolbox (root) contam com
  `DAC_OVERRIDE` para escrever no volume e o socket do toolbox é criado com permissão `0666` (acesso restrito
  aos containers que montam o volume).

## 7. Decisões e alternativas

- **IsolateSOCKSAuth em vez de `NEWNYM`**: `NEWNYM` é global e afeta todas as sessões; a isolação por
  credenciais dá exit IP distinto por sessão sem perturbar as outras e mantém sticky session.
- **VPN-sobre-Tor com OpenVPN TCP** em vez de WireGuard-sobre-Tor: OpenVPN 2.6 fala SOCKS5 nativamente
  (`--socks-proxy`), atravessando o Tor sem hacks de UDP-over-TCP.
- **Unix sockets + volume** em vez de Docker socket ou rede TCP entre serviços: MCP e web não precisam de
  privilégio nenhum; o broker é o único ponto de política/auditoria.
- **Redis + HA** (Fase 2/3): o broker single-process continua funcionando 100% em memória; com `REDIS_URL`
  as sessões persistem entre restarts e são compartilhadas entre réplicas (sincronização otimista; última escrita
  vence; `get()` relê o store). O `audit.jsonl` compartilhado usa `flock` entre processos; burnlist/cache de exit/
  métricas são por réplica e o LB escolhe backend por conexão TCP. Não há consenso distribuído nem lock global de
  estado — suficiente para HA básico/restart.
- **Load balancer em Python** (`lb.py`, perfil `ha`) em vez de HAProxy/Nginx: health-check nativo nos Unix sockets
  admin (`/api/health`), zero dependências extras na imagem, fail-closed e testável; o LB é só TCP (não inspeciona
  SOCKS/HTTP). Para produção de grande escala, um L4 dedicado pode substituí-lo mantendo os mesmos backends.
- **Egress SOCKS5 estático por sessão** (`static_egress.py`): reaproveita todo o pipeline do plano proxy (escopo/rate
  limit/auditoria/burnlist/HTTP) trocando apenas o destino do dial SOCKS5; não é um novo plano L3 (sem UDP/ICMP).
- **Sem pool de proxies públicos gratuitos**: instabilidade, MITM e riscos legais. O egress próprio é suportado
  via VPS com WireGuard full-tunnel (`configs/vpn/examples/vps-egress/`), reutilizando o mesmo gateway L3 e kill switch.
