# Fase 3 — guia operacional

🌐 **Idioma:** [English](PHASE3.md) · **Português**

Esta fase adiciona controle de acesso por papéis na página web, relatório de engajamento assinado e verificável,
histórico em SQLite, operação multi-réplica (HA) com load balancer e egress via SOCKS5 estático. Tudo continua
**default deny**, somente alvos públicos autorizados, com auditoria encadeada e exit IP registrado.

## 1. RBAC (admin / operator / viewer)

Tokens no `.env`:

| Variável | Papel | Permissões |
|---|---|---|
| `WEB_TOKEN` (obrigatório) | `admin` | tudo: sessões, playgrounds, escopo, alertas, exportações, bundle |
| `WEB_OPERATOR_TOKEN` (opcional) | `operator` | lê tudo, gerencia sessões/playgrounds/rotate/close, exporta auditoria e bundle; **não** edita escopo nem testa alertas |
| `WEB_VIEWER_TOKEN` (opcional) | `viewer` | somente GET; **não** cria/rotaciona/fecha sessão, não usa playground, não exporta `audit/export` nem `report/bundle` |

```bash
# gerar tokens fortes (exemplo)
openssl rand -hex 24   # cole em WEB_OPERATOR_TOKEN / WEB_VIEWER_TOKEN / WEB_TOKEN
```

- A tela de login aceita qualquer token habilitado. O papel aparece na sidebar e a UI desabilita os controles sem
  permissão; o servidor reforça no proxy da web (`src/egress/rbac.py`, respostas `403`).
- `GET /api/whoami` (na web) devolve `{role, user, roles_enabled, capabilities, pool}`.
- O proxy envia `X-Egress-Actor: <papel>` e `X-Egress-Client: web`; o broker grava `actor` em cada evento de auditoria.
  MCP envia `X-Egress-Actor: mcp`. Chamadas diretas ao socket admin ficam como `admin`.
- Tokens vazios desabilitam o papel. Reinicie `web` após alterar o `.env`:
  `docker compose -f docker-compose.yml -f docker-compose.artex.yml --profile vpn --profile mcp-http up -d web`.
- Limite: o broker admin confia no Unix socket/header `X-Egress-Actor`; quem monta o volume `egress_run` ou tem acesso
  ao host tem poder de admin. Para SSO/OIDC, coloque um proxy reverso autenticado na frente da web (não incluído).

## 2. Relatório assinado + bundle verificável

Endpoints (admin, operator e viewer para gerar/baixar; bundle só admin/operator):

```bash
WT=$(grep '^WEB_TOKEN=' .env | cut -d= -f2-)
curl -sS -H "X-Admin-Token: $WT" 'http://127.0.0.1:8088/api/report?window=24h' -o report.json
curl -sS -H "X-Admin-Token: $WT" 'http://127.0.0.1:8088/api/report?window=24h&format=pdf' -o report.pdf
curl -sS -H "X-Admin-Token: $WT" 'http://127.0.0.1:8088/api/report?window=24h&format=html' -o report.html
curl -sS -H "X-Admin-Token: $WT" 'http://127.0.0.1:8088/api/report?window=24h&format=md' -o report.md
curl -sS -H "X-Admin-Token: $WT" 'http://127.0.0.1:8088/api/report/bundle?window=24h' -o egress-report.zip
```

- Janelas: `1h`, `6h`, `24h`, `7d`. `format`: `json` (padrão), `md`, `html`, `pdf`.
- Assinatura: HMAC-SHA256 sobre `SHA-256(JSON canônico do relatório sem "signature")`. Chave: `REPORT_SIGNING_KEY`
  (recomendado: `openssl rand -hex 32`) ou derivada de `BROKER_TOKEN` quando vazia. `config.report` mostra
  `key_id`/`key_source` (nunca a chave).
- Bundle ZIP: `report.json`, `report.md`, `report.html`, `report.pdf` (gerador PDF puro em Python, fontes padrão,
  texto selecionável), `audit.jsonl` completo e `manifest.json` (hashes/tamanhos + assinatura do manifesto).
- Verificação offline:

```bash
RK=$(grep '^REPORT_SIGNING_KEY=' .env | cut -d= -f2-)
python3 scripts/verify_report.py --bundle egress-report.zip --key "$RK"
python3 scripts/verify_report.py --report report.json --key "$RK" --json
# sem --key, usa REPORT_SIGNING_KEY ou BROKER_TOKEN do ambiente; exit 0 = válido, 1 = inválido
```

A verificação checa: hashes/tamanhos dos arquivos do bundle; assinatura do manifesto; assinatura do relatório; cadeia
completa do `audit.jsonl`; cabeçalho da cadeia (`last_seq`/`last_hash`) declarado no relatório versus o audit do bundle.
Alterar qualquer campo do relatório, dos arquivos ou do audit quebra a verificação. Limite conhecido: truncar o fim do
audit antes de gerar o relatório produz um novo relatório válido — ancore `last_hash`/manifesto fora do container.
Na web, a aba **Relatório** gera prévia e botões de download/abertura; MCP: `get_report(window)`.

## 3. Histórico SQLite e rollups

- Arquivo: `/var/log/egress/history.db` (volume `egress_logs`; `HISTORY_DB_PATH`; vazio desativa). `HISTORY_RETENTION_DAYS`
  padrão 30 (1..365 dias; mínimo efetivo 1 dia). WAL mode para leitura concorrente entre réplicas.
- `health_samples`: o health monitor grava uma linha por amostra (`tor`, `tor_ms`, `l3`, `gateways`, `policy`). O
  `GET /api/health/history?window=15m|1h|6h|24h|7d|30d` lê do SQLite quando disponível (fallback memória), resume a
  série para ~600 pontos e devolve `source: "sqlite"|"memory"`, `total_samples` e o `summary` calculado sobre todas as
  amostras da janela. Reinícios do broker preservam o uptime longo.
- `hourly_events`: rollup (hora UTC × evento → contagem) recalculado do `audit.jsonl` no start do broker e a cada 5 min.
  `GET /api/history/events?days=1..365` devolve uma linha por dia UTC com `events`, `allow`, `http`, `deny`, `error`,
  `auto_rotations` e o `summary` do período. MCP: `get_history(days)`.
- Na web, Analytics ganhou botões de uptime `7d`/`30d` e o painel **Histórico diário** (`30d`/`90d`/`365d`) com gráfico SVG.
- Se o caminho for inválido/sem permissão, o broker loga erro, `config.history.connected=false`, e segue em memória.

## 4. HA multi-réplica + load balancer (perfil `ha`)

Pré-requisitos: Redis ativo (`REDIS_URL` padrão) e `ADMIN_SOCKETS` no `.env`:

```dotenv
ADMIN_SOCKETS=/run/egress/admin.sock,/run/egress/admin-2.sock
ADMIN_POOL_PROBE_SECONDS=5
LB_SOCKS_PORT=1081
LB_HTTP_PORT=8081
```

```bash
docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http --profile ha up -d
```

O que sobe além do padrão:

- `broker-2` (`profiles: [ha]`): mesma imagem/config, `ADMIN_SOCKET=/run/egress/admin-2.sock`, `METRICS_PORT=9110`
  (interno, não publicado), sem portas públicas de proxy. Compartilha Redis, `audit.jsonl`, `scope.yaml`, SQLite e
  `configs/` com o broker primário.
- `lb` (`profiles: [ha]`): `egress-lb` publica `127.0.0.1:${LB_SOCKS_PORT:-1081}` e `127.0.0.1:${LB_HTTP_PORT:-8081}`,
  backends `broker:1080,broker-2:1080` e `broker:8080,broker-2:8080`. Health-check ativo a cada
  `LB_PROBE_INTERVAL_SECONDS` (padrão 5) via `GET /api/health` nos sockets `LB_ADMIN_SOCKETS` (ou connect TCP se não
  houver socket mapeado). Conexões novas vão para réplica saudável em round-robin; se todas caírem, fecha a conexão
  (fail-closed). O broker primário continua publicando 1080/8080 direto.

Mecanismos de consistência:

- **Sessões**: `SessionManager` sincroniza `create/rotate/close/touch/expire` com o Redis e `get()` sempre relê a versão
  mais nova (rotação/fechamento em outra réplica vale imediatamente; `last_used_at`/`generation` desempatam).
- **Auditoria**: `AuditLog.write()` usa `flock` exclusivo no `audit.jsonl`, relê a última linha sob lock e anexa com o
  próximo `seq`/`prev_hash`; `tail()` recarrega do disco quando `(mtime_ns, size)` muda. Assim duas réplicas mantêm uma
  única cadeia íntegra (verificado com `verify_audit`).
- **Web/MCP**: `BrokerPool` (`src/egress/admin_pool.py`) lê `ADMIN_SOCKETS` (CSV; `unix://` opcional), faz round-robin,
  probe periódico de `/api/health` e failover em erro de conexão. `GET /api/pool` e a pill "réplicas x/y" mostram o estado.

Operação e limites:

- `docker stop egress-broker-2-1` → pool/LB marcam `admin-2.sock`/`broker-2` como down em até ~5 s e seguem no primário;
  `docker stop egress-broker-1` → web/MCP/LB seguem no `broker-2` (portas 1081/8081). Ao voltar, probe marca online.
- O Redis do compose é sem persistência (`--save ""`): se o Redis reiniciar, as sessões se perdem (recrie-as).
- Burnlist de exits, cache de exit IP, contadores de auto-rotação e métricas (`:9109`) são **por réplica**; o LB escolhe
  réplica por conexão TCP (o sticky de circuito por sessão continua garantido pelas credenciais de isolamento no Redis e
  pelo Tor/gateway). O LB não inspeciona nem audita tráfego: isso continua no broker.
- `lb` precisa da imagem da app (`egress-lb` está em `pyproject.toml`/Dockerfile). `docker compose ... --profile ha build lb broker-2` se necessário.
- Para voltar ao modo single: remova `ADMIN_SOCKETS` (ou deixe vazio), pare `broker-2`/`lb` e recrie `web`/`mcp`/`mcp-http`.

## 5. Plugin de egress via SOCKS5 estático

- Configure pela aba **Conexões VPN** do dashboard (CRUD com país/cidade/rótulo; ver `docs/CONNECTIONS.md`) ou
  edite `configs/static_egress/proxies.yaml` (veja `proxies.example.yaml`; montado em `/etc/egress/static_egress:rw`
  nos brokers, `STATIC_EGRESS_FILE`). Formatos: `host`/`port`/`username`/`password` ou
  `url: socks5h://user:pass@host:port`. Nomes: `[a-z0-9][a-z0-9_.-]{0,40}`, únicos; porta 1..65535.
- Recarga por mtime: alterações válidas aparecem em `config.static_egress` sem reiniciar o broker; YAML inválido
  desabilita o recurso e expõe `error` (não afeta o Tor).
- Criar sessão proxy com `upstream` (web: campo **Egress** em Nova sessão; MCP `session_create(..., upstream="nome")`;
  API `{"plane":"proxy","upstream":"nome"}`). O broker disca para o proxy estático em vez do Tor; allowlist, rate limit,
  auditoria (`upstream` + `exit_is_tor:false`), burnlist/auto-rotação e Playground HTTP continuam iguais.
- `rotate` cicla para o próximo proxy da lista (round-robin). Com um único proxy configurado, a auto-rotação não
  queima/rotaciona em loop: registra `auto_rotate_failed` e mantém a sessão.
- Limitações: o proxy estático vê o seu IP (não é anonimato contra ele) e só cobre TCP (UDP/ICMP/raw exigem L3).
  `run_tool` continua exclusivo de sessões `l3`.

## 6. Endpoints e ferramentas novos (resumo)

| Onde | Item |
|---|---|
| Web | `GET /api/whoami`, `GET /api/pool` (locais, não vão ao broker); demais `/api/*` proxyados com RBAC |
| Admin | `GET /api/report?window=&format=`, `GET /api/report/bundle`, `GET /api/history/events?days=`, `GET /api/health/history?window=...|7d|30d`, `POST /api/sessions` aceita `upstream` |
| MCP | `session_create(..., upstream=)`, `get_report(window)`, `get_history(days)`; `get_status()` inclui `pool` (13 ferramentas) |
| Config exposta | `config.history`, `config.report`, `config.static_egress`; sessão `upstream`; auditoria `actor`, `upstream`, `reason`, `hits`, `status`, `old_exit_ip` |
