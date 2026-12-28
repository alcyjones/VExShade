# Observabilidade, auto-rotação e Redis

🌐 **Idioma:** [English](OBSERVABILITY.md) · **Português**

## Métricas Prometheus

O broker expõe métricas em dois lugares (mesmo conteúdo, formato texto Prometheus 0.0.4):

- `GET http://127.0.0.1:${METRICS_PORT:-9109}/metrics` — porta dedicada, publicada apenas em `127.0.0.1`
  (`METRICS_ENABLED=true|false`, `METRICS_PORT=9109`);
- `GET /api/metrics` — pela API admin (via página web, com `X-Admin-Token: WEB_TOKEN`).

| Métrica | Tipo | Descrição |
|---|---|---|
| `egress_info{version}` | gauge | build do egress |
| `egress_uptime_seconds` | gauge | tempo desde o start do broker |
| `egress_plane_up{plane="proxy"\|"l3"}` | gauge | plano operacional (1/0) |
| `egress_sessions_active` | gauge | sessões ativas |
| `egress_gateways_up`, `egress_gateways_total` | gauge | gateways L3 ativos / configurados |
| `egress_tor_latency_ms` | gauge | latência TCP até o tor-core na última amostra de saúde |
| `egress_policy_ok` | gauge | escopo válido (1/0) |
| `egress_burned_exits` | gauge | pares (alvo, exit IP) na burnlist ativa |
| `egress_exit_cache_entries` | gauge | entradas no cache de exit IP |
| `egress_audit_chain_ok` | gauge | resultado do último verify periódico da auditoria |
| `egress_session_store_connected` | gauge | Redis de sessões conectado (quando configurado) |
| `egress_events_total{event}` | counter | eventos de auditoria por tipo desde o start |
| `egress_http_responses_total{class="2xx"\|...}` | counter | respostas HTTP (via `http_request`) por classe |
| `egress_auto_rotations_total{reason="blocked_status"\|"burned_exit"}` | counter | auto-rotações por motivo |

Contadores são por processo (zeram no restart do broker); gauges refletem o estado atual.

### Subir com Prometheus + Grafana (exemplo)

`observability/prometheus.yml` já aponta para `host.docker.internal:9109`. Em Docker Desktop (macOS/Windows):

```bash
docker run -d --name egress-prometheus -p 127.0.0.1:9090:9090 \
  -v "$PWD/observability/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  prom/prometheus:latest

docker run -d --name egress-grafana -p 127.0.0.1:3000:3000 \
  -e GF_SECURITY_ADMIN_PASSWORD=admin grafana/grafana:latest
# Grafana (http://127.0.0.1:3000) → Connections → Data sources → Prometheus → http://host.docker.internal:9090
# Dashboards → Import → upload observability/grafana-dashboard.json → selecione a fonte Prometheus
```

Em Linux, adicione `--add-host=host.docker.internal:host-gateway` nos containers ou troque o target em
`prometheus.yml` pelo IP do host. O dashboard `egress — visão operacional` traz: planos up, sessões ativas,
gateways, latência Tor, eventos por tipo, respostas HTTP por classe, auto-rotações/burnlist, integridade da
auditoria/política/Redis.

## Auto-rotação e burnlist de exits por alvo

- **Reativo (bloqueio):** cada `http_request` cujo status esteja em `AUTO_ROTATE_STATUSES` (padrão `403,429`)
  incrementa um contador por `(sessão, alvo)`. Ao atingir `AUTO_ROTATE_THRESHOLD` (padrão 3) dentro de
  `AUTO_ROTATE_WINDOW_SECONDS` (padrão 300 s), o egress marca o exit IP atual como **queimado** para aquele
  alvo (`BURN_TTL_SECONDS`, padrão 3600 s), rotaciona a sessão (proxy: novo circuito/geração; L3: próximo gateway)
  e grava `auto_rotate` (`reason=blocked_status`, `old_exit_ip`, `hits`, `status`, novo gateway/geração) na auditoria.
  Se não houver rotação possível (ex.: L3 com um só gateway), registra `auto_rotate_failed`.
- **Proativo (burnlist):** antes de cada `http_request`, conexão SOCKS/HTTP do proxy ou `run_tool` L3, o broker
  resolve o exit IP da sessão; se ele estiver queimado para o alvo, rotaciona antes de usar (até 3 tentativas no
  proxy; no L3 só troca de gateway se houver candidato conhecido não queimado) e grava `auto_rotate`
  (`reason=burned_exit`). No L3, se todos os gateways conhecidos estiverem queimados para o alvo, mantém o atual.
- A burnlist é por broker, em memória (limpa ao reiniciar); `config.auto_rotate.burned_exits_active` e a métrica
  `egress_burned_exits` mostram o tamanho; `AUTO_ROTATE_ENABLED=false` desliga tudo.
- Alertas: cada auto-rotação chama `notify("auto_rotate", ...)` (webhook/Telegram, sujeito ao cooldown).
- No dashboard: a resposta do Playground HTTP exibe um aviso “Sessão rotacionada automaticamente”, a Visão geral
  fica com outra geração/gateway na tabela, e o Analytics ganhou o KPI **Auto-rotações**.

## Redis (sessões compartilhadas / persistentes)

- Serviço `redis` (`redis:7-alpine`, sem portas publicadas, só na rede interna `egress`) sobe junto no compose.
- `REDIS_URL=redis://redis:6379/0` (padrão) ativa o `RedisSessionStore`: cada sessão vira a chave
  `egress:session:<id>` com JSON do estado completo (inclui credenciais de isolamento) e `EXPIRE` =
  `SESSION_TTL_SECONDS`, renovado a cada uso (`touch`/`rotate`). `REDIS_URL=` vazio mantém tudo em memória.
- O `SessionManager` sincroniza com o Redis: `create/rotate/close/touch/expire_idle` gravam; `list()` e o cache
  local puxam mudanças feitas por outras réplicas; `get()` de uma sessão desconhecida carrega do Redis.
  Se o Redis estiver inacessível, o broker registra o erro e continua em memória (degrada sem cair).
- Reiniciar o broker **não derruba mais as sessões** quando o Redis está ativo (o `egress_run` é recriado, mas as
  sessões vêm do Redis). O Redis deste compose é sem persistência em disco (`--save ""`): se o Redis reiniciar,
  as sessões expiram e o cliente precisa recriar.
- **Múltiplas réplicas:** suba uma segunda instância do broker com socket admin próprio, por exemplo:

  ```bash
  docker compose -f docker-compose.yml -f docker-compose.artex.yml run -d --name egress-broker-2 --no-deps \
    -e ADMIN_SOCKET=/run/egress/admin2.sock -e REDIS_URL=redis://redis:6379/0 broker
  ```

  (cada réplica publica portas próprias se necessário; web/mcp apontam para o `ADMIN_SOCKET` correspondente).
  O compartilhamento é otimista (última escrita vence em corridas de `rotate`/`close` simultâneos) — adequado para
  HA básico/restart e balanceamento simples, não é consenso distribuído.

## Fase 3 — histórico, HA e observabilidade

- **Histórico SQLite**: `HISTORY_DB_PATH=/var/log/egress/history.db` guarda amostras de saúde (retenção
  `HISTORY_RETENTION_DAYS`, padrão 30 dias) e rollups horários do audit. `GET /api/health/history?window=7d|30d` e
  `GET /api/history/events?days=30` expõem os dados; `config.history` mostra `connected`, `samples` e `rollup_hours`.
  A aba **Analytics** usa essas fontes (uptime 7d/30d e gráfico diário 30/90/365d).
- **Métricas por réplica**: no perfil `ha`, o `broker` primário publica `127.0.0.1:9109/metrics`; o `broker-2` escuta
  `:9110` apenas dentro do container/rede (sem publicação). Para monitorar a réplica 2, publique a porta ou faça scrape
  via rede Docker. `egress_session_store_connected` e `egress_audit_chain_ok` refletem o processo scrapeado.
- **Pool admin e LB**: `GET /api/pool` (web) mostra `replicas[].ok/endpoint/latency_ms`; o LB loga apenas transições
  `ONLINE`/`OFFLINE` (`docker compose logs lb`). Falhas de conexão do pool/LB não geram eventos de auditoria (são
  infraestrutura), mas a indisponibilidade de um broker é visível nos logs e no `/api/pool`.
- **Relatório assinado**: `GET /api/report` expõe `audit_chain.ok`, `last_seq`/`last_hash` e a assinatura; use
  `scripts/verify_report.py` para validar bundles fora do container. O dashboard Grafana continua focado em métricas
  Prometheus; o relatório é o artefato de engajamento (JSON/MD/HTML/PDF/ZIP).
