# Fase 4A — engajamentos, governança MCP, assinatura forte e escala

🌐 **Idioma:** [English](PHASE4A.md) · **Português**

Esta fase adiciona cinco blocos sobre a base das Fases 0–3, mantendo o princípio **fail-closed** e a
compatibilidade com as APIs/flags existentes.

## 1. Engajamentos (escopo + janela por cliente)

- Armazenamento: `policy/engagements.json` (`ENGAGEMENTS_FILE`, chmod 600, fora do git).
- Estrutura: `id`, `name`, `client`, `description`, `starts_at`, `ends_at`, `scope` (`domains`, `cidrs`,
  `rate_limit`), `window_status` (`upcoming`/`open`/`expired`).
- **Ativar** (`POST /api/engagements/{id}/activate`): valida a janela, salva o `scope.yaml` atual em backup
  (`scope_backup` no JSON) e grava o escopo do engajamento via `BrokerState.set_policy` (validação pública
  default-deny do `Scope`). Sessões criadas enquanto o engajamento está aberto recebem `engagement_id`; o
  relatório inclui `engagement`.
- **Desativar** (`POST /api/engagements/deactivate`, `{"restore_previous": true|false}`): por padrão restaura o
  escopo do backup; com `false` aplica escopo vazio (nega tudo). Sem backup, aplica nega tudo.
- **Expiração**: o health monitor verifica a cada ciclo; ao passar de `ends_at`, desativa o engajamento, aplica
  nega tudo (`fail-closed`), registra `engagement_expire` e notifica. O backup permanece e pode ser restaurado
  com `POST /api/engagements/restore` (ou reativando/desativando um novo engajamento).
- **Editar o engajamento ativo** sincroniza imediatamente o `scope.yaml` (`engagement_scope_sync`).
- RBAC: mutações de engajamentos são **admin-only** (operator/viewer negados pelo proxy web).

## 2. Saúde dos proxies estáticos, HTTP CONNECT e slots extras

- `StaticProxy.kind`: `socks5` (padrão) ou `http` (HTTP CONNECT com Basic auth opcional). O dashboard expõe o
  seletor **Tipo**; YAML aceita `type: http` ou `url: http://user:pass@host:port`.
- `open_upstream` escolhe `http_connect` ou `socks5_connect` conforme `kind`; o upstream HTTP resultante é
  exposto corretamente em `socks5h://` ou `http://` (para ferramentas/`httpx`).
- Health-check (`POST /api/static-egress/health`, automático a cada `STATIC_HEALTH_INTERVAL_SECONDS`): testa
  `EGRESS_CHECK_URL` via proxy, registra `ok`, `status`, `latency_ms`, `exit_ip`, `checked_at`, `error` por proxy.
  Proxy marcado `ok: false`: sai da rotação (`SessionManager.upstream_health`), não é escolhido em pools com
  `exit_pref` (`healthy_names`) e novas sessões explícitas que o usem retornam HTTP 400 explicando o motivo.
  Alertas `static_proxy_down`/`static_proxy_up` (com cooldown) no dashboard/canais configurados.
- Slots extras: `gw-3`/`toolbox-3` e `gw-4`/`toolbox-4` no perfil compose `gw-extra`; com `GATEWAY_SLOTS=1,2,3,4`
  o dashboard gerencia perfis VPN desses gateways como os demais. O perfil `vpn` padrão continua com `gw-1`/`gw-2`.

## 3. Governança MCP

- `McpAgentStore` (`/run/egress/mcp_agents.json`, chmod 600): `id`, `name`, `allowed_tools`, `approval_tools`,
  `token_hash` (SHA-256), timestamps. O token em claro (`egress_mcp_…`) só aparece na criação/rotação.
- `AgentTokenVerifier` (FastMCP `TokenVerifier`): aceita o `MCP_AUTH_TOKEN` legado (claims `legacy: true`, acesso
  total) e tokens de agentes (recarrega o JSON por mtime/tamanho), devolvendo `allowed_tools`/`approval_tools` nos
  claims. O `MCP_AUTH_TOKEN` legado não foi removido.
- `_governance(tool, ...)` em cada tool: nega ferramenta fora de `allowed_tools`; para ferramentas em
  `approval_tools`, cria pedido em `POST /api/approvals`, aguarda polling (até `MCP_APPROVAL_WAIT_SECONDS`, padrão
  120 s) e só executa após aprovação humana (admin/operator) em `POST /api/approvals/{id}/decide`.
- Novas tools read-only: `get_stats`, `get_integrations_status`, `get_audit_checkpoints`, `list_egress_options`.
  Resources: `egress://scope`, `egress://status`. Prompt: `playbook_sessao_autorizada`.
- Auditoria: `mcp_agent_create/update/rotate/delete`, `approval_request`, `approval_decide`.

## 4. Assinatura Ed25519 e checkpoints externos

- Chave Ed25519 determinística derivada de `sha256("egress-report-ed25519:" + chave_do_relatorio)` (sem arquivo
  de chave adicional); `cryptography` já está na imagem. `signature` do relatório/manifesto mantém `alg:
  HMAC-SHA256` (compatibilidade) e ganha `ed25519: {alg, key_id, public_key, signed_at, payload_sha256, signature}`.
- `verify_report_ed25519(report, public_key_b64=None)` e `verify_bundle(zip, key, public_key_b64=None)`;
  `scripts/verify_report.py` aceita `--public-key` (ou `REPORT_ED25519_PUBLIC_KEY`) e permite verificar um
  `report.json` só com a chave pública (sem HMAC).
- Checkpoints: `CheckpointStore` grava JSONL append-only em `AUDIT_CHECKPOINT_FILE`
  (`/var/log/egress/audit_checkpoints.jsonl`, 600) com `payload` (`id`, `created_at`, `last_seq`, `last_hash`,
  `entries`, `hashed`, `legacy`, `audit_ok`, `prev_checkpoint`) e `signature` (HMAC + Ed25519). Criados no ciclo
  inicial e a cada `AUDIT_CHECKPOINT_INTERVAL_SECONDS`; se `AUDIT_CHECKPOINT_URL` existir, são enviados por POST
  com `{type: "egress-audit-checkpoint/v1", checkpoint: ...}` e o resultado fica em `delivery`.
- Endpoints: `GET/POST /api/audit/checkpoints`, `GET /api/audit/checkpoints/verify` (valida cadeia de checkpoints,
  auditoria atual e se o último checkpoint é prefixo da cadeia). O relatório inclui `checkpoint_head`.

## 5. Rate limit e burnlist compartilhados no Redis

- `RedisSessionStore.rate_limit_allow`: script Lua atômico (HMGET/HSET/PEXPIRE em `egress:ratelimit:<chave>`)
  implementando token bucket com TTL proporcional a `burst/rate`.
- Burnlist: `ZSET` `egress:burnlist` com membro `<host>|<exit_ip>` e score de expiração; `burn_exit`,
  `is_burned`, `burned_count`, `prune_burned`.
- `RateLimiter(shared=store)` usa o Redis quando disponível e incrementa `shared_hits`/`fallback_hits`; se o
  Redis retornar erro/None, cai para o bucket local em memória. `BrokerState.burn_exit/is_burned/burned_count`
  usam o store compartilhado com fallback local. Assim réplicas `broker`/`broker-2` (perfil `ha`) aplicam o
  mesmo limite e a mesma burnlist.

## Variáveis novas

| Variável | Padrão | Descrição |
|---|---|---|
| `ENGAGEMENTS_FILE` | `/etc/egress/engagements.json` | arquivo dos engajamentos (volume `policy`) |
| `MCP_AGENTS_FILE` | `/run/egress/mcp_agents.json` | agentes MCP (broker grava, mcp-http lê; volume `egress_run`) |
| `APPROVAL_TTL_SECONDS` | `180` | validade de um pedido de aprovação |
| `MCP_APPROVAL_WAIT_SECONDS` | `120` | tempo máximo que o MCP aguarda decisão humana |
| `STATIC_HEALTH_INTERVAL_SECONDS` | `300` | intervalo do health-check dos proxies estáticos |
| `AUDIT_CHECKPOINT_URL` | vazio | webhook externo para POST dos checkpoints |
| `AUDIT_CHECKPOINT_INTERVAL_SECONDS` | `300` | intervalo de criação dos checkpoints |
| `AUDIT_CHECKPOINT_FILE` | `/var/log/egress/audit_checkpoints.jsonl` | arquivo local dos checkpoints |
| `REPORT_ED25519_PUBLIC_KEY` | — | usada só pelo `verify_report.py` (verificação só com chave pública) |
