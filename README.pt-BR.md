# VExShade — saída multi-IP e OPSEC para pentests autorizados

🌐 **Idioma:** [English](README.md) · **Português**

<img src="src/egress/web/static/vexshade-logo.png" alt="VExShade — True Hacking" width="160" align="right">

> **VExShade** — *Anonymous egress routing and OPSEC anonymization tool for penetration testing and vulnerability research.*
> Plataforma da TrueHacking para rodar em Docker: um broker de saída com **dois planos** — proxy Tor (TCP) e gateways
> VPN (WireGuard direto ou OpenVPN sobre Tor, todos os protocolos) — com **allowlist de escopo obrigatória**, rate limit,
> **auditoria com cadeia de hashes e exit IP registrado**, **servidor MCP** e **página web** de configuração.
> O IP real nunca é usado como fallback.

> **Nota técnica (compatibilidade):** o identificador interno `egress` foi preservado em nomes de pacote Python, imagens,
> containers, projeto Docker Compose, variáveis de ambiente, métricas (`egress_*`), schema do relatório (`egress-report/v1`),
> nomes de arquivos de configuração e no ID do servidor MCP (`egress`) para não quebrar integrações existentes (ARTEX,
> OpenCode, dashboards). A marca visível do produto é **VExShade**.

> ⚠️ **Uso ético e legal.** Use apenas em alvos **públicos** para os quais você tem autorização
> por escrito (contrato de pentest, bug bounty dentro do escopo, seus próprios sistemas).
> O broker nega tudo por padrão, bloqueia faixas privadas/reservadas e registra cada conexão em
> log de auditoria. Você é responsável pelo uso.

> 📜 **Licença — uso não comercial.** O VExShade é **source-available** sob a
> **VExShade Non-Commercial License 1.0** ([`LICENSE`](LICENSE) / [`LICENSE.pt-BR.md`](LICENSE.pt-BR.md)): você pode usar, estudar, modificar e
> compartilhar para fins **não comerciais** (pessoal, acadêmico, pesquisa, avaliação). **Uso comercial**
> (pentests/consultorias pagas, SaaS, produto/serviço comercial, uso interno por empresas com finalidade de
> negócio, revenda etc.) é **exclusivo do titular dos direitos (TrueHacking)** e exige uma licença comercial
> separada — veja [`COMMERCIAL.md`](COMMERCIAL.md). Não é uma licença open source aprovada pela OSI.

---

## Sumário

- [Arquitetura](#arquitetura)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Início rápido — plano proxy (Tor)](#início-rápido--plano-proxy-tor)
- [Página web](#página-web)
- [Auditoria e exit IP registrado](#auditoria-e-exit-ip-registrado)
- [Analytics, GeoIP, alertas e uptime](#analytics-geoip-alertas-e-uptime)
- [Auto-rotação, burnlist, Redis e métricas Prometheus](#auto-rotação-burnlist-redis-e-métricas-prometheus)
- [Fase 3 — RBAC, relatório assinado, histórico SQLite, HA e egress estático](#fase-3--rbac-relatório-assinado-histórico-sqlite-ha-e-egress-estático)
- [Conexões VPN e proxies pelo dashboard](#conexões-vpn-e-proxies-pelo-dashboard)
- [Escolha de saída por localização e formulário de escopo](#escolha-de-saída-por-localização-e-formulário-de-escopo)
- [Plano L3 — WireGuard direto ou OpenVPN sobre Tor](#plano-l3--wireguard-direto-ou-openvpn-sobre-tor)
- [Servidor MCP](#servidor-mcp)
- [Conectar no ARTEX](#conectar-no-artex)
- [Cliente SOCKS5 / HTTP / Burp / proxychains / nmap](#cliente-socks5--http--burp--proxychains--nmap)
- [Segurança e limites](#segurança-e-limites)
- [Solução de problemas](#solução-de-problemas)
- [Desenvolvimento e testes](#desenvolvimento-e-testes)
- [Roadmap](#roadmap)
- [Licença](#licença)

---

## Capturas de tela

Todas as capturas usam **dados sintéticos de demonstração** em uma stack isolada — `example.com`, “Demo Engagement — Example”, sessões `demo-*` e um perfil WireGuard fictício — **sem engajamentos, escopos ou tráfego reais de clientes**.

![Dashboard do VExShade — Visão geral (escuro)](docs/screenshots/02-overview-dark.png)

| | |
|---|---|
| <img src="docs/screenshots/01-login-dark.png" alt="Tela de login" width="100%"><br>**Login** — inglês padrão com seletor EN/PT | <img src="docs/screenshots/14-overview-light.png" alt="Visão geral — tema claro" width="100%"><br>**Visão geral — tema claro** |
| <img src="docs/screenshots/03-sessions-dark.png" alt="Sessões" width="100%"><br>**Sessões** — proxy (Tor/estático) e gateways L3 com localização e TTL | <img src="docs/screenshots/04-session-drawer-dark.png" alt="Drawer da sessão" width="100%"><br>**Drawer da sessão** — exit observado, comandos e playgrounds |
| <img src="docs/screenshots/05-analytics-dark.png" alt="Analytics" width="100%"><br>**Analytics** — tráfego, exits, status HTTP, cobertura e uptime | <img src="docs/screenshots/06-report-dark.png" alt="Prévia do relatório" width="100%"><br>**Prévia do relatório** — assinado (HMAC-SHA256 + Ed25519) com exportações |
| <img src="docs/screenshots/07-scope-dark.png" alt="Escopo" width="100%"><br>**Escopo** — formulário de allowlist (default deny) e testador de política | <img src="docs/screenshots/08-engagements-dark.png" alt="Engajamentos" width="100%"><br>**Engajamentos** — escopo + janela de validade com expiração fail-closed |
| <img src="docs/screenshots/09-vpn-connections-dark.png" alt="Conexões VPN" width="100%"><br>**Conexões VPN** — biblioteca de perfis VPN e proxies estáticos | <img src="docs/screenshots/10-integrations-dark.png" alt="Integrações" width="100%"><br>**Integrações** — diagnóstico ao vivo, MCP/ARTEX e comandos |
| <img src="docs/screenshots/11-mcp-governance-dark.png" alt="Governança MCP" width="100%"><br>**Governança MCP** — tokens por agente, allowlist e aprovações humanas | <img src="docs/screenshots/12-audit-dark.png" alt="Auditoria" width="100%"><br>**Auditoria** — eventos encadeados, exit IP, filtros, verify e exportação |
| <img src="docs/screenshots/13-documentation-dark.png" alt="Documentação" width="100%"><br>**Documentação** — guia pesquisável dentro do console | <img src="docs/screenshots/15-overview-pt-BR.png" alt="Visão geral — Português" width="100%"><br>**Console em português** — mesma UI pelo seletor EN/PT |

## Arquitetura

```
 MCP client (stdio/HTTP) ──▶ mcp-server (FastMCP) ──┐
                                                     │ Unix socket /run/egress/admin.sock
 Burp/curl/ffuf/proxychains ──SOCKS5 :1080──────────▶│
                               HTTP   :8080 ────────▶ broker (Python asyncio)
                                                     │  ├─ auth (sessão + BROKER_TOKEN)
                                                     │  ├─ session manager (sticky por sessão)
                                                     │  ├─ policy: allowlist pública, rate limit, auditoria
                                                     │  └─ fail-closed (nunca cai para conexão direta)
                        ┌────────────────────────────┴──────────────────────────────┐
              Plano A │ proxy (TCP)                                      Plano B │ L3 (tudo)
       tor-core: SocksPort 9050 IsolateSOCKSAuth                     gw-N: WireGuard direto (ex.: Mullvad) OU
       ControlPort 9051 (senha)                                      OpenVPN TCP 443 via SOCKS5 do Tor
              │                                                       │  nftables kill switch (drop; lo + túnel + saída)
       exit Tor rotativo por sessão                                  wg0/tun0 → exit VPN (pool gw-1, gw-2, ...)
              ▼                                                       ▼
         alvo (TCP)                                      toolbox-N (mesmo netns de gw-N): nmap/curl/ping/...
                                                          alvo (TCP, UDP, ICMP, raw)
```

| Plano | Protocolos | Como sai | Anonimato | Como usar |
|---|---|---|---|---|
| **proxy** | TCP (HTTP/HTTPS) | broker → Tor com isolamento de circuito por sessão | forte (Tor); exit IP rotativo; alguns alvos bloqueiam Tor | usuário SOCKS/HTTP = `id` da sessão, senha = `BROKER_TOKEN`; `http_request` no MCP |
| **l3** | TCP, UDP, ICMP, raw | gateway L3: **WireGuard direto** (ex.: Mullvad) ou **OpenVPN TCP via Tor** (IVPN/AirVPN) | WG: alvo vê o IP da VPN, VPN vê seu IP real · OpenVPN: alvo vê o IP da VPN, VPN vê um exit Tor | `run_tool` no MCP, Playground L3 ou `docker compose exec toolbox-N` |

- **Rotação:** no plano proxy, `rotate` gera novas credenciais SOCKS → novo circuito/exit Tor.
  No plano L3, `rotate` alterna o gateway (`gw-1` ↔ `gw-2`), cada um com seu endpoint VPN (e, no OpenVPN, seu circuito Tor).
- **Sticky session:** o mesmo `id` mantém o mesmo circuito durante um login/CSRF; rotacione entre fases.
- **Kill switch:** o gateway aplica `nftables` com `policy drop` antes de subir o túnel e o mantém se ele cair:
  no **WireGuard direto** só `lo`, UDP ao Endpoint do provedor e `wg0`; no **OpenVPN sobre Tor** só `lo`, TCP para
  `tor-core:9050` e `tun0`. Nada vaza pelo IP real. O toolbox compartilha o netns do gateway.
- **Rede:** `gw-1/gw-2` ficam nas redes `egress` (`internal: true`, para falar com o `tor-core`) e `edge` (saída
  direta necessária ao WireGuard; qualquer outro destino é bloqueado pelo kill switch). `tor-core`, `broker`, `web` e
  `mcp` também participam da rede `edge` porque o Docker **não publica portas** de containers que só estão em redes
  `internal`; as portas são publicadas apenas em `127.0.0.1` e nenhum desses serviços abre conexão direta à internet
  (o broker só fala com o `tor-core`; web/mcp só falam com o Unix socket do broker).

Detalhes em [`docs/ARCHITECTURE.pt-BR.md`](docs/ARCHITECTURE.pt-BR.md).

## Estrutura do repositório

```
egress/
├── docker-compose.yml           # tor-core, redis, broker, web, mcp, gw-1/gw-2 + toolbox-1/2 (vpn); broker-2 + lb (profile ha)
├── .env.example                 # segredos, portas, slots de gateway, check URL
├── .github/workflows/ci.yml     # CI: pytest, JS/compose/setup em clone limpo e build da imagem app
├── LICENSE / COMMERCIAL.md      # VExShade Non-Commercial License 1.0 + licenciamento comercial (titular)
├── SECURITY.md / CONTRIBUTING.md
├── pyproject.toml               # pacote Python 3.12 (egress)
├── policy/
│   ├── scope.yaml               # escopo ativo (gitignored; criado pelo setup como nega tudo) — editável pela web
│   ├── engagements.json         # engajamentos (gitignored; escopo + janela por cliente)
│   └── scope.example.yaml       # exemplo comentado
├── configs/geoip/               # GeoLite2-City/ASN.mmdb (gitignored) + README
├── configs/static_egress/       # plugin SOCKS5 estático: README + proxies.example.yaml (proxies.yaml gitignored)
├── configs/vpn/
│   ├── examples/mullvad/        # README + template WireGuard (Mullvad) + nota sobre OpenVPN descontinuado
│   ├── examples/ivpn/           # README + template OpenVPN TCP 443 (IVPN/AirVPN, VPN sobre Tor)
│   ├── examples/vps-egress/     # VPS próprio com WireGuard full-tunnel (script + README)
│   ├── examples/gateway-geo.example.yaml # modelo de gw-N.geo.yaml (país/cidade p/ escolha de saída L3)
│   └── active/                  # gw-N.wg.conf (WireGuard) ou gw-N.ovpn + gw-N.auth (gitignored, chmod 600)
├── observability/               # prometheus.yml + grafana-dashboard.json
├── scripts/setup.sh             # bootstrap idempotente: .env forte + scope.yaml nega tudo + permissões Linux
├── scripts/import_wireguard.py  # normaliza .conf WireGuard (Mullvad/VPS) → gw-N.wg.conf
├── scripts/verify_report.py     # verifica relatório assinado / bundle ZIP (assinaturas + cadeia de auditoria)
├── scripts/import_ovpn.py       # normaliza .ovpn (IVPN/AirVPN) e grava credenciais
├── images/
│   ├── app/Dockerfile           # broker, mcp, web (usuário não-root 10001)
│   ├── tor/Dockerfile           # alpine + tor + entrypoint.py (torrc c/ IsolateSOCKSAuth)
│   ├── gateway/Dockerfile       # openvpn + wireguard-tools + nftables + iproute2 (root no container)
│   └── toolbox/Dockerfile       # nmap, curl, ping, dig, nc, openssl, whois, traceroute, jq
├── src/egress/
│   ├── broker/                  # socks5.py, http_proxy.py, core.py, admin.py, app.py, stats.py, geo.py, alerts.py, metrics.py, report.py
│   ├── policy/                  # scope.py (validação/allowlist), ratelimit.py
│   ├── sessions.py              # sessões proxy/l3, rotação e sincronização com store
│   ├── session_store.py         # store opcional em Redis (sessões compartilhadas/persistentes)
│   ├── static_egress.py         # proxies estáticos (SOCKS5/HTTP) + CRUD pelo dashboard + health-check
│   ├── engagements.py           # engajamentos: escopo + janela + backup/expiração fail-closed
│   ├── approvals.py             # fila de aprovação humana para tools MCP sensíveis
│   ├── mcp_agents.py            # tokens por agente MCP (hash), allowlist/aprovação
│   ├── checkpoints.py           # checkpoints externos assinados do cabeçalho da auditoria
│   ├── vpn_profiles.py          # biblioteca de perfis VPN (WireGuard/OpenVPN) e aplicação nos gateways
│   ├── openvpn_conf.py          # normalizador OpenVPN compartilhado (dashboard + CLI)
│   ├── history.py               # histórico SQLite: amostras de saúde + rollups horários
│   ├── admin_pool.py            # pool round-robin/failover de sockets admin (ADMIN_SOCKETS)
│   ├── lb.py                    # load balancer TCP SOCKS5/HTTP com health-check (perfil ha)
│   ├── rbac.py                  # papéis admin/operator/viewer da página web
│   ├── integrations.py          # catálogo MCP + probe HTTP para a aba Integrações
│   ├── geo_options.py           # países/continentes, normalização e matching de exit_pref
│   ├── upstream.py              # cliente SOCKS5 + relay
│   ├── audit.py                 # audit log JSONL
│   ├── toolbox_agent.py         # agente de execução allowlist no netns do gateway
│   ├── gateway/                 # supervisor.py (hot reload), dispatch.py (auto), wireguard.py, main.py (OpenVPN via Tor), openvpn_up.py, health.py
│   ├── wireguard_conf.py        # parser/normalizador WireGuard + regras do kill switch
│   ├── mcp_server.py            # servidor MCP (FastMCP)
│   └── web/                     # FastAPI + página única (templates/index.html) + static/ (logo VExShade)
├── tests/                       # pytest (política, sessões, import_ovpn/wireguard, stats, geo, alertas, broker...)
└── docs/ARCHITECTURE.pt-BR.md, docs/OBSERVABILITY.pt-BR.md, docs/PHASE3.pt-BR.md, docs/PHASE4A.pt-BR.md, docs/EXIT_SELECTION.pt-BR.md, docs/CONNECTIONS.pt-BR.md
```

## Início rápido — plano proxy (Tor)

Requisitos: Docker Engine/Desktop com Compose v2 e acesso à internet para baixar imagens.

```bash
# clone o repositório e entre na pasta
./scripts/setup.sh
docker compose up -d --build
docker compose ps
```

O `scripts/setup.sh` é idempotente e **não sobrescreve** configurações existentes: cria o `.env` a partir do
`.env.example` com tokens fortes aleatórios (`BROKER_TOKEN`, `WEB_TOKEN`, `TOR_CONTROL_PASSWORD`,
`REPORT_SIGNING_KEY`, `MCP_AUTH_TOKEN`; chmod 600), cria `policy/scope.yaml` em modo **nega tudo**
(fail-closed) e, no **Linux**, ajusta o dono de `policy/`, `configs/vpn/active/` e `configs/static_egress/`
para o uid/gid `10001` do container broker (o Docker Desktop no macOS/Windows não precisa disso).

<details>
<summary>Prefere configurar manualmente (sem o setup.sh)?</summary>

```bash
cp .env.example .env && chmod 600 .env
# troque os segredos: BROKER_TOKEN, WEB_TOKEN, TOR_CONTROL_PASSWORD, REPORT_SIGNING_KEY, MCP_AUTH_TOKEN
# ex.: openssl rand -hex 24
cp policy/scope.example.yaml policy/scope.yaml   # ou crie um escopo vazio/nega tudo
mkdir -p configs/vpn/active configs/static_egress
# Linux: sudo chown -R 10001:10001 policy configs/vpn/active configs/static_egress
```

</details>

Abra a página web em <http://127.0.0.1:8088>, informe o `WEB_TOKEN` do `.env`
(`grep '^WEB_TOKEN=' .env`) e crie uma sessão **proxy** na aba **Sessões**. Clique em **check** para ver o
exit IP (deve mostrar `"IsTor": true`). O escopo criado pelo setup está vazio (nega tudo); adicione seus
alvos autorizados na aba **Escopo** antes de testar qualquer alvo real (veja o formato em
`policy/scope.example.yaml`).

Ou direto no terminal:

```bash
export BROKER_TOKEN=$(grep '^BROKER_TOKEN=' .env | cut -d= -f2)
SID=<SESSION_ID>   # id de 8 hex exibido na web / via MCP

# SOCKS5 (DNS remoto pelo Tor)
curl --socks5-hostname "$SID:$BROKER_TOKEN@127.0.0.1:1080" https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"185.220.x.x"}

# Proxy HTTP (CONNECT)
curl -x "http://$SID:$BROKER_TOKEN@127.0.0.1:8080" https://check.torproject.org/api/ip
```

Antes de testar qualquer alvo real, adicione-o à allowlist na aba **Escopo** (ou edite
`policy/scope.yaml`). O valor padrão é **negar tudo**. Exemplo:

```yaml
version: 1
default: deny
allow:
  domains: [example.com, "*.example.com"]
  cidrs: [93.184.216.0/24]   # apenas faixas públicas autorizadas
rate_limit:
  per_target_rps: 2.0
  burst: 5
```

Alvos fora da allowlist, IPs privados/reservados (`10/8`, `127/8`, `169.254/16`, `172.16/12`,
`192.168/16`, `::1`, `fc00::/7`, `fe80::/10`, …) e nomes locais (`localhost`, `*.local`,
`*.internal`, …) são sempre negados. `http_request` no MCP usa apenas sessões `proxy`;
`run_tool` apenas sessões `l3`.

## Página web

- Identidade visual **VExShade**: tema **Graphite Pro** (Apple-like, inspirado em macOS/iOS e VExNull) — fundo grafite `#111214`/`#16181B`, cartões `#1C1E22`, bordas `#2B2F36`, texto `#F5F5F7`/`#A1A6AE`; o laranja `#F96A02` aparece só na logo, no CTA primário, no primeiro KPI e no marcador do item ativo. Status usam pontinhos discretos (verde `#30D158`, vermelho `#FF453A`); gráficos em cinza/branco. Tema claro `#F5F5F7`/`#FFFFFF`/`#1D1D1F`. Tipografia SF-like (Instrument Sans/JetBrains Mono com fallback local sem CDN), logo em `src/egress/web/static/vexshade-logo.png` (mark/favicon derivados de `logo-true-hacking.png`). Mockups em `docs/mockups/apple/` (estudo anterior em `docs/mockups/` é histórico).
- URL: <http://127.0.0.1:8088> — **tela de login** com um token web (header `X-Admin-Token`): `WEB_TOKEN` (admin),
  `WEB_OPERATOR_TOKEN` (operator) ou `WEB_VIEWER_TOKEN` (viewer, somente leitura) — ver **Fase 3 / RBAC**. Botão **Sair** e token
  guardado apenas no `sessionStorage` (fechar a aba encerra a sessão). Layout com **sidebar**, responsivo e **tema claro/escuro**
  (segue `prefers-color-scheme`, alternável e persistido só no navegador); o papel atual aparece na sidebar.
- **Topbar:** pills de broker/Tor/L3 (e de réplicas do pool quando `ADMIN_SOCKETS` tem >1 broker), indicador “atualizado há Xs”, **auto-refresh de 5 s** (pausa com aba oculta e na aba
  Escopo para não sobrescrever edição) e botão Atualizar. Novos eventos relevantes na auditoria (`connect_deny`,
  `http_error`, `exec_deny`, `rate_limited`, falhas de auth, `session_expire`, `policy_update`) aparecem em toast.
- **Visão geral:** cards de saúde (broker, Tor, L3, sessões+TTL, escopo, check URL, **alertas** com botão *testar alerta*,
  **GeoIP offline** e **egress estático SOCKS5**), avisos (`policy_error`, L3 sem gateways, papel RBAC atual), feed de
  **atividade recente** (com cliente e bandeira do exit) e explicação dos dois planos. Os endereços usam as portas publicadas
  (`SOCKS_PORT`/`HTTP_PORT`).
- **Analytics:** seletor de janela (`1h`/`6h`/`24h`/`7d`), KPIs, gráfico SVG de tráfego por período (permitidas, HTTP,
  negadas, erros), status HTTP, top alvos, por plano e **por cliente**, **exits usados** com bandeira/país/ASN (quando GeoIP
  ativo) e países; painel de **uptime/saúde** com faixas de disponibilidade, % e latência do Tor (`15m`/`1h`/`6h`/`24h`/**`7d`/`30d`**,
  persistido em SQLite) e **histórico diário** (rollups horários no SQLite: `30d`/`90d`/`365d`).
- **Sessões:** criar (proxy/l3, gateway, **egress Tor ou SOCKS5 estático**, rótulo e **localização da saída**: tudo, um ou vários países, continente ou cidade), filtrar por plano/rótulo/id/upstream/saída, selecionar várias e **rotacionar/fechar em lote**,
  coluna de inatividade/expiração (`SESSION_TTL_SECONDS`), ações `detalhes`, `check`, `rotate`, `fechar`.
- **Drawer de detalhes da sessão** (clique no id): stats (geração/gateway, saída preferida, último exit, criada, última atividade, expiração,
  requisições, último alvo), **comandos prontos** (curl SOCKS5/HTTP, proxychains+nmap, MCP e, para L3, `run_tool`/toolbox) com
  botão copiar, **Playground HTTP** (sessões proxy: método, URL, headers, body → `POST /api/sessions/{id}/http`; mostra status, latência,
  `exit_ip`, headers e corpo) ou **Playground L3** (sessões l3: binário da allowlist + argumentos + timeout → `run_tool`/`exec`;
  mostra exit code, duração, `exit_ip`, alvos e stdout/stderr; desabilitado com aviso se não houver gateway), **exits observados**
  por geração (com bandeira/país/ASN quando GeoIP ativo) e **timeline** da sessão (com cliente que originou cada evento).
  O `BROKER_TOKEN` é opcional: colado uma vez, fica só no `sessionStorage` e preenche os comandos.
- **Escopo:** **testador de escopo** (domínio/IP/URL/`host:porta` → `GET /api/policy/check?host=` mostra permitido/negado
  e o motivo, sem gerar tráfego) + **formulário guiado** (campos explicados para domínios e CIDRs com chips de adicionar/remover,
  requisições/segundo por alvo e rajada/burst) que gera e aplica o `policy/scope.yaml` com validação no servidor (faixas privadas
  rejeitadas; grava atômico e audita `policy_update`). O YAML bruto fica em **Modo avançado** (colapsado) para quem precisar.
- **Conexões VPN:** aba para configurar tudo pelo dashboard sem editar arquivos/CLI — status dos gateways L3 (WireGuard/OpenVPN ativo, lockdown, endpoint, localização e perfil ativo), biblioteca de **perfis VPN** (WireGuard `.conf` ou OpenVPN `.ovpn`+usuário/senha, colar ou carregar arquivo, país/cidade/rótulo, aplicar em `gw-1`/`gw-2` com hot reload e remover), CRUD de **proxies SOCKS5 estáticos** (host/porta/credenciais/geo) e cartões lembrando que o **Tor é fixo**. Mutações são exclusivas do papel `admin`; referência de CLI fica em um bloco recolhido.
- **Integrações** *(subtítulo: clientes, MCP e ARTEX)*: centraliza status/diagnóstico e comandos. Mostra cards ao vivo do broker/planos,
  gateways L3, **MCP HTTP** (`mcp-http:8765`), **ARTEX** (alias `egress-mcp:8765` com probe de alcançabilidade e se exige Bearer),
  atividade por cliente em 24h e conexões cadastradas; tem **seletor de sessão ativa** que gera comandos preenchidos (SOCKS5/HTTP,
  curl/ffuf/nuclei, proxychains, Burp, Python, MCP `http_request`/`check_egress`/`rotate`, e para L3 toolbox/`run_tool`), campo
  opcional de `BROKER_TOKEN` (sessionStorage) e tabela das 13 ferramentas MCP. Endpoint: `GET /api/integrations/status`.
- **Documentação:** guia do usuário dentro do produto com 12 seções pesquisáveis (primeiros passos/RBAC, planos e escolha de
  saída, Conexões VPN, escopo/rate limit, sessões/auto-rotação, auditoria/relatórios/SQLite, MCP/ARTEX, observabilidade/HA, API
  rápida, segurança/limites, solução de problemas e referência de portas/caminhos), com atalhos para as abas e busca sem acento.
- **Relatório (Fase 3):** prévia assinada da janela (`1h`/`6h`/`24h`/`7d`) com escopo, KPIs, top alvos, exits, sessões,
  eventos de bloqueio, integridade da auditoria e assinatura HMAC-SHA256; botões **Abrir HTML**, **Baixar Markdown/PDF/JSON** e
  **Baixar bundle ZIP** (este último só admin/operator); painel de infraestrutura (chave/key_id, SQLite, pool de réplicas, egress estático).
- **Auditoria:** filtros por sessão/evento/**cliente**/linhas, **ordenação por coluna** (`seq`, data, evento, sessão, plano, exit IP, alvo),
  **paginação** (25/50/100/200 por página), colunas `seq` e **exit IP** (tag Tor/VPN/estático, bandeira/país/ASN e horário do check),
  cliente e ator (`ator=operator/admin/mcp`) no detalhe, botões **Verificar integridade** (cadeia de hashes) e **Exportar JSONL**
  (exportação só admin/operator).

A web só fala com o broker pelo Unix socket interno; a API admin não é publicada em TCP. O `WEB_TOKEN` nunca é enviado
ao broker (o proxy da web o valida); o `BROKER_TOKEN` colado nos campos de comandos não sai do navegador.

## Auditoria e exit IP registrado

Todo evento de tráfego registra o **exit IP observado** da sessão, além do contexto
(`session`, `plane`, `label`, `gateway`, `iso_generation`) e da cadeia de hashes (`seq`, `prev_hash`, `hash`).
Exemplo de linha do `audit.jsonl` (IPs de documentação, RFC 5737):

```json
{"ts":"2026-12-26T05:10:02.123+00:00","event":"connect_allow","session":"9b17b9d7","plane":"proxy","label":"cliente-x","iso_generation":1,"target":"example.com:443","detail":"domínio example.com em allow.domains (example.com)","exit_ip":"203.0.113.5","exit_is_tor":true,"exit_checked_at":"2026-12-26T05:10:02+00:00","seq":12,"prev_hash":"<hash anterior>","hash":"<sha256>"}
```

**Campos de exit IP** (eventos `connect_allow`, `http_request`, `http_error`, `exec_allow`, `egress_check`):

- `exit_ip` / `exit_is_tor`: IP observado e se é saída Tor (`true`) ou VPN do plano L3 (`false`).
- `exit_checked_at`: quando o exit IP foi observado.
- `exit_ip_stale: true`: o check atual falhou e foi reutilizado o último valor conhecido (acompanha `exit_ip_error`).
- `exit_ip_error`: motivo quando não foi possível observar o IP (a conexão não é bloqueada por isso; em `egress_check` o campo `ok` fica `false`).

**Como o exit IP é obtido e o que ele significa**

- **Proxy (Tor):** o broker faz um GET no `EGRESS_CHECK_URL` usando as **mesmas credenciais SOCKS** da sessão
  (mesma chave de isolamento do `IsolateSOCKSAuth`), que o Tor mantém no mesmo circuito do tráfego daquela
  sessão/geração. O resultado fica em cache por `EXIT_IP_TTL_SECONDS` (padrão `60`s); `rotate` gera nova chave de
  isolamento e o próximo tráfego faz novo check. A primeira conexão após criar/rotacionar a sessão (ou após o TTL)
  paga ~0,5–1,5 s a mais por esse check; conexões seguintes no mesmo TTL usam o cache.
  É o IP **observado no check daquele isolamento** — não uma prova criptográfica por pacote: se o Tor trocar o
  circuito no meio do TTL (ex.: `MaxCircuitDirtiness`, padrão 10 min) ou o serviço de check estiver fora, o
  registro pode ficar defasado/ausente (`exit_ip_stale`/`exit_ip_error` indicam isso). Para relatórios, trate
  `exit_ip` + `exit_checked_at` + geração como a identidade de saída da sessão naquele intervalo.
- **L3 (VPN sobre Tor):** o exit IP é consultado com `curl` dentro do netns do gateway (atrás do kill switch),
  em cache por gateway pelo mesmo TTL. `run_tool` inclui `exit_ip` no retorno e no `exec_allow`; comandos rodados
  manualmente com `docker compose exec toolbox-N ...` **não passam pelo broker e não são auditados** — para auditoria
  completa do L3, use `run_tool`/MCP.

**Cadeia de hashes (à prova de alteração)**

- Cada entrada tem `seq` (1, 2, 3…), `prev_hash` (hash da anterior; `"0"*64` na primeira) e `hash`
  (SHA-256 do JSON canônico da entrada sem o campo `hash`). Entradas antigas sem hash são aceitas como prefixo legado.
- `verify` recalcula a cadeia e acusa alteração, remoção/reordenação no meio ou entrada legada após o início da cadeia.
- Limite conhecido: **truncar o final** do arquivo (apagar as últimas linhas) mantém o restante válido — ancore o
  `last_hash`/`last_seq` fora do container (backup, ticket, relatório) para detectar esse caso.
- Como verificar/exportar: botões **Verificar integridade** e **Exportar JSONL** na aba Auditoria; API
  `GET /api/audit/verify` e `GET /api/audit/export`; MCP `verify_audit()` e `get_audit(limit, event, session)`.
  A aba Auditoria ainda filtra por sessão/evento e exibe `seq`, `exit IP` (Tor/VPN) e `exit_checked_at`.

## Analytics, GeoIP, alertas e uptime

- **Analytics (`GET /api/stats?window=1h|6h|24h|7d`)** — `StatsService` agrega o `audit.jsonl` com cache por mtime e devolve:
  KPIs (`allowed`, `http_requests`, `denied`, `errors`, `exit_ips_distinct`, `sessions_created/closed/expired`, `exec_allowed`),
  série temporal em buckets (5 min / 30 min / 1 h / 6 h), `http_status` (2xx–5xx), `top_targets`, `by_plane`, `by_client`,
  `exit_ips` (contagem + geo), `exit_countries`, `exit_coverage` e `geo`. O dashboard desenha os gráficos em SVG, sem dependências.
- **Atribuição de cliente** — o header `X-Egress-Client` é enviado automaticamente por web (`web`), MCP stdio (`mcp-stdio`),
  MCP HTTP (`mcp-http`), proxy SOCKS5 (`socks5`) e proxy HTTP (`http-proxy`); chamadas diretas à API ficam como `admin` e
  tarefas internas como `broker`. O valor é gravado no campo `client` de **todos** os eventos de auditoria;
  `GET /api/audit?client=` e a aba Auditoria filtram por cliente (aceita lista separada por vírgula).
- **GeoIP offline (opcional)** — coloque `GeoLite2-City.mmdb` e/ou `GeoLite2-ASN.mmdb` (MaxMind) ou equivalentes DB-IP Lite
  `.mmdb` em `configs/geoip/` (montado em `/etc/egress/geoip`; instruções em `configs/geoip/README.md`). O broker enriquece os
  exits com bandeira, país, cidade, ASN e organização em `/api/stats`, `/api/audit` (`exit_geo`), `/api/sessions`
  (`last_exit_geo`), `/api/sessions/{id}/check` (`geo`) e no dashboard. **Nenhuma consulta externa é feita**; sem os arquivos,
  `geo.enabled=false` e tudo continua funcionando. Caminhos configuráveis por `GEOIP_CITY_DB`/`GEOIP_ASN_DB` (vazio desativa).
- **Uptime e saúde (`GET /api/health/history?window=15m|1h|6h|24h`)** — o broker amostra a cada `HEALTH_SAMPLE_SECONDS`
  (padrão 30 s; guarda 24 h em memória): Tor (ok + latência TCP em ms), L3 (toolbox/gateway ativo) e política (sem
  `policy_error`). Retorna `samples` e `summary` (`tor_uptime_pct`, `l3_uptime_pct`, `policy_uptime_pct`, `avg_tor_ms`,
  `max_tor_ms`). O histórico é em memória (recomeça com o broker).
- **Alertas operacionais** — canais por `.env`: `ALERT_WEBHOOK_URL` (recebe `POST JSON
  {"source":"egress","event","severity","text","ts"}`) e/ou Telegram (`ALERT_TELEGRAM_BOT_TOKEN` + `ALERT_TELEGRAM_CHAT_ID`,
  mensagem `[egress/severity] event: text`). Disparam em: mudança de escopo (`policy_update`), `policy_error`, transições de
  saúde (`health_tor`/`health_l3` caindo ou voltando), falha no `verify` periódico da auditoria
  (`AUDIT_VERIFY_INTERVAL_SECONDS`, padrão 300 s), pico de erros/negações (`ALERT_ERROR_SPIKE_THRESHOLD` > 0 na janela
  `ALERT_ERROR_SPIKE_WINDOW_SECONDS`, padrão 300 s) e `test` (botão **testar alerta** na Visão geral ou `POST /api/alerts/test`).
  Cooldown por chave: `ALERT_COOLDOWN_SECONDS` (padrão 300 s; `test` ignora). Envios viram eventos `alert_sent`/`alert_failed`/
  `alert_test` na auditoria; `config.alerts` mostra canais/stats sem expor URLs ou tokens. Os avisos saem direto do broker
  para o webhook/Telegram (não pelo Tor) e não incluem alvos/URLs.
- **Playground L3 no drawer** — para sessões `l3`: binário da allowlist (`TOOLBOX_ALLOWED_BINS`), argumentos (inclua o alvo
  autorizado) e timeout → `POST /api/sessions/{id}/exec`; mostra exit code, duração, `exit_ip`, alvos e stdout/stderr. Com
  `planes.l3=false` aparece aviso e o botão fica desabilitado até subir um gateway.

## Auto-rotação, burnlist, Redis e métricas Prometheus

- **Auto-rotação reativa a bloqueio** (`AUTO_ROTATE_ENABLED=true`, `AUTO_ROTATE_THRESHOLD=3`,
  `AUTO_ROTATE_WINDOW_SECONDS=300`, `AUTO_ROTATE_STATUSES=403,429`): cada `http_request` com status na lista conta
  por `(sessão, alvo)`; ao atingir o limite na janela, o egress marca o exit IP como **queimado** para aquele alvo
  (`BURN_TTL_SECONDS=3600`), rotaciona a sessão (proxy: novo circuito/geração; L3: próximo gateway) e grava
  `auto_rotate` (`reason=blocked_status`, `old_exit_ip`, `hits`, `status`, novo gateway/geração). Sem rotação
  possível → `auto_rotate_failed`. A resposta do `http_request` traz `auto_rotated` e o Playground HTTP exibe o aviso.
- **Burnlist proativa** — antes de `http_request`, conexões SOCKS/HTTP do proxy e `run_tool` L3, o broker resolve o
  exit IP; se estiver queimado para o alvo, rotaciona **antes** de usar (`auto_rotate` `reason=burned_exit`; até 3
  tentativas no proxy; no L3 só troca de gateway se houver candidato conhecido não queimado). A burnlist é em memória
  por broker; `config.auto_rotate.burned_exits_active`, o KPI **Auto-rotações** do Analytics e a métrica
  `egress_burned_exits` mostram o estado; cada rotação dispara alerta (`auto_rotate`, com cooldown).
- **Redis opcional para sessões** (`REDIS_URL=redis://redis:6379/0`; serviço `redis` no compose, sem portas
  publicadas): sessões viram chaves `egress:session:<id>` com TTL (`SESSION_TTL_SECONDS`, renovado a cada uso).
  `create/rotate/close/touch/expire_idle` gravam no Redis; `list()`/`get()` sincronizam mudanças de outras réplicas.
  **Reiniciar o broker não perde mais as sessões** com Redis ativo. Se o Redis cair, o broker registra o erro e segue
  em memória. Para uma 2ª réplica, use `docker compose ... run -d --name egress-broker-2 --no-deps -e
  ADMIN_SOCKET=/run/egress/admin2.sock broker` (web/mcp aceitam `ADMIN_SOCKET`). Compartilhamento otimista (última
  escrita vence em corridas) — HA básico/restart, não consenso distribuído. `REDIS_URL=` vazio = só memória.
- **Métricas Prometheus** — porta dedicada `127.0.0.1:${METRICS_PORT:-9109}/metrics` (`METRICS_ENABLED=true|false`)
  e `GET /api/metrics` na API admin: `egress_plane_up{plane}`, `egress_sessions_active`, `egress_gateways_up/total`,
  `egress_tor_latency_ms`, `egress_policy_ok`, `egress_burned_exits`, `egress_audit_chain_ok`,
  `egress_session_store_connected`, contadores `egress_events_total{event}`, `egress_http_responses_total{class}` e
  `egress_auto_rotations_total{reason}`. Em `observability/` há `prometheus.yml` e `grafana-dashboard.json`
  (“egress — visão operacional”, 9 painéis); passo a passo em [`docs/OBSERVABILITY.pt-BR.md`](docs/OBSERVABILITY.pt-BR.md).
- **Egress próprio em VPS** — exemplo completo em `configs/vpn/examples/vps-egress/` (script que sobe WireGuard
  full-tunnel no VPS com NAT e gera o perfil de cliente; importe com `scripts/import_wireguard.py`). O IP de saída é
  seu (separação por engajamento), com o mesmo kill switch/auditoria; para anonimato perante o provedor use OpenVPN
  sobre Tor (IVPN/AirVPN).

## Fase 3 — RBAC, relatório assinado, histórico SQLite, HA e egress estático

Guia operacional detalhado em [`docs/PHASE3.pt-BR.md`](docs/PHASE3.pt-BR.md).

- **RBAC na página web** — papéis por token no `.env`: `WEB_TOKEN` (admin, sempre), `WEB_OPERATOR_TOKEN` (operator) e
  `WEB_VIEWER_TOKEN` (viewer). O login aceita qualquer token habilitado; `GET /api/whoami` devolve papel, capacidades e pool;
  a UI mostra o papel, desabilita ações sem permissão e o proxy da web responde `403` no servidor. O header `X-Egress-Actor`
  leva o papel até o broker, que grava `actor` (`admin`/`operator`/`viewer`/`mcp`/...) em cada evento de auditoria.

  | Papel | Ler (GET) | Sessões, playgrounds, rotate/close | Exportar auditoria/bundle | Editar escopo / testar alertas |
  |---|---|---|---|---|
  | **admin** (`WEB_TOKEN`) | sim | sim | sim | sim |
  | **operator** (`WEB_OPERATOR_TOKEN`) | sim | sim | sim | não |
  | **viewer** (`WEB_VIEWER_TOKEN`) | sim (exceto `audit/export` e `report/bundle`) | não | não | não |

  Para OIDC/SSO, coloque um proxy reverso autenticado na frente da web (não incluído); o broker admin continua confiando
  no Unix socket interno/`X-Egress-Actor` enviado por web/MCP.

- **Relatório de engajamento assinado** — `GET /api/report?window=1h|6h|24h|7d&format=json|md|html|pdf` gera o relatório
  (escopo, estatísticas, top alvos, exits, auto-rotação/burnlist, sessões ativas, bloqueios recentes, cabeçalho da auditoria)
  assinado com **HMAC-SHA256** sobre o SHA-256 do JSON canônico (sem `signature`). Chave: `REPORT_SIGNING_KEY` (recomendado,
  ex.: `openssl rand -hex 32`) ou, se vazio, derivada de `BROKER_TOKEN`; `GET /api/config` expõe `report.key_id` e
  `report.key_source` (nunca a chave). O **bundle** (`GET /api/report/bundle`) é um ZIP com `report.json`, `report.md`,
  `report.html`, `report.pdf` (gerado em Python puro, sem dependências externas), `audit.jsonl` completo e `manifest.json`
  assinado com hashes/tamanhos de cada arquivo. Verificação em qualquer máquina com Python 3:

  ```bash
  export RK=$(grep '^REPORT_SIGNING_KEY=' .env | cut -d= -f2-)   # ou BROKER_TOKEN se a chave não for dedicada
  python3 scripts/verify_report.py --bundle egress-report-AAAA.zip --key "$RK"
  # [OK] bundle ... ✓ files ✓ manifest_signature ✓ report_signature ✓ audit_chain
  python3 scripts/verify_report.py --report report.json --key "$RK" --json
  ```

  A verificação confere hash/tamanho dos arquivos, assinatura do manifesto, assinatura do relatório, cadeia completa do
  `audit.jsonl` e se o cabeçalho da cadeia declarado no relatório/manifesto bate com o arquivo. MCP: `get_report(window)`.

- **Histórico SQLite e rollups** — `src/egress/history.py` mantém `/var/log/egress/history.db` (volume `egress_logs`;
  `HISTORY_DB_PATH`, `HISTORY_RETENTION_DAYS=30`):
  - `health_samples`: cada amostra do health monitor (`tor`, `tor_ms`, `l3`, `gateways`, `policy`), retenção configurável
    (1..365 dias, mínimo 1 dia). `GET /api/health/history?window=15m|1h|6h|24h|7d|30d` lê do SQLite (fallback memória),
    resume ~600 pontos no JSON e informa `source`/`total_samples`. Reiniciar o broker não zera mais o uptime de 7d/30d.
  - `hourly_events`: rollup (hora UTC × evento → contagem) recalculado do `audit.jsonl` no start e a cada 5 min;
    `GET /api/history/events?days=1..365` devolve a série diária (eventos, permitidas, HTTP, negadas, erros, auto-rotações).
    MCP: `get_history(days)`. Se o arquivo for inválido, o broker loga o erro e opera sem histórico (memória).
- **Multi-réplica (HA) + load balancer (perfil `ha`)** — com Redis e sessões compartilhadas:
  - `broker-2` (profile `ha`) usa o mesmo Redis, `audit.jsonl`, `scope.yaml` e SQLite, com `ADMIN_SOCKET=/run/egress/admin-2.sock`
    e métricas internas na `:9110` (não publicada). O `AuditLog` agora usa `flock` entre processos e relê a última linha
    antes de anexar, além de recarregar o `tail` quando o arquivo muda — duas réplicas mantêm a cadeia única sem `seq`
    duplicado. `SessionManager.get()` sincroniza com o Redis a cada acesso (rotação/fechamento feitos em outra réplica valem
    imediatamente).
  - **Web e MCP** usam `src/egress/admin_pool.py`: `ADMIN_SOCKETS=/run/egress/admin.sock,/run/egress/admin-2.sock` ativa
    round-robin com probe periódico de `/api/health` e failover em erro de conexão; `GET /api/pool` (e a pill "réplicas x/y")
    mostra o estado. Sem `ADMIN_SOCKETS`, usa o `ADMIN_SOCKET` único como antes.
  - **SOCKS5/HTTP** ganham `lb` (`src/egress/lb.py`, `egress-lb`), um balanceador TCP que publica `127.0.0.1:${LB_SOCKS_PORT:-1081}`
    e `127.0.0.1:${LB_HTTP_PORT:-8081}`, escolhe réplicas saudáveis por round-robin e faz health-check ativo via `/api/health`
    nos sockets admin (ou connect TCP sem socket). O broker primário continua publicando 1080/8080 direto. Sessões funcionam
    em qualquer réplica (credenciais de isolamento vêm do Redis); fail-closed se todas as réplicas caírem.

  ```bash
  # no .env: ADMIN_SOCKETS=/run/egress/admin.sock,/run/egress/admin-2.sock
  docker compose -f docker-compose.yml -f docker-compose.artex.yml \
    --profile vpn --profile mcp-http --profile ha up -d
  # clientes SOCKS/HTTP apontam para 127.0.0.1:1081 / 127.0.0.1:8081 (LB), ou 1080/8080 (broker primário)
  ```

  Limites: burnlist, cache de exit IP e métricas (`:9109`) são por réplica; o LB balanceia por conexão TCP (o sticky de
  circuito continua garantido pelas credenciais da sessão no Tor/gateway compartilhado). Sem Redis, cada réplica tem
  sessões próprias (não use HA sem Redis). O LB não inspeciona tráfego: escopo/rate limit/auditoria continuam no broker.
- **Plugin de egress via SOCKS5 estático** — `configs/static_egress/proxies.yaml` (gitignored; exemplo em
  `configs/static_egress/proxies.example.yaml`; `STATIC_EGRESS_FILE`) lista proxies `host/port/username/password` ou
  `url: socks5h://...`. Sessões `proxy` podem ser criadas com `upstream="cliente-a"` (web: seletor **Egress**; MCP:
  `session_create(plane="proxy", upstream="cliente-a")`; API: `upstream` no corpo). O broker passa a discar para esse SOCKS5
  em vez do Tor, mantendo allowlist, rate limit, auditoria (`upstream` e `exit_is_tor: false`), burnlist e Playground HTTP;
  `rotate` cicla para o próximo proxy configurado. Com um único proxy, a auto-rotação não queima/rotaciona em loop
  (`auto_rotate_failed`). O proxy estático vê o seu IP — é separação de saída/atribuição, não anonimato contra ele.
  UDP/ICMP/raw continuam exigindo o plano L3. Configuração recarregada quando o mtime muda; o CRUD também pode ser feito
  pela aba **Conexões VPN** do dashboard (sem editar o YAML à mão).

## Fase 4A — engajamentos, governança MCP, Ed25519, checkpoints e Redis compartilhado

- **Engajamentos** (aba **Engajamentos**, admin): cada engajamento tem nome, cliente, descrição, janela
  `starts_at`/`ends_at` e escopo allowlist próprio (`policy/engagements.json`, chmod 600, fora do git). Ao
  **ativar**, o broker salva o escopo atual em backup e aplica o escopo do engajamento; ao **desativar**,
  restaura o escopo anterior (ou aplica nega tudo se escolhido); quando a janela expira, o health monitor
  aplica escopo vazio automaticamente (**fail-closed**) e registra `engagement_expire` — o backup continua
  disponível para restauração (`POST /api/engagements/restore`). Sessões criadas durante o engajamento ativo
  recebem `engagement_id`, e o relatório inclui o bloco `engagement`. API admin:
  `GET/POST /api/engagements`, `PUT/DELETE /api/engagements/{id}`, `POST /api/engagements/{id}/activate`,
  `POST /api/engagements/deactivate` (`{"restore_previous": true|false}`), `POST /api/engagements/restore`.
- **Governança MCP** (aba **Integrações**): tokens por agente com nome, `allowed_tools` e `approval_tools`
  (`GET/POST /api/mcp/agents`, `PUT/DELETE /api/mcp/agents/{id}`, `POST /api/mcp/agents/{id}/rotate`). O token
  `egress_mcp_…` é exibido uma única vez; em `/run/egress/mcp_agents.json` (600) fica só o SHA-256. O servidor
  MCP HTTP autentica tanto o `MCP_AUTH_TOKEN` legado (acesso total) quanto os tokens de agentes; chamadas a
  ferramentas em `approval_tools` criam um pedido em `/api/approvals` e aguardam decisão humana (admin/operator)
  no dashboard ou `POST /api/approvals/{id}/decide`. Recursos MCP `egress://scope` e `egress://status`, prompt
  `playbook_sessao_autorizada` e tools read-only extras: `get_stats`, `get_integrations_status`,
  `get_audit_checkpoints`, `list_egress_options` (17 ferramentas no total).
- **Assinatura Ed25519**: além do HMAC-SHA256 existente, relatórios e manifestos de bundle (e checkpoints)
  carregam assinatura **Ed25519** derivada da mesma chave (`cryptography`). A chave pública aparece em
  `GET /api/config → report.ed25519_public_key` e permite verificação assimétrica fora de banda:
  `python3 scripts/verify_report.py --report report.json --public-key <b64>` (ou
  `--bundle ... --key <material> --public-key <b64>`). `verify_bundle` continua compatível com o fluxo por chave.
- **Checkpoints externos da auditoria** (aba **Auditoria**): a cada `AUDIT_CHECKPOINT_INTERVAL_SECONDS` (padrão
  300 s) o broker grava um checkpoint assinado do cabeçalho da cadeia em `/var/log/egress/audit_checkpoints.jsonl`
  (600) e, se `AUDIT_CHECKPOINT_URL` estiver definido, envia por POST (`egress-audit-checkpoint/v1`). Endpoints:
  `GET /api/audit/checkpoints`, `POST /api/audit/checkpoints`, `GET /api/audit/checkpoints/verify`. Guardar o
  cabeçalho fora do container detecta truncamento do fim do `audit.jsonl`.
- **Proxies estáticos com health-check + HTTP CONNECT + slots extras**: o campo `type` aceita `socks5`
  (padrão) ou `http` (HTTP CONNECT com Basic auth opcional) no YAML/dashboard; o health-check periódico
  (`STATIC_HEALTH_INTERVAL_SECONDS`, botão *Health-check agora*, `POST /api/static-egress/health`) mede IP/latência
  via `EGRESS_CHECK_URL`, marca `ok: false` e remove o proxy da rotação (novas sessões que o usem são rejeitadas).
  Serviços `gw-3`/`gw-4` + `toolbox-3/4` no perfil compose `gw-extra`; use `GATEWAY_SLOTS=1,2,3,4` para gerenciá-los.
- **Rate limit e burnlist compartilhados no Redis**: com `REDIS_URL`, o token bucket (script Lua atômico com TTL)
  e a burnlist (`ZSET` com expiração) valem para todas as réplicas do broker (perfil `ha`); se o Redis cair, o
  broker degrada para o bucket/burnlist local em memória. As chaves são `egress:ratelimit:*` e `egress:burnlist`.
- **Novas variáveis**: `ENGAGEMENTS_FILE`, `MCP_AGENTS_FILE`, `APPROVAL_TTL_SECONDS`, `MCP_APPROVAL_WAIT_SECONDS`,
  `STATIC_HEALTH_INTERVAL_SECONDS`, `AUDIT_CHECKPOINT_URL`, `AUDIT_CHECKPOINT_INTERVAL_SECONDS`,
  `AUDIT_CHECKPOINT_FILE`, `REPORT_ED25519_PUBLIC_KEY` (só CLI). Detalhes em `docs/PHASE4A.pt-BR.md`.

## Conexões VPN e proxies pelo dashboard

Guia completo em [`docs/CONNECTIONS.pt-BR.md`](docs/CONNECTIONS.pt-BR.md). A aba **Conexões VPN** permite ao **admin** configurar as
opções de saída sem abrir terminal nem editar YAML/configs:

- **Tor (fixo):** sempre disponível no plano proxy; não precisa de configuração. Basta escolher Tor no campo *Egress* da sessão.
- **Perfis VPN (WireGuard direto e OpenVPN TCP sobre Tor):** o admin cola o conteúdo ou carrega o arquivo `.conf`/`.ovpn` do
  próprio provedor, dá um nome, define país/cidade/rótulo opcionais e salva na biblioteca (`configs/vpn/active/profiles.json`,
  600). Na lista de perfis, um clique em **aplicar em gw-1/gw-2** grava os arquivos ativos (`gw-N.wg.conf` ou
  `gw-N.ovpn`+`gw-N.auth` + `gw-N.geo.yaml`) e o **supervisor do gateway** (`egress-gateway`, `gateway/supervisor.py`)
  detecta a mudança, para o worker, aplica o kill switch fail-closed e sobe o novo túnel em poucos segundos — sem Docker
  socket e sem reiniciar container. Remover o perfil coloca o gateway em **lockdown** (`nftables drop`) até aplicar outro.
  Chaves/senhas/config nunca são devolvidas pela API depois de salvas; a validação é a mesma dos scripts de CLI
  (WireGuard full-tunnel; OpenVPN normalizado para TCP 443, sem scripts/plugins). A CLI (`import_wireguard.py`/`import_ovpn.py`)
  continua funcionando e o supervisor também recarrega mudanças feitas direto nos arquivos.
- **Proxies SOCKS5 estáticos:** CRUD completo (nome, host/IP, porta, usuário/senha opcionais, país/cidade/rótulo) gravando
  `configs/static_egress/proxies.yaml` (600, gitignored) na hora; o proxy aparece no seletor *Egress* das sessões proxy e
  aceita filtros de localização. Edição com senha em branco mantém a atual; senhas nunca aparecem na listagem/API.
- **RBAC:** mutações em `vpn/*` e `static-egress/*` são exclusivas de `admin` (`manage_connections`); `operator`/`viewer`
  só leem status/metadados e a UI desabilita campos/botões (backend responde `403`).
- **API:** `GET/POST /api/vpn/profiles`, `PUT/DELETE /api/vpn/profiles/{id}`, `PUT/DELETE /api/vpn/gateways/{gw}/profile`,
  `GET /api/static-egress`, `PUT/DELETE /api/static-egress/proxies/{nome}`; auditoria registra
  `vpn_profile_create/update/delete/apply/detach` e `static_egress_update/delete` (sem segredos).
- **Requisitos de montagem:** o compose monta `configs/vpn/active` e `configs/static_egress` como **rw** nos brokers
  (gateways continuam com `:ro`). Em Linux, `chown -R 10001:10001 configs/vpn/active configs/static_egress` se o broker não
  conseguir gravar; em Docker Desktop funciona como `policy/`.

## Escolha de saída por localização e formulário de escopo

Guia detalhado em [`docs/EXIT_SELECTION.pt-BR.md`](docs/EXIT_SELECTION.pt-BR.md). A escolha vale para sessões novas e fica gravada na
sessão, no Redis, na auditoria (`exit_pref`, ex.: `countries:DE,FR`, `region:EU`, `city:sao paulo@BR`) e no relatório.

- **Modos na criação da sessão (`exit_pref`)**:
  - **Tudo (qualquer saída)** — padrão, igual ao comportamento anterior.
  - **Países — um ou vários** — marque quantos quiser (ex.: Alemanha + França + Países Baixos); o exit precisa estar em
    qualquer um deles. Códigos ISO 3166-1 alpha-2 (`DE`, `FR`, `NL`, `BR`, ...).
  - **Continente (região)** — África, Antártida, Ásia, Europa, América do Norte, Oceania ou América do Sul.
  - **Cidade** — nome comparado sem acentos/maiúsculas (`Sao Paulo` = `São Paulo`), com país opcional para desambiguar.
- **Como cada plano cumpre a escolha**:
  - **Proxy Tor** (`plane="proxy"` sem `upstream`): o exit IP é verificado com o **GeoIP offline** (`configs/geoip/`); se não
    corresponder, o broker **rotaciona o circuito** e tenta de novo até `EXIT_PREF_MAX_ATTEMPTS` (padrão 10). Se não achar,
    o tráfego é **bloqueado** (fail-closed: `503` no `http_request`, `connect_error`/`http_error` na auditoria; o `check`
    retorna `ok:false` com o IP observado e o motivo). País/continente e países com muitos exits (EUA, Alemanha, Holanda,
    França...) costumam casar em poucas tentativas; **cidade no Tor é melhor esforço** (pode falhar após as tentativas).
    Exige GeoIP ativo — sem os `.mmdb`, a criação com preferência no Tor retorna `400` explicando.
  - **L3 (gateways)** (`plane="l3"`): cada gateway pode ter metadados em `configs/vpn/active/gw-N.geo.yaml`
    (`country`, `city`, `region` opcional, `label`). A criação escolhe um gateway compatível (ou o `gateway` informado, se
    compatível) e a rotação cicla **somente** dentro dos gateways compatíveis. Sem gateway compatível → `400` listando os
    disponíveis. Os gateways atuais (`gw-1`/`gw-2`, Mullvad) estão marcados como **BR · São Paulo**; para adicionar outras
    cidades/países, importe novos perfis e crie o `gw-N.geo.yaml` correspondente (modelo em
    `configs/vpn/examples/gateway-geo.example.yaml`).
  - **Egress SOCKS5 estático** (`upstream="nome"`): o proxy em `configs/static_egress/proxies.yaml` aceita `country`, `city`,
    `region`/`continent` e `label`; com `exit_pref`, o proxy escolhido precisa bater com os metadados (senão `400`) e a
    rotação cicla só entre os proxies compatíveis. Sem `exit_pref`, o comportamento anterior continua (rotação por todos).
- **API/MCP**:

  ```bash
  # API (web/admin)
  curl -sS -X POST -H "X-Admin-Token: $WEB_TOKEN" -H 'Content-Type: application/json' \
    -d '{"plane":"l3","label":"sp","exit_pref":{"mode":"city","city":"São Paulo","country":"BR"}}' \
    http://127.0.0.1:8088/api/sessions
  # países múltiplos no Tor:
  #   {"plane":"proxy","exit_pref":{"mode":"countries","countries":["DE","FR","NL"]}}
  # continente: {"plane":"proxy","exit_pref":{"mode":"region","region":"EU"}}
  ```

  No MCP: `session_create(plane="proxy", exit_pref={"mode":"countries","countries":["DE","NL"]})`.
  `GET /api/geo/options` devolve o catálogo de 249 países/7 continentes usado pelos seletores (offline, sem rede).
- **Limites honestos**: o Tor não permite fixar cidade/fingerprint de exit por conexão — por isso a preferência no Tor é
  verificada por GeoIP + rotação (funciona bem para país/continente/múltiplos países e é melhor esforço para cidade).
  O GeoIP de cidade é aproximado (pode variar entre bases). No L3/estático a garantia é pelos metadados cadastrados, não
  por DNS reverso. Egress estático continua vendo seu IP real. `exit_pref` não altera escopo/rate limit/auditoria.

**Formulário de escopo (sem editar YAML à mão)** — a aba **Escopo** agora tem campos guiados:

- **Domínios permitidos**: digite `example.com` (apex exato) ou `*.example.com` (subdomínios) e clique em **Adicionar domínio**;
  os itens viram chips removíveis. O help explica a diferença entre apex e wildcard e que não se deve usar `http://`, caminho ou porta.
- **CIDRs / IPs permitidos**: faixas públicas globais (`93.184.216.0/24`, `1.1.1.1/32`) em chips; faixas privadas/reservadas
  são rejeitadas pelo servidor com mensagem de erro exibida no formulário.
- **Requisições por segundo por alvo** e **Rajada (burst)**: campos numéricos com explicação (limite por sessão/alvo e
  capacidade do token bucket). O formulário monta o YAML (`version: 1`, `default: deny`, `allow.domains/cidrs`, `rate_limit`)
  e envia para `PUT /api/policy`; o **Modo avançado** (colapsado) continua disponível para ver/editar o `policy/scope.yaml` bruto.
- Se você digitar algo nos campos de domínio/CIDR e clicar direto em **Salvar e aplicar**, o item pendente é incluído automaticamente.
  O formulário e os botões de edição ficam desabilitados para `operator`/`viewer` (RBAC); o testador de escopo continua disponível.

## Plano L3 — WireGuard direto ou OpenVPN sobre Tor

O plano L3 cobre o que o Tor não carrega (UDP, ICMP, raw scans) e evita bloqueio de exit nodes Tor. O gateway
escolhe o modo automaticamente (`GATEWAY_MODE=auto`, padrão): se existir `configs/vpn/active/gw-N.wg.conf` usa
**WireGuard direto**; se existir `gw-N.ovpn` usa **OpenVPN TCP 443 sobre Tor**. `GATEWAY_MODE=wireguard|openvpn`
força um modo.

| Modo | Provedores | O que o alvo vê | O que o provedor vê | Quando usar |
|---|---|---|---|---|
| **WireGuard direto** (`.wg.conf`) | Mullvad (único protocolo desde 15/01/2026) e outros com WireGuard | IP do servidor VPN | **seu IP real** (sem salto Tor) | você já tem Mullvad; quer todos os protocolos com baixa latência e kill switch |
| **OpenVPN sobre Tor** (`.ovpn`) | IVPN, AirVPN (ainda oferecem OpenVPN TCP 443) | IP do servidor VPN | um exit Tor (não vê seu IP) | precisa esconder o IP também do provedor VPN |

> **Mullvad × OpenVPN:** a Mullvad descontinuou o OpenVPN em 15/01/2026
> (<https://mullvad.net/en/blog/removing-openvpn-15th-january-2026>); hoje só há perfis WireGuard. Por isso o
> exemplo da Mullvad usa `import_wireguard.py`; o `import_ovpn.py` continua para IVPN/AirVPN.

### Modo WireGuard direto (Mullvad)

```bash
# 1) no painel Mullvad, baixe "WireGuard configuration file" (zip com br-sao-wg-201.conf, etc.) e importe:
python3 scripts/import_wireguard.py --name gw-1 \
  --input ~/Downloads/mullvad_wireguard_macos_br_sao/br-sao-wg-201.conf
# (opcional) segundo servidor para rotação L3 (rotate alterna gw-1 ↔ gw-2):
python3 scripts/import_wireguard.py --name gw-2 \
  --input ~/Downloads/mullvad_wireguard_macos_br_sao/br-sao-wg-202.conf

# 2) suba os gateways (mantendo a rede do ARTEX, se estiver usando):
docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http up -d gw-1 toolbox-1 gw-2 toolbox-2

# 3) valide (IsTor:false + IP de saída do servidor VPN):
docker compose exec toolbox-1 curl -sS https://check.torproject.org/api/ip
docker compose exec toolbox-1 nmap -sS -Pn -p 80,443 example.com
docker compose exec toolbox-1 ping -c 2 1.1.1.1
```

O gateway WireGuard (`egress.gateway.wireguard`) instala o kill switch nftables (`policy drop`; só loopback,
UDP ao Endpoint do provedor e `wg0`), sobe `wg0` sem `wg-quick`/PostUp (`ip link` + `wg setconf` + policy routing
com `fwmark 51820`), usa o DNS do perfil (ex.: `10.64.0.1`) no gateway e no toolbox, e supervisiona o handshake
(`PersistentKeepalive 25s`; sem handshake por 180 s → recria o túnel com backoff, kill switch permanece ativo).
O `import_wireguard.py` valida full-tunnel (`AllowedIPs` com `0.0.0.0/0`), chaves, endereço IPv4 e endpoint, remove
`PostUp/PreUp/PostDown/SaveConfig`/chaves desconhecidas e grava `gw-N.wg.conf` com `chmod 600`.
O `rotate` de uma sessão L3 alterna `gw-1 ↔ gw-2` (servidores diferentes = exit IPs diferentes). O gateway grava
`/run/egress/gateway-<nome>.json` (modo, endpoint, up) — o broker usa isso em `health`, no card “Plano L3” e na aba
**Gateways L3**; se o túnel cair, `run_tool`/playground retornam “túnel fora do ar” e o kill switch continua ativo.

**Privacidade:** no WireGuard direto a Mullvad vê o seu IP real (é uma VPN comum, com kill switch e auditoria do
egress). Se o requisito for esconder o IP também do provedor, use o modo OpenVPN sobre Tor.

### Modo OpenVPN sobre Tor (IVPN, AirVPN)

```bash
# baixe um perfil OpenVPN TCP 443 no painel do provedor e importe (normaliza proto/porta e remove up/down/plugin)
python3 scripts/import_ovpn.py --provider ivpn --name gw-1 \
  --input ~/Downloads/ivpn_xx_tcp443.ovpn --username SEU_USUARIO --password SUA_SENHA

docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http up -d gw-1 toolbox-1
docker compose exec toolbox-1 curl -sS https://check.torproject.org/api/ip
```

Exemplos: [`configs/vpn/examples/ivpn/README.md`](configs/vpn/examples/ivpn/README.md) e
[`configs/vpn/examples/mullvad/README.md`](configs/vpn/examples/mullvad/README.md). Perfis e credenciais em
`configs/vpn/active/` (`gw-N.wg.conf`, `gw-N.ovpn`, `gw-N.auth`) são `chmod 600` e ignorados pelo git. Se o OpenVPN
não resolver o `remote` dentro do gateway, reimporte com `--host <IP_DO_SERVIDOR>`.

## Servidor MCP

O MCP é uma camada fina sobre a API admin do broker (Unix socket). Funciona em **stdio** ou **HTTP**.

**stdio** (Claude Desktop, OpenCode, etc.) — `docker-compose.yml` absoluto:

```json
{
  "mcpServers": {
    "egress": {
      "command": "docker",
      "args": ["compose", "-f", "/caminho/absoluto/para/egress/docker-compose.yml",
               "run", "--rm", "-i", "--no-deps", "mcp"]
    }
  }
}
```

**HTTP (Streamable HTTP):** use o serviço `mcp-http` (profile `mcp-http`):

```bash
# se MCP_AUTH_TOKEN estiver definido no .env, exige Authorization: Bearer <token>
docker compose --profile mcp-http up -d mcp-http
# endpoint local: http://127.0.0.1:8765/mcp
```

Para ARTEX/outros containers na mesma rede Docker, veja [Conectar no ARTEX](#conectar-no-artex)
(override `docker-compose.artex.yml` + alias `egress-mcp`). Nunca publique a porta 8765 fora de
`127.0.0.1`/rede interna confiável: sem `MCP_AUTH_TOKEN` o MCP HTTP não tem autenticação.

| Ferramenta | O que faz |
|---|---|
| `session_create(plane="proxy"\|"l3", label, gateway, upstream, exit_pref)` | cria sessão; retorna `id`, `plane`, `gateway`, `upstream`, `exit_pref`, geração. `upstream` escolhe um SOCKS5 estático; `exit_pref` escolhe localização da saída (países/continente/cidade) |
| `session_list()` / `session_close(id)` | lista / encerra sessões |
| `session_rotate(id)` | proxy: novo circuito Tor (ou próximo proxy estático, se `upstream`); l3: próximo gateway do pool |
| `check_egress(id)` | consulta forçada do IP de saída via `EGRESS_CHECK_URL` (`ip`, `is_tor`, `ok`); audita `egress_check` com o exit IP |
| `http_request(id, url, method, headers, body, timeout)` | HTTP(S) por sessão **proxy** (escopo + rate limit + auditoria; retorno inclui `exit_ip`/`exit_is_tor`; body até 256 KiB) |
| `run_tool(id, argv, timeout)` | executa ferramenta allowlist no netns da sessão **l3** (sem shell; alvos em `argv` validados contra o escopo; retorno inclui `exit_ip`/`exit_is_tor`; saída até 1 MiB) |
| `get_audit(limit, event, session)` | entradas recentes da auditoria (`seq`, `prev_hash`, `hash`, `exit_ip`, `exit_checked_at`); filtros opcionais por evento/sessão |
| `verify_audit()` | verifica a integridade da cadeia de hashes da auditoria (aponta a primeira divergência) |
| `get_report(window)` | gera o relatório de engajamento assinado (HMAC-SHA256) da janela `1h`/`6h`/`24h`/`7d` (JSON) |
| `get_history(days)` | série diária de eventos dos rollups no SQLite (`1..365` dias) |
| `get_policy()`, `get_status()` | escopo atual; saúde/config/pool de réplicas |
| `get_stats(window)`, `get_integrations_status()` | estatísticas agregadas da janela; diagnóstico das integrações e governança |
| `get_audit_checkpoints(limit)`, `list_egress_options()` | checkpoints assinados da auditoria; catálogo de países/continentes para `exit_pref` |

**Governança MCP (Fase 4A):** crie agentes na aba **Integrações** (ou `POST /api/mcp/agents`) com
`allowed_tools` e `approval_tools`. O token do agente (`egress_mcp_…`) é exibido uma única vez; o MCP HTTP o aceita
como `Authorization: Bearer <token>` ao lado do `MCP_AUTH_TOKEN` legado. Ferramentas em `approval_tools` aguardam
aprovação humana no dashboard/API (`/api/approvals`) antes de executar. Recursos: `egress://scope`, `egress://status`;
prompt: `playbook_sessao_autorizada`.

Binários permitidos no toolbox (configurável em `TOOLBOX_ALLOWED_BINS`):
`nmap, curl, ping, dig, host, nslookup, nc, openssl, whois, traceroute, jq`.
O agente valida o `argv[0]` contra a allowlist, executa sem shell, com timeout (kill do process group)
e sincroniza `/etc/resolv.conf` com o DNS empurrado pela VPN.

### Conectar no ARTEX

O [ARTEX](https://www.artex.sh) chama servidores MCP externos via **Streamable HTTP/SSE** a partir dos
workers dele — por isso o caminho é o serviço `mcp-http` (com Bearer token). Validado contra o container
`artex-global-artex-1` (rede `artex-global_default`):

1. **Subida com o override do ARTEX** — conecta `mcp-http` e `broker` à rede do ARTEX com os aliases
   `egress-mcp` e `egress-broker`, e sobe o MCP HTTP:

   ```bash
   # descubra a rede do ARTEX (se for outra, defina ARTEX_NETWORK=... no .env):
   docker inspect artex-global-artex-1 --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}'

   # MCP_AUTH_TOKEN no .env é o token Bearer exigido pelo MCP HTTP (recomendado; se vazio, fica sem auth)
   docker compose -f docker-compose.yml -f docker-compose.artex.yml \
     --profile mcp-http up -d --build
   ```

   Na rede do ARTEX ficam disponíveis:
   - `http://egress-mcp:8765/mcp` — endpoint MCP (Streamable HTTP);
   - `egress-broker:1080` (SOCKS5) e `egress-broker:8080` (HTTP) — proxy para os workers usarem
     `curl`/`nmap`/proxychains direto do shell, com usuário `<SESSION_ID>` e senha `BROKER_TOKEN`.

   > Sempre que recriar os containers, use os dois arquivos (`-f docker-compose.yml -f docker-compose.artex.yml`);
   > sem o override, `mcp-http` e `broker` voltam a ficar só nas redes internas do egress e o ARTEX perde o acesso.

2. **No ARTEX:** abra <http://127.0.0.1:8787> → **System → MCP** → adicionar servidor:

   | Campo | Valor |
   |---|---|
   | Name | `egress` |
   | Transport | `http` (Streamable HTTP — não é `sse`) |
   | URL | `http://egress-mcp:8765/mcp` |
   | Environment / Headers | `Authorization=Bearer <valor de MCP_AUTH_TOKEN do .env>` (uma linha `CHAVE=VALOR`; no modo remoto esse campo do ARTEX vira headers HTTP) |
   | Timeout (s) | `300` (ou mais p/ `run_tool` demorado) |
   | Enabled | ligado |

   Salve e clique em refresh/discover tools: devem aparecer as **13 ferramentas** (`session_create`,
   `session_list`, `session_rotate`, `session_close`, `check_egress`, `http_request`, `run_tool`,
   `get_policy`, `get_audit`, `verify_audit`, `get_report`, `get_history`, `get_status`). Se o ARTEX receber 401, confirme que o
   `mcp-http` foi (re)criado depois de definir `MCP_AUTH_TOKEN` no `.env` e que o header está como
   `Authorization=Bearer ...`.

3. **Usando nos workers do ARTEX:**
   - Adicione o alvo autorizado em **Escopo** na web do egress (o ARTEX não altera o escopo).
   - Peça ao agente/worker: “crie uma sessão `proxy` pelo MCP `egress`, faça `check_egress` e use
     `http_request` para HTTP; para scan TCP use o SOCKS `egress-broker:1080` com o id da sessão e
     `BROKER_TOKEN`”.
   - Para UDP/ICMP/SYN/raw, configure o plano L3 (`gw-1`/`gw-2` — WireGuard direto da Mullvad ou OpenVPN via Tor, seção acima) e use `run_tool`.
   - A auditoria do egress registra tudo (com exit IP) mesmo quando a chamada vem do ARTEX.

**ARTEX rodando fora do Docker (binário no host):** não precisa do override; suba
`docker compose --profile mcp-http up -d mcp-http` e use `URL = http://127.0.0.1:8765/mcp` (mesmo header
`Authorization=Bearer ...`). Para o proxy via shell: `127.0.0.1:1080` / `127.0.0.1:${HTTP_PORT}` (ex.: `18080`).

**Outros clientes MCP remotos:** usam `http://<host>:8765/mcp` com `Authorization: Bearer <MCP_AUTH_TOKEN>`;
clientes stdio usam o serviço `mcp` (comando da seção acima).

## Cliente SOCKS5 / HTTP / Burp / proxychains / nmap

```bash
# ffuf via SOCKS5 (plano proxy)
ffuf -x "socks5://$SID:$BROKER_TOKEN@127.0.0.1:1080" -u https://alvo/FUZZ -w wordlist.txt -t 10

# proxychains-ng (/etc/proxychains.conf)
strict_chain
proxy_dns
[ProxyList]
socks5 127.0.0.1 1080 <SESSION_ID> <BROKER_TOKEN>
# proxy_dns resolve pelo Tor; nmap precisa ser connect scan:
proxychains4 -f proxychains.conf nmap -sT -Pn -n -p 443,80 <alvo>
# SYN/UDP/ICMP/OS detection NÃO passam por proxy — use o plano L3 (toolbox/gw)
```

- **Burp Suite:** Settings → Network → Connections → SOCKS proxy `127.0.0.1:1080` com usuário `<SESSION_ID>`
  e senha `<BROKER_TOKEN>` (ou Upstream proxy HTTP `127.0.0.1:8080`).
- O proxy HTTP aceita `CONNECT host:port` (HTTPS) e requisições absolutas `http://` (sem keep-alive).
- `UDP ASSOCIATE` e `BIND` no SOCKS5 do plano proxy retornam "command not supported" (por design).

## Segurança e limites

**Controles implementados**

- Allowlist pública obrigatória (`default: deny`), bloqueio embutido de faixas não globais e nomes locais,
  validação de CIDRs (apenas faixas públicas globais; `subnet_of` da allowlist para alvos CIDR).
- Rate limit token bucket por `(sessão, alvo)` com valores definidos no escopo.
- Auditoria JSONL append-only com cadeia SHA-256 (volume `egress_logs`): criações/rotações/fechamentos,
  conexões permitidas/negadas, rate limit, requisições HTTP, execuções, checks de saída, updates de política.
  Eventos de tráfego carregam o exit IP observado (`exit_ip`, `exit_checked_at`); `verify` detecta alteração/remoção
  no meio da cadeia. Detalhes e limites em [Auditoria e exit IP registrado](#auditoria-e-exit-ip-registrado).
- Fail-closed: broker só conecta via `tor-core`; gateway só sai por `tun0`/Tor (nftables); gateways e
  toolboxes ficam apenas na rede interna; portas publicadas apenas em `127.0.0.1`.
- Containers não-root/read-only com `cap_drop: ALL` onde possível; gateway (root no container) precisa de
  `NET_ADMIN` (nft/tun) e o toolbox de `NET_RAW` (raw sockets dentro do netns do gateway) + `DAC_OVERRIDE`
  (escrever o socket no volume compartilhado e `/etc/resolv.conf`); sem Docker socket montado.
- Verificação TLS habilitada (proxies não podem fazer MITM); `Proxy-Authorization` não é repassado.
- Segredos: `BROKER_TOKEN`, `WEB_TOKEN`, `WEB_OPERATOR_TOKEN`, `WEB_VIEWER_TOKEN`, `REPORT_SIGNING_KEY`, `TOR_CONTROL_PASSWORD`, `MCP_AUTH_TOKEN` e `configs/static_egress/proxies.yaml` via `.env`/arquivos gitignored; perfis VPN fora do git.
- RBAC da web (Fase 3): papéis admin/operator/viewer aplicados no proxy web + UI; o header `X-Egress-Actor` é confiado pelo broker admin (Unix socket) e gravado como `actor` na auditoria. Quem acessa o socket admin diretamente (containers no volume `egress_run`/host) tem poder de admin — proteja o volume e o host.
- Relatório assinado: HMAC-SHA256 com `REPORT_SIGNING_KEY` (ou derivada de `BROKER_TOKEN`). Quem tem a chave consegue assinar e verificar — compartilhe a chave simétrica apenas com quem deve verificar e ancore o `last_hash`/manifesto fora do container; truncar o fim do `audit.jsonl` continua indetectável pelo `verify` isolado.
- MCP HTTP (`mcp-http`): exige `Authorization: Bearer <MCP_AUTH_TOKEN>` quando o token está definido; publique apenas em `127.0.0.1` ou em rede Docker interna/confiável (ex.: rede do ARTEX).

**Limites honestos**

- Tor **só carrega TCP**. Para UDP/ICMP/raw é obrigatório o plano L3, que tem dois modos: **WireGuard direto**
  (ex.: Mullvad — o alvo vê o IP da VPN, mas a VPN vê seu IP real; não há salto Tor) e **OpenVPN sobre Tor**
  (IVPN/AirVPN — o alvo vê o IP da VPN e a VPN vê um exit Tor). Nenhum dos dois é o mesmo modelo de anonimato do
  Tor puro; escolha conforme o requisito de privacidade.
- VPN-sobre-Tor (TCP dentro de TCP) tem latência maior e throughput menor; adequado a pentest direcionado,
  não a varreduras massivas.
- Anonimato de rede não cobre fingerprint de aplicação, SNI, timing, cookies ou contas autenticadas.
- Exit nodes Tor são públicos e muitos alvos os bloqueiam; use o plano L3 ou sessões novas quando fizer sentido.
- `extract_targets` para `run_tool` é heurístico: flags conhecidas que consomem arquivo/valor são ignoradas
  (ex.: `-oN relatorio.txt`), mas nomes de arquivo com ponto em posição de alvo podem ser negados — prefira
  caminhos absolutos (`/tmp/saida.txt`) ou `--flag=/tmp/saida.txt`.
- Sessões: com Redis (`REDIS_URL`, padrão) persistem entre restarts e são compartilhadas entre réplicas; sem Redis
  (`REDIS_URL=` vazio) ficam apenas em memória e se perdem no restart. O Redis do compose não persiste em disco
  (`--save ""`): se o Redis reiniciar, as sessões expiram. Sessões inativas expiram automaticamente após
  `SESSION_TTL_SECONDS` (padrão 7200 s; `0` desativa), checadas a cada 60 s pelo reaper do broker, com registro
  `session_expire` na auditoria.
- HA (perfil `ha`): sessões via Redis (sincronização otimista; última escrita vence), auditoria com `flock` entre
  processos, mas burnlist e cache de exit IP são por réplica; o LB balanceia conexões TCP sem inspecionar tráfego.
  Métricas na `:9109` são do broker primário (a réplica 2 usa `:9110` interno).
- Egress via SOCKS5 estático: o proxy configurado (seu/cliente) vê o seu IP real — use apenas proxies confiáveis e
  autorizados; não é anonimato contra o proxy. Configure por sessão (`upstream`); o padrão continua Tor.
- Histórico SQLite (`history.db` no volume `egress_logs`): amostras de saúde e rollups agregados (sem URLs completas de
  alvos além do que já está na auditoria). Retenção padrão 30 dias (`HISTORY_RETENTION_DAYS`).
- Auditoria: o exit IP é **observado** por check no mesmo isolamento/gateway com cache TTL (pode ficar `stale` ou ausente
  se o check falhar); o `verify` sozinho não detecta truncamento do fim do `audit.jsonl` — use os **checkpoints externos**
  (`AUDIT_CHECKPOINT_URL` + aba Auditoria) para ancorar `last_seq`/`last_hash` fora do container;
  `docker compose exec toolbox-N` direto não é auditado — use `run_tool`/MCP para L3 auditado.
- Portas de escuta/reverse shell não entram por túnel de saída (port forwarding raramente existe nesses provedores).
- Docker Desktop no macOS roda em VM Linux: `/dev/net/tun` e `nftables` funcionam nos containers, mas
  `nmap` deve rodar **dentro** do toolbox (não no host macOS).

## Solução de problemas

| Sintoma | Causa provável / solução |
|---|---|
| `check` do proxy retorna `IsTor: true` mas sites negam | exit Tor bloqueado pelo alvo; rotacione (`rotate`) ou use L3 |
| `docker compose up` reclama de `BROKER_TOKEN`/`WEB_TOKEN` | copie `.env.example` para `.env` e ajuste os segredos |
| `Bind for 0.0.0.0:8080 failed: port is already allocated` | outra aplicação usa 1080/8080/8088 no host (ex.: `kali-mcp-server` usa 8080) → ajuste `SOCKS_PORT`, `HTTP_PORT` (ex.: `18080`), `WEB_PORT` no `.env` e rode `docker compose up -d` de novo; a web passa a exibir as portas novas |
| `toolbox` reiniciando com `PermissionError` em `/run/egress` | garanta `cap_add: [NET_RAW, DAC_OVERRIDE]` no toolbox (já incluso no compose) |
| `gw-1` reiniciando com "sem perfil" | gere `configs/vpn/active/gw-1.wg.conf` (`scripts/import_wireguard.py` — WireGuard direto, ex.: Mullvad) ou `gw-1.ovpn` + `gw-1.auth` (`scripts/import_ovpn.py` — OpenVPN via Tor) |
| WireGuard não sobe (`ip link add ... wireguard` falhou) | kernel do host sem WireGuard — em Linux rode `modprobe wireguard` no host; Docker Desktop (macOS/Windows) já suporta |
| WireGuard sem handshake (`transfer: 0 B received`) | confirme que o `gw` está nas redes `egress` e `edge` (compose padrão), que o Endpoint UDP não é bloqueado pela rede local e veja `docker compose logs gw-1` |
| OpenVPN sobre Tor não conecta (`docker compose logs gw-1`) | provedor sem OpenVPN (ex.: Mullvad removeu em 15/01/2026 → use `import_wireguard.py`); `remote` não resolveu → reimporte com `--host <IP do servidor>`; perfil precisa ser TCP 443 |
| `toolbox-1` não aparece / `agent_ready: false` | suba com `--profile vpn` (`docker compose --profile vpn up -d gw-1 toolbox-1`, ou com `-f docker-compose.artex.yml --profile mcp-http` se usar ARTEX) |
| `run_tool` nega com "alvo fora do escopo" | adicione o domínio/CIDR público em Escopo; lembre que `extract_targets` valida **todos** os alvos do `argv` |
| `run_tool` nega "nenhum alvo reconhecível" | informe o alvo explicitamente (IP, domínio, CIDR ou URL) |
| Erro `operation not permitted` ao criar `tun` | host sem `/dev/net/tun`/`NET_ADMIN` (ex.: VPS sem TUN) — habilite TUN ou use `privileged: true` só no gateway |
| `policy_error` na web | `scope.yaml` inválido manualmente; o broker mantém a última política válida até corrigir |
| Redis indisponível / sessões somem ao reiniciar | veja `docker compose logs redis broker`; sem Redis o broker segue em memória (loga aviso). `docker compose up -d` sobe o `redis` junto |
| `Bind for 0.0.0.0:9109 failed` | porta de métricas ocupada → ajuste `METRICS_PORT` no `.env` (a publicação também usa essa variável) |
| Sessão rotacionando sozinha / muitos `auto_rotate` na auditoria | comportamento esperado após N respostas `403/429` (ou exit na burnlist); ajuste `AUTO_ROTATE_THRESHOLD`, `AUTO_ROTATE_WINDOW_SECONDS`, `BURN_TTL_SECONDS` ou desligue com `AUTO_ROTATE_ENABLED=false` |
| `403` na web ao salvar escopo/testar alerta ou criar sessão | papel RBAC: operator não edita escopo/testa alertas; viewer é somente leitura; use `WEB_TOKEN` (admin) ou o token adequado |
| `verify_report.py` retorna `FALHOU` / key_id diferente | a chave usada não é a mesma do broker (`REPORT_SIGNING_KEY` ou `BROKER_TOKEN` se a chave for derivada); o relatório/bundle pode ter sido alterado ou o `audit.jsonl` adulterado |
| Histórico SQLite indisponível | veja `docker compose logs broker`; o diretório `/var/log/egress` precisa ser gravável pelo uid 10001 (volume `egress_logs`); sem SQLite o uptime cai para a memória (24h) |
| `ADMIN_SOCKETS` com réplica `down` no `/api/pool` | réplica `broker-2` não está de pé (suba com `--profile ha` ou remova o segundo socket de `ADMIN_SOCKETS`); o pool continua usando a saudável |
| `Bind for 0.0.0.0:1081/8081 failed` | portas do LB (`LB_SOCKS_PORT`/`LB_HTTP_PORT`) ocupadas — ajuste no `.env`; o broker primário continua em 1080/8080 |
| `egress-lb` fecha conexões / todas as réplicas offline | veja `docker compose logs broker broker-2 lb`; o LB é fail-closed e só encaminha para réplicas com `/api/health` ok |
| Sessão com `upstream` retorna erro `egress estático ... não configurado` | `configs/static_egress/proxies.yaml` ausente/inválido ou nome fora da lista; veja `config.static_egress.error` / aba **Conexões VPN** e `docker compose logs broker` |
| `403` ao salvar/aplicar perfil VPN ou proxy estático | gerenciar conexões (`vpn/*`, `static-egress/*`) é exclusivo do papel `admin` (`WEB_TOKEN`); `operator`/`viewer` só visualizam |
| `não foi possível gravar perfis VPN` / `proxies.yaml` | broker sem permissão de escrita nos bind mounts: em Linux `sudo chown -R 10001:10001 configs/vpn/active configs/static_egress`; confirme no compose `:rw` nesses volumes do broker |
| Gateway fica em `túnel fora do ar / lockdown` após aplicar/remover perfil | comportamento fail-closed: sem perfil válido o supervisor bloqueia saída; aplique um perfil em **Conexões VPN** ou veja `docker compose logs gw-N` (perfil inválido/endpoint inacessível) |
| OpenVPN rejeitado ao salvar perfil | precisa de `.ovpn` com `remote host` (TCP/443 é forçado) e usuário+senha; provedores só-UDP devem usar WireGuard |
| Perfil VPN não aparece para aplicar em um gateway | confirme o perfil salvo e o slot (`gw-1`/`gw-2`); `excluir` é bloqueado enquanto o perfil está aplicado — remova do gateway primeiro |

## Desenvolvimento e testes

```bash
# testes (178 casos: base + Fase 4A — engajamentos/janela/fail-closed, agentes MCP/aprovações, Ed25519/bundle/CLI,
# checkpoints encadeados, HTTP CONNECT, health-check de proxies, rate limit/burnlist compartilhados; o teste do
# verificador MCP é pulado se fastmcp não estiver instalado no container de teste) sem instalar nada no host:
docker run --rm -v "$PWD":/app -w /app python:3.12-slim-bookworm \
  sh -c "pip install -q pyyaml 'httpx[socks]' pytest cryptography fastapi pydantic && PYTHONPATH=src python -m pytest -q"

# validar sintaxe do compose:
BROKER_TOKEN=x WEB_TOKEN=y docker compose --profile vpn config -q
```

Contribuições são bem-vindas: leia [`CONTRIBUTING.md`](CONTRIBUTING.md), abra issues/PRs com escopo claro,
testes para regras de política e nunca inclua perfis VPN reais, `.env`, escopos ou logs com alvos de clientes.
O CI (`.github/workflows/ci.yml`) roda pytest (Python 3.12), checagem de sintaxe do JS, `scripts/setup.sh` em
clone limpo, `compose config` de todos os perfis e o build da imagem da aplicação. Vulnerabilidades devem ser
reportadas em privado conforme [`SECURITY.md`](SECURITY.md).

## Roadmap

**Fases 0, 1, 2 e 3 concluídas** e Sprints 1–2 do dashboard entregues:

- **Fase 0** — plano proxy Tor (SOCKS5/HTTP, MCP, web, escopo, auditoria, saída rotativa por sessão).
- **Fase 1** — plano L3 para todos os protocolos: WireGuard direto (Mullvad/VPS) e OpenVPN sobre Tor
  (IVPN/AirVPN), pool `gw-1`/`gw-2` com rotação, kill switch nftables fail-closed, toolbox allowlist e `run_tool`.
- **Fase 2** — health-check/uptime, alertas (webhook/Telegram), auto-rotação por bloqueio + burnlist de exits por
  alvo, Redis opcional para sessões compartilhadas/persistentes, métricas Prometheus + dashboard Grafana,
  atribuição de cliente, GeoIP offline, verify periódico da cadeia de auditoria e exemplo de egress próprio em VPS.
- **Fase 3** — RBAC admin/operator/viewer na web + ator na auditoria, relatório de engajamento assinado
  (HMAC-SHA256, JSON/Markdown/HTML/PDF) com bundle ZIP verificável e `scripts/verify_report.py`, histórico SQLite
  (amostras de saúde + rollups horários, janelas de uptime até 30 dias e séries diárias até 365 dias), HA multi-réplica
  com Redis + `broker-2` + pool admin com health-check/failover (`ADMIN_SOCKETS`) + load balancer TCP `lb`
  (`--profile ha`), e plugin de egress via SOCKS5 estático por sessão (`upstream`).
- **Dashboard** — Sprints 1 e 2 + Fase 3 + pós-Fase 3: login/logout e papéis, sidebar/tema, drawer de sessão com playgrounds
  HTTP/L3, testador/Formulário de escopo, auto-refresh, bulk actions, Analytics com gráficos SVG e histórico SQLite, aba
  Relatório assinado, auditoria com sort/paginação/verify/export, Conexões VPN, Integrações (diagnóstico + comandos por sessão)
  e Documentação pesquisável.
- **Melhorias pós-Fase 3** — escolha de saída por localização (tudo, um ou vários países, continente ou cidade) com Tor
  verificado por GeoIP + rotação e metadados para gateways L3/egress estático; formulário guiado de escopo (domínios/CIDRs em
  chips, rate limit/burst explicados) com YAML só em modo avançado; aba **Conexões VPN** com biblioteca de perfis
  WireGuard/OpenVPN aplicáveis por hot reload no gateway (supervisor + lockdown fail-closed) e CRUD de proxies SOCKS5
  estáticos, tudo via dashboard e restrito a admin.

- **Fase 4A** — engajamentos (escopo + janela + expiração fail-closed + vínculo de sessões/relatório), governança MCP
  (tokens por agente, allowlist, aprovação humana, resources/prompts, 4 tools read-only), assinatura Ed25519 em
  relatórios/manifestos/checkpoints, checkpoints externos da auditoria (arquivo + webhook), health-check de proxies
  estáticos com HTTP CONNECT e remoção da rotação, gateways extras `gw-3`/`gw-4` (`--profile gw-extra`) e rate
  limiter/burnlist compartilhados no Redis (Lua + ZSET, fallback local).

Ideias futuras (não iniciadas): OIDC/SSO/MFA e usuários nomeados, carimbo de tempo RFC 3161 e PDF/A, vault de evidências
(HAR/PCAP/screenshots redigidos), storage histórico em PostgreSQL/ClickHouse, balanceamento L7/consciente de sessão no LB,
portal do cliente somente leitura, CLI/SDK dedicados e mais exemplos de provedores VPN.

## Licença

**VExShade Non-Commercial License 1.0** — veja [`LICENSE`](LICENSE) / [`LICENSE.pt-BR.md`](LICENSE.pt-BR.md).

- **Uso não comercial** (pessoal, estudo, pesquisa, avaliação, projetos sem fins lucrativos): permitido
  gratuitamente, incluindo modificar e compartilhar sob os mesmos termos.
- **Uso comercial é exclusivo do titular dos direitos (TrueHacking)**: pentests/consultorias pagas, SaaS,
  serviço gerenciado, produto comercial, uso interno de empresas com finalidade de negócio, revenda etc.
  exigem **licença comercial separada** — veja [`COMMERCIAL.md`](COMMERCIAL.md).
- Esta licença é **source-available, não OSI open source**. Tor, WireGuard, OpenVPN, bibliotecas e demais
  componentes de terceiros continuam sob suas próprias licenças.
