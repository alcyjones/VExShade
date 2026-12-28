# Política de segurança — VExShade

🌐 **Idioma:** [English](SECURITY.md) · **Português**

Obrigado por ajudar a manter o VExShade seguro. Este documento explica como reportar vulnerabilidades,
quais versões recebem correções e quais limites de segurança você deve conhecer ao operar a ferramenta.

## Versões suportadas

| Versão | Suporte de segurança |
|---|---|
| `0.1.x` (atual) | Sim |

## Como reportar uma vulnerabilidade

**Não abra uma issue pública para vulnerabilidades.** Use o canal privado do GitHub:

1. No repositório, abra **Security → Report a vulnerability** (GitHub Security Advisories / private
   vulnerability reporting). Se esse recurso não estiver habilitado, contate o mantenedor pelos canais
   oficiais do perfil/Organização no GitHub.
2. Inclua, se possível:
   - versão/commit do VExShade e sistema operacional/Docker;
   - descrição do impacto e cenário de exploração (passo a passo);
   - prova de conceito mínima e/ou logs **redigidos**;
   - sugestão de correção, se tiver.

**Nunca envie em issue, PR, print ou relatório público:** `.env`, tokens (`BROKER_TOKEN`, `WEB_TOKEN`,
`MCP_AUTH_TOKEN`, `REPORT_SIGNING_KEY`), perfis VPN (`.wg.conf`, `.ovpn`, `.auth`), credenciais de
proxies, `policy/scope.yaml` de clientes reais, `audit.jsonl`, `engagements.json` ou qualquer dado de
engajamento. Para reproduzir, use domínios/faixas de exemplo (`example.com`, `93.184.216.0/24`).

Buscamos confirmar o recebimento em até 3 dias úteis e combinar prazo de correção conforme a gravidade.
Pedimos um prazo razoável antes de qualquer divulgação pública (coordinated disclosure). Não realizamos
testes contra infraestrutura de terceiros; pesquisas devem usar sua própria instância local.

## Escopo desta política

Em escopo: o código deste repositório (`src/egress`, `images`, `scripts`, `docker-compose*.yml`,
templates web e MCP) e sua configuração padrão.

Fora de escopo: vulnerabilidades em Tor, WireGuard, OpenVPN, Redis, provedores de VPN/proxy, ARTEX ou
outras dependências de terceiros (reporte diretamente aos projetos responsáveis); ataques a alvos
reais sem autorização; engenharia social; negação de serviço volumétrica.

## Modelo de segurança e limitações conhecidas

O VExShade foi desenhado para **pentests autorizados**, com foco em fail-closed e rastreabilidade.
Algumas características importantes (e limitações conhecidas):

- **Portas locais**: todos os serviços (web `8088`, SOCKS5 `1080`, HTTP `8080`, MCP HTTP `8765`,
  métricas `9109`) são publicados apenas em `127.0.0.1`. Não exponha essas portas diretamente à
  internet; para acesso remoto use VPN/reverse proxy com autenticação forte/TLS.
- **Tokens estáticos e RBAC**: a web usa tokens por papel (admin/operator/viewer) definidos no `.env`,
  sem OIDC/SSO/MFA nativo. Use tokens longos e aleatórios (o `scripts/setup.sh` gera), rotacione em
  caso de vazamento e restrinja quem acessa a máquina/volume Docker.
- **Socket admin do broker**: o broker confia nos headers `X-Egress-Actor`/`X-Egress-Client` enviados
  pela web/MCP via socket Unix (volume `egress_run`). Quem acessa o socket admin ou o volume tem poder
  de admin. Proteja o host, o daemon Docker e o volume.
- **Segredos em repouso**: `.env`, `configs/vpn/active/*`, `configs/static_egress/proxies.yaml`,
  `policy/engagements.json`, `mcp_agents.json` e relatórios ficam em arquivos com permissão `600` e fora
  do git, mas **não são criptografados em repouso**. Use disco criptografado e controle de acesso ao
  host; um Vault/KMS pode ser integrado no futuro.
- **MCP HTTP**: quando `MCP_AUTH_TOKEN` está definido, o endpoint exige Bearer; tokens de agentes têm
  allowlist e aprovação humana opcional. Sem token (stdio local) o MCP não tem autenticação — é uma
  interface local confiável. Nunca publique a porta `8765`.
- **Assinatura de relatórios**: relatórios/bundles usam HMAC-SHA256 (chave simétrica) + Ed25519 (chave
  pública em `/api/config`). Para verificação assimétrica com confiança fora de banda, fixe e distribua a
  chave pública Ed25519 separadamente; HMAC continua compatível. Checkpoints externos (`AUDIT_CHECKPOINT_URL`)
  são recomendados para detectar truncamento do fim do `audit.jsonl`.
- **Contêineres**: broker/web/MCP rodam com usuário não-root (`egress`, uid 10001), `read_only`,
  `cap_drop: [ALL]` e `no-new-privileges`; gateways L3 precisam de `NET_ADMIN`/`/dev/net/tun` e o
  toolbox de `NET_RAW`/`DAC_OVERRIDE` (exigências do netns/VPN) — trate-os como componentes sensíveis.
- **Linux e bind mounts**: o broker precisa escrever em `policy/`, `configs/vpn/active/` e
  `configs/static_egress/`. Use `scripts/setup.sh` para ajustar as permissões (uid/gid 10001) no Linux.
- **Limites de anonimato**: Tor protege apenas TCP no plano proxy; WireGuard direto expõe seu IP real ao
  provedor VPN; proxies estáticos veem seu IP real; OpenVPN sobre Tor depende do circuito Tor. O IP
  real nunca é usado como fallback de conexão, mas nenhuma ferramenta garante anonimato absoluto.
- **Uso legal**: você é responsável por ter autorização por escrito para cada alvo, cumprir a legislação
  aplicável e os termos de uso dos provedores de VPN/proxy e da sua rede.

## Boas práticas recomendadas para operadores

- Rode `scripts/setup.sh` (gera tokens fortes e cria `policy/scope.yaml` nega-tudo por padrão).
- Mantenha `WEB_OPERATOR_TOKEN`/`WEB_VIEWER_TOKEN` separados e só habilite os papéis necessários.
- Ative `REPORT_SIGNING_KEY` dedicado, guarde a chave pública Ed25519 e configure `AUDIT_CHECKPOINT_URL`
  para um destino fora do container.
- Use escopos de engajamento com janela de validade (`starts_at`/`ends_at`) e confira a aba
  **Auditoria** (`Verificar integridade` e checkpoints) antes de encerrar um trabalho.
- Atualize as imagens base e dependências periodicamente (`docker compose build --pull`).
- Nunca use o projeto para acessar sistemas sem autorização.
