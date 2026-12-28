# Contribuindo com o VExShade

🌐 **Idioma:** [English](CONTRIBUTING.md) · **Português**

Obrigado pelo interesse em contribuir! O projeto é mantido pelo titular **TrueHacking** e distribuído
sob a **VExShade Non-Commercial License 1.0** (veja [`LICENSE`](LICENSE) e [`COMMERCIAL.md`](COMMERCIAL.md)).
Contribuições são bem-vindas desde que respeitem os termos abaixo.

## Antes de começar

- Leia [`SECURITY.md`](SECURITY.md) e nunca inclua segredos, `.env`, perfis VPN reais, credenciais de
  proxies, escopos/logs de clientes ou dados pessoais em issues, commits ou PRs. Use apenas exemplos
  públicos (`example.com`, faixas de documentação como `93.184.216.0/24` ou `203.0.113.0/24` quando o
  teste aceitar).
- O VExShade é uma ferramenta para **pentests e pesquisas autorizados**. Não abra issues pedindo ajuda
  para atacar alvos sem autorização.
- Para vulnerabilidades, siga [`SECURITY.md`](SECURITY.md) (relato privado), não abra issue pública.

## Ambiente de desenvolvimento

Requisitos: Python 3.11+ (recomendado 3.12), Docker + Compose v2 e Node.js (apenas para checar a sintaxe
do JS do dashboard).

```bash
# 1) preparar configs locais (idempotente; não sobrescreve .env/scope existentes)
./scripts/setup.sh

# 2) subir a stack (opcional para desenvolvimento)
docker compose up -d --build
```

### Testes

Sem instalar nada no host (recomendado):

```bash
docker run --rm -v "$PWD":/app -w /app python:3.12-slim-bookworm \
  sh -c "pip install -q pyyaml 'httpx[socks]' pytest cryptography fastapi pydantic && PYTHONPATH=src python -m pytest -q"
```

Ou em um virtualenv local (instala todas as dependências, inclusive `fastmcp` para testar governança MCP):

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
```

### Validações usadas no CI

```bash
# sintaxe do JS embutido no template web
node -e "const fs=require('fs');const h=fs.readFileSync('src/egress/web/templates/index.html','utf8');const m=h.match(/<script>([\s\S]*)<\/script>/);fs.writeFileSync('/tmp/egress_web_check.js',m[1]);" \
  && node --check /tmp/egress_web_check.js && rm -f /tmp/egress_web_check.js

# sintaxe do script de setup
bash -n scripts/setup.sh

# compose (todos os perfis)
BROKER_TOKEN=x WEB_TOKEN=y docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http --profile gw-extra --profile ha config -q
```

O workflow em `.github/workflows/ci.yml` roda esses passos (e o build da imagem `app`) em cada push/PR.

## Diretrizes de código

- **Python**: mantenha o estilo existente (Python 3.11+, type hints, `from __future__ import annotations`,
  módulos pequenos e testáveis, sem dependências novas na web/template). Toda regra de política, escopo,
  segurança ou auditoria deve ter teste em `tests/`.
- **Dashboard**: `src/egress/web/templates/index.html` é um único arquivo sem build, sem CDN e sem
  framework; JS vanilla + SVG. Preserve o tema Graphite Pro (laranja só em logo/CTA/KPI/aba ativa quando
  aplicável) e teste a sintaxe com `node --check`. Evite HTML sem escape (`esc()`).
- **Configuração/segredos**: novas variáveis de ambiente devem entrar em `.env.example`, no
  `docker-compose.yml` e na documentação (`README.md` / `docs/`). Nunca commite valores reais.
- **MCP**: novas ferramentas devem ser registradas em `src/egress/integrations.py` (`MCP_TOOLS`), passar
  por `_governance(...)`, atualizar `tests/test_integrations.py` e a documentação. Recursos/prompts
  devem ser read-only.
- **Relatórios/assinaturas**: preserve compatibilidade com HMAC-SHA256 e schema `egress-report/v1`;
  mudanças de assinatura/bundle exigem testes de verificação e alteração com `tamper`.
- **Fail-closed**: nunca adicione fallback para conexão direta, bypass de allowlist ou execução fora das
  regras de escopo/rate limit. Erros de escopo/política devem continuar negando por padrão.
- **Idioma**: o código e a documentação usam português (pt-BR) com identificadores técnicos em inglês;
  mensagens de erro devem ser claras para operadores.

## Fluxo de contribuição

1. Abra uma issue (ou discuta em uma existente) descrevendo o problema/caso de uso antes de mudanças
   grandes (novas integrações, mudança de schema, novos planos de rede).
2. Faça um fork e crie uma branch descritiva (`feat/...`, `fix/...`, `docs/...`).
3. Adicione/atualize testes e docs; rode `pytest`, checagem de JS e `compose config`.
4. Abra o PR explicando o que mudou, como testou e riscos/limitações. Prefira PRs pequenos e focados.
5. Se aplicável, assine seus commits (`git commit -s`) indicando que o DCO é respeitado.

Ao enviar uma contribuição você concorda com a seção 5 da [`LICENSE`](LICENSE): sua contribuição é
licenciada ao titular sob os mesmos termos do projeto e o titular pode distribuí-la também sob licenças
comerciais (ver [`COMMERCIAL.md`](COMMERCIAL.md)). Você declara que criou a contribuição ou tem direito
de licenciá-la.

## Conduta

Seja respeitoso e técnico nas discussões. Assédio, discriminação, divulgação de dados de clientes/terceiros
e pedidos de uso não autorizado não são tolerados. O mantenedor pode remover conteúdo ou bloquear contas
que violem estas regras ou a licença.

## Dúvidas sobre licença

Uso não comercial é livre sob a [`LICENSE`](LICENSE). Uso comercial, dúvidas de enquadramento e pedidos de
licença comercial: veja [`COMMERCIAL.md`](COMMERCIAL.md) — somente o titular (TrueHacking) pode conceder
licenças comerciais.
