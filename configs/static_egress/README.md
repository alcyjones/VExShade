# Egress via SOCKS5 estático (plugin)

> O fluxo recomendado atualmente é cadastrar/editar os proxies pela aba **Conexões VPN** do dashboard (sem editar este
> YAML à mão; ver `docs/CONNECTIONS.md`). O arquivo abaixo continua suportado e é o mesmo gravado pelo dashboard.

Permite criar sessões **proxy** (TCP) que saem por um proxy SOCKS5 próprio/cliente em vez do Tor,
reaproveitando o mesmo broker: allowlist, rate limit, auditoria com exit IP, burnlist/auto-rotação,
Playground HTTP, página web e MCP.

## Configurar

1. Copie o exemplo e edite os proxies (host/porta/usuário/senha ou `url: socks5h://...`):

   ```bash
   cp configs/static_egress/proxies.example.yaml configs/static_egress/proxies.yaml
   chmod 600 configs/static_egress/proxies.yaml
   ```

2. O compose monta `./configs/static_egress` em `/etc/egress/static_egress:ro` e define
   `STATIC_EGRESS_FILE=/etc/egress/static_egress/proxies.yaml` (recarregado quando o mtime muda;
   `docker compose ... up -d broker` aplica a montagem em instalações existentes).

3. Crie a sessão escolhendo o upstream (web: seletor **Egress** em Nova sessão; MCP:
   `session_create(plane="proxy", upstream="cliente-a")`; API: `{"plane":"proxy","upstream":"cliente-a"}`).

```bash
curl -sS -X POST -H "X-Admin-Token: $WEB_TOKEN" -H 'Content-Type: application/json' \
  -d '{"plane":"proxy","label":"vps-cliente-a","upstream":"cliente-a"}' \
  http://127.0.0.1:8088/api/sessions
# use o id como usuário SOCKS5/HTTP (senha=BROKER_TOKEN), ou http_request no MCP
```

## Comportamento

- `rotate` em sessão com `upstream` cicla para o próximo proxy da lista (round-robin); com um só
  proxy configurado a geração muda, mas o exit IP é o mesmo (a auto-rotação não queima/rotaciona
  infinitamente nesse caso — registra `auto_rotate_failed`).
- `check_egress`/auditoria mostram o exit IP observado com `exit_is_tor: false`; o campo `upstream`
  aparece na sessão e nos eventos de auditoria.
- O proxy estático (seu VPS/cliente) **vê o seu IP** — não é anonimato contra ele. Use apenas
  proxies confiáveis e autorizados. O Tor continua sendo o padrão quando `upstream` não é informado.
- UDP/ICMP/raw continuam exigindo o plano L3 (gateways WireGuard/OpenVPN).

## Metadados de localização (escolha de saída)

Cada proxy em `proxies.yaml` aceita campos opcionais `country` (ISO 3166-1 alpha-2), `city`, `region`/`continent`
(derivado do país se omitido) e `label`:

```yaml
proxies:
  - name: cliente-de
    host: 203.0.113.10
    port: 1080
    username: egress
    password: troque
    country: DE
    city: Frankfurt
    label: VPS cliente DE
```

Com esses metadados, a criação de sessão pode usar `exit_pref` (países/continente/cidade) junto com `upstream`: o proxy
escolhido precisa ser compatível (senão `400`) e `rotate` cicla apenas entre os proxies compatíveis. Sem `exit_pref`,
o comportamento anterior continua (rotação entre todos os proxies). Sem metadados, o proxy não casa com preferências
específicas. A localização de cada proxy aparece no seletor **Egress** da página web.

