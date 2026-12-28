# Escolha de saída por localização e formulário de escopo

🌐 **Idioma:** [English](EXIT_SELECTION.md) · **Português**

Este guia cobre a seleção da localização do exit (`exit_pref`) para sessões proxy/Tor, L3 e egress SOCKS5 estático,
e o novo formulário guiado da aba **Escopo** (sem editar YAML manualmente).

## 1. `exit_pref`: formatos e semântica

`POST /api/sessions` / `session_create` aceitam o campo opcional `exit_pref`:

| Modo | Payload | Resultado |
|---|---|---|
| Tudo (padrão) | `null`, `{"mode":"all"}` ou omitido | qualquer saída (comportamento anterior) |
| Países (um ou vários) | `{"mode":"countries","countries":["DE","FR","NL"]}` | exit em **qualquer** um dos países (ISO 3166-1 alpha-2) |
| Continente (região) | `{"mode":"region","region":"EU"}` | qualquer país do continente (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA` ou nome) |
| Cidade | `{"mode":"city","city":"Berlin","country":"DE"}` | cidade (sem acento/maiúsculas); `country` é opcional mas recomendado |

- Países são deduplicados e ordenados por nome; cidade é comparada com normalização Unicode (NFKD sem acentos, minúsculas,
  espaços colapsados). `country`/`region` inválidos, lista vazia, cidade vazia ou modo desconhecido → `400` com mensagem.
- O `exit_pref` normalizado fica na sessão (`exit_pref`, `exit_label`), no Redis (HA/restart), na auditoria
  (`exit_pref`, resumo curto `countries:DE,FR`, `region:EU`, `city:sao paulo@BR`) e no relatório (JSON).
- Catálogo offline usado pela UI: `GET /api/geo/options` (249 países, 7 continentes, nomes em pt-BR). Implementação em
  `src/egress/geo_options.py`; o GeoIP (`broker/geo.py`) passou a incluir `region`/`region_name` (continente) no lookup.

### 1.1 Proxy Tor (sem `upstream`)

O Tor não oferece filtro de exit por cidade/fingerprint por conexão SOCKS; a preferência é aplicada pelo broker:

1. Ao checar o exit (`check_egress`, `http_request`, `open_upstream`, `run_tool` não se aplica), o broker resolve o exit IP
   pelo mesmo isolamento SOCKS e consulta o **GeoIP offline** (`configs/geoip/GeoLite2-City.mmdb` + `ASN`).
2. Se o exit observado corresponder a `exit_pref`, o tráfego segue normalmente.
3. Se não corresponder, o broker **rotaciona o circuito** (nova geração/credenciais de isolamento) e repete o check até
   `EXIT_PREF_MAX_ATTEMPTS` (padrão 10, faixa 1..30 via `.env`).
4. Se nenhuma tentativa casar, o tráfego é **bloqueado (fail-closed)**:
   - `open_upstream`/`http_request`: `ConnectDenied` com HTTP 503 e detalhe `exit <ip> (<local>) não corresponde à saída
     escolhida (<preferência>) após N tentativa(s)`; audita `connect_error`/`http_error` com `exit_ip` observado e `exit_pref`.
   - `check_egress`: retorna `ok:false`, mantém `ip`/`is_tor` observados, `exit_pref_label` e `error` explicando; audita
     `egress_check` com `ok:false`.
5. Sem GeoIP configurado (`config.geo.enabled=false`), criar sessão Tor com preferência específica retorna `400`; o check
   também falha fechado com mensagem pedindo os `.mmdb`.

Desempenho/praticidade: a distribuição de exits do Tor é desigual. Países com muitos exits (EUA, Alemanha, Holanda, França,
Reino Unido etc.), continentes (ex.: Europa) e listas de múltiplos países casam em poucas tentativas; países raros e
**cidade no Tor são melhor esforço** e podem esgotar as tentativas. Para garantia exata de cidade/país, use um gateway L3
ou proxy estático com metadados correspondentes. O cache de exit IP continua valendo por geração: depois de casar, as
requisições seguintes dentro do TTL não repetem o check.

### 1.2 L3 (gateways WireGuard/OpenVPN)

Cada gateway pode ter um arquivo de metadados em `configs/vpn/active/gw-N.geo.yaml` (montado em `/etc/egress/vpn`
nos brokers; `GATEWAY_GEO_DIR`):

```yaml
country: BR
city: "São Paulo"
# region: SA        # opcional; derivado do country se omitido
label: "Mullvad BR São Paulo 201"
```

- `GET /api/config` / `/api/health` expõem `gateways[].geo` e `gateways[].label`; a aba **Gateways L3** mostra a localização.
- `create_session` L3 com `exit_pref`: filtra `state.gateways_matching(pref)` e escolhe o primeiro compatível (ou o
  `gateway` informado, se estiver no pool). Sem gateway compatível → `400` listando os disponíveis, ex.:
  `nenhum gateway L3 compatível com Países: Alemanha; disponíveis: gw-1 (São Paulo · Brasil), gw-2 (São Paulo · Brasil)`.
- A sessão guarda `gateway_pool` (compatíveis) e `rotate`/auto-rotação ciclam **somente** dentro desse pool. Com um único
  gateway compatível a rotação L3 falha com mensagem clara (não sai do país/continente escolhido).
- O perfil atual (`gw-1`/`gw-2`) tem `gw-1.geo.yaml`/`gw-2.geo.yaml` como BR · São Paulo. Para novas cidades/países,
  importe o perfil VPN e crie o sidecar (veja `configs/vpn/examples/gateway-geo.example.yaml`).
- A correspondência no L3 é feita pelos **metadados** (não pelo DNS reverso/GeoIP); mantenha-os corretos. O exit IP
  observado continua sendo registrado na auditoria/check e enriquecido pelo GeoIP.

### 1.3 Egress SOCKS5 estático

Em `configs/static_egress/proxies.yaml`, cada proxy aceita metadados opcionais:

```yaml
version: 1
proxies:
  - name: cliente-de
    host: 203.0.113.10
    port: 1080
    username: egress
    password: segredo
    country: DE
    city: Frankfurt
    # region: EU
    label: VPS cliente DE
```

- Os proxies e seus metadados podem ser cadastrados/editados pela aba **Conexões VPN** do dashboard (ou no YAML).
  `GET /api/config` → `static_egress.proxies[].geo`/`label`; o seletor **Egress** mostra a localização quando cadastrada.
- Sessão proxy com `upstream` + `exit_pref`: o proxy escolhido precisa satisfazer a preferência (senão `400` explicando a
  localização cadastrada); `upstream_pool` é preenchido com todos os proxies compatíveis e `rotate` cicla só entre eles.
- Proxy sem metadados não casa com preferência específica; sem `exit_pref`, o comportamento anterior permanece.
- Reforço: o proxy estático vê seu IP real; use apenas proxies confiáveis/autorizados. Cobre só TCP.

### 1.4 MCP e exemplos

```python
session_create(plane="proxy", exit_pref={"mode": "countries", "countries": ["DE", "FR", "NL"]})
session_create(plane="proxy", exit_pref={"mode": "region", "region": "EU"})
session_create(plane="proxy", exit_pref={"mode": "city", "city": "Berlin", "country": "DE"})
session_create(plane="l3", exit_pref={"mode": "city", "city": "sao paulo", "country": "BR"})
```

```bash
# API admin/web
curl -sS -X POST -H "X-Admin-Token: $WEB_TOKEN" -H 'Content-Type: application/json' \
  -d '{"plane":"l3","label":"sp","exit_pref":{"mode":"city","city":"São Paulo","country":"BR"}}' \
  http://127.0.0.1:8088/api/sessions
curl -sS -H "X-Admin-Token: $WEB_TOKEN" http://127.0.0.1:8088/api/geo/options
```

A UI de **Sessões** tem o bloco *Localização da saída*: selecione o modo (Tudo / Países / Continente / Cidade); em Países
há busca e checkboxes com chips dos selecionados; em Cidade há campo de cidade e país opcional; o texto de ajuda muda
conforme o plano/Egress e mostra os gateways disponíveis e o limite de tentativas.

## 2. Formulário de escopo (aba Escopo)

A aba **Escopo** não exige mais editar YAML para o fluxo comum:

- **Domínios permitidos** (`policyDomainInput` + **Adicionar domínio** + chips removíveis):
  - `example.com` libera o apex exato; `*.example.com` libera subdomínios (sem o apex); sem `http://`, caminho ou porta.
  - Duplicados são ignorados; o servidor valida FQDN, wildcard e nomes locais/privados.
- **CIDRs / IPs permitidos** (`policyCidrInput` + **Adicionar CIDR** + chips): faixas públicas globais; IP único como `/32`
  (ou `/128` IPv6); redes privadas/reservadas/link-local retornam `400` e a mensagem aparece em `#policyFormError`.
- **Requisições por segundo por alvo** (`policyRps`, 0.1..1000, aceita decimal): limite por `(sessão, alvo)`.
- **Rajada (burst)** (`policyBurst`, 1..10000): capacidade do token bucket.
- **Salvar e aplicar** gera o YAML (`version: 1`, `default: deny`, `allow.domains`, `allow.cidrs`, `rate_limit`) e envia
  `PUT /api/policy`; a resposta atualiza os chips e o resumo (`policyMeta`). Se houver texto pendente no campo de domínio/CIDR,
  ele é adicionado automaticamente antes de salvar.
- **Modo avançado** (`<details>`): textarea `#policyYaml` sincronizada com o formulário + botão **Salvar YAML avançado**
  (envia o texto bruto). Útil para conferir o arquivo ou casos fora do formulário.
- **RBAC**: `operator` e `viewer` veem os campos preenchidos, mas inputs/botões de adição/salvamento ficam desabilitados
  (e o backend responde `403`). O testador de escopo (`GET /api/policy/check`) continua disponível para leitura.
- O escopo vazio (0 domínios e 0 CIDRs) é válido e mantém **nega tudo** (usado após testes/limpeza).
