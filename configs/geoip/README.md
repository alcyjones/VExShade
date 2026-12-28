# GeoIP offline (opcional)

O egress **não** consulta serviços externos de geolocalização. Para mostrar bandeira, país, ASN e
organização dos exit IPs no dashboard, coloque bancos no formato **MaxMind MMDB** nesta pasta
(montada em `/etc/egress/geoip` no broker):

- `GeoLite2-City.mmdb` — país/cidade (bandeira e nome do país)
- `GeoLite2-ASN.mmdb` — ASN e organização (ex.: `AS60729 Stiftung Erneuerbare Freiheit`)

Você pode baixar os arquivos gratuitos **GeoLite2-City** e **GeoLite2-ASN** no site da MaxMind
(conta gratuita) ou usar os equivalentes **DB-IP Lite City/ASN** em `.mmdb`. Os nomes precisam ser
exatamente esses, ou defina `GEOIP_CITY_DB` / `GEOIP_ASN_DB` no `.env` com o caminho dentro do
container (ex.: `/etc/egress/geoip/dbip-city-lite.mmdb`).

```bash
# exemplo
cp ~/Downloads/GeoLite2-City.mmdb ~/Downloads/GeoLite2-ASN.mmdb configs/geoip/
docker compose -f docker-compose.yml -f docker-compose.artex.yml --profile mcp-http up -d broker
```

Sem os arquivos (ou com apenas um deles), o dashboard continua funcionando e exibe
“GeoIP desativado”; os campos de país/ASN ficam vazios. Os `.mmdb` são ignorados pelo git.

## Bancos instalados

Os arquivos `GeoLite2-City.mmdb` (≈119 MiB) e `GeoLite2-ASN.mmdb` (≈9 MiB) foram baixados dos
**DB-IP Lite** (edição `2026-12`) em 28/12/2026 e renomeados para os nomes padrão:

- <https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz>
- <https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz>

Atribuição exigida pela licença **CC BY 4.0** dos bancos DB-IP Lite: *IP Geolocation by DB-IP
(<https://db-ip.com>)*. Eles são arquivos locais ignorados pelo git (`configs/geoip/*.mmdb`); para
atualizar, baixe a edição mensal mais recente, descompacte e substitua os dois arquivos, depois
reinicie o broker:

```bash
MES=$(date +%Y-%m)
curl -fSL "https://download.db-ip.com/free/dbip-city-lite-${MES}.mmdb.gz" | gunzip > configs/geoip/GeoLite2-City.mmdb
curl -fSL "https://download.db-ip.com/free/dbip-asn-lite-${MES}.mmdb.gz" | gunzip > configs/geoip/GeoLite2-ASN.mmdb
docker compose -f docker-compose.yml -f docker-compose.artex.yml --profile vpn --profile mcp-http restart broker
```

O `GeoIP` lê os dois bancos no start do broker (`docker logs broker` mostra `GeoIP city carregado...`
e `GeoIP asn carregado...`); `GET /api/config` → `geo: {enabled: true, city_db: true, asn_db: true}`.
