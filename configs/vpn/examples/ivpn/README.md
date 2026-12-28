# Exemplo de configuração — IVPN (plano L3: VPN sobre Tor)

Este diretório contém um **template** de perfil OpenVPN da IVPN para o gateway L3 do egress.
O egress **não** redistribui certificados nem perfis reais: baixe o seu no painel da IVPN.


> **Nota (2026):** a Mullvad descontinuou o OpenVPN em 15/01/2026 e só oferece WireGuard (use
> `../mullvad/README.md` com `scripts/import_wireguard.py`). A IVPN ainda oferece OpenVPN TCP 443 —
> este é o caminho para o modo **VPN sobre Tor** (o provedor vê um exit Tor, não o seu IP). A AirVPN
> também funciona com `import_ovpn.py` (perfil com certificados embutidos, sem `--username/--password`).

## Como funciona

```
toolbox (nmap/curl/...) ──netns──▶ gw-N (OpenVPN TCP 443)
                                      │  --socks-proxy tor-core:9050 (credencial SOCKS única)
                                      ▼
                                 tor-core ──▶ saída Tor ──▶ servidor OpenVPN IVPN ──▶ alvo
```

- O **alvo** vê o IP do servidor VPN IVPN (não é exit Tor → não é bloqueado como Tor).
- A **IVPN** vê um exit node Tor (não vê seu IP real).
- O **kill switch nftables** do gateway bloqueia tudo que não seja `lo`, `tun0` ou TCP para o `tor-core:9050`.

## 1. Conta, credenciais e perfil

1. Crie uma conta IVPN (aceita pagamento anônimo).
2. No painel da IVPN, gere as **credenciais OpenVPN** (usuário/senha dedicados ao OpenVPN).
3. Baixe um perfil **OpenVPN TCP** (porta 443) para o servidor/gateway desejado.
   Escolha servidores diferentes para `gw-1` e `gw-2` (rotação L3).
4. O perfil baixado traz `<ca>`, `<tls-auth>` (e eventualmente `<cert>`/`<key>`) embutidos.

## 2. Importar e normalizar

```bash
python3 scripts/import_ovpn.py --provider ivpn --name gw-1 \
  --input ~/Downloads/ivpn_us_xx_tcp443.ovpn \
  --username SEU_USUARIO_OPENVPN --password SUA_SENHA_OPENVPN

# segundo endpoint para rotação L3 (gw-1 ↔ gw-2):
python3 scripts/import_ovpn.py --provider ivpn --name gw-2 \
  --input ~/Downloads/ivpn_eu_xx_tcp443.ovpn \
  --username SEU_USUARIO_OPENVPN --password SUA_SENHA_OPENVPN
```

Alternativa sem passar a senha na linha de comando (recomendado em shell compartilhado):
crie um arquivo com duas linhas (usuário e senha), `chmod 600`, e use `--auth-file`.

O script grava `configs/vpn/active/gw-1.ovpn` e `gw-1.auth` com permissão `600`
(ambos ignorados pelo `.gitignore`), força `proto tcp`/porta `443` e remove
`up/down/plugin/script-security` do arquivo original.

> Se o OpenVPN não conseguir resolver o hostname do servidor dentro do gateway
> (veja `docker compose logs gw-1`), reimporte com `--host <IP_DO_SERVIDOR>`.

## 3. Subir e testar

```bash
docker compose --profile vpn up -d gw-1 toolbox-1
# ou gw-1 + gw-2 quando ambos estiverem configurados:
# docker compose --profile vpn up -d gw-1 toolbox-1 gw-2 toolbox-2

# checagem direta pelo toolbox (deve mostrar IsTor: false e o IP do servidor VPN):
docker compose exec toolbox-1 curl -sS https://check.torproject.org/api/ip

# ou crie uma sessão l3 na página web (http://127.0.0.1:8088) e clique em "check"
# ou ainda via MCP: check_egress(session_id)
```

Teste do kill switch: `docker compose kill gw-1` derruba o túnel; o `toolbox-1` também para
(compartilha o netns), e qualquer tráfego sairia bloqueado — nunca pelo IP real.

## Template

`profile.ovpn.tmpl` mostra a estrutura esperada de um perfil IVPN (apenas referência; os
blocos PEM são placeholders). Baixe sempre o arquivo real no painel da IVPN e importe com o script.
