# Exemplo de configuração — Mullvad (plano L3: WireGuard direto)

> **Mullvad removeu o OpenVPN em 15/01/2026** (<https://mullvad.net/en/blog/removing-openvpn-15th-january-2026>).
> Hoje o painel da Mullvad só oferece perfis **WireGuard** (`.conf`); não existe mais `.ovpn`.
> Por isso o gateway L3 do egress usa o modo **WireGuard direto** para a Mullvad.
> Se o seu requisito for esconder o seu IP também do provedor (VPN sobre Tor), use um provedor que ainda
> tenha OpenVPN TCP 443 — veja `../ivpn/README.md`.

## Como funciona (WireGuard direto)

```
toolbox (nmap/curl/ping) ──netns──▶ gw-N (wg0, WireGuard UDP) ──▶ servidor Mullvad ──▶ alvo
                                       │ nftables kill switch: policy drop
                                       │ (só lo, UDP ao Endpoint e wg0; nada mais sai pela eth0)
```

- O **alvo** vê o IP do servidor Mullvad (não é exit Tor → não é bloqueado como Tor).
- A **Mullvad** vê o IP real da sua máquina — é uma VPN comum com kill switch e auditoria do egress, **sem salto Tor**.
- O **kill switch nftables** é aplicado antes de subir o túnel: se o WireGuard cair, nada vaza pelo IP real.

## 1. Baixar o perfil WireGuard

No painel da Mullvad, baixe **WireGuard configuration file** (ex.: país Brasil, cidade São Paulo ou “all”) e
descompacte. Cada `.conf` é um servidor (ex.: `br-sao-wg-201.conf`, `br-sao-wg-202.conf`).

## 2. Importar e normalizar

```bash
python3 scripts/import_wireguard.py --name gw-1 \
  --input ~/Downloads/mullvad_wireguard_macos_br_sao/br-sao-wg-201.conf

# segundo servidor para rotação L3 (rotate alterna gw-1 ↔ gw-2):
python3 scripts/import_wireguard.py --name gw-2 \
  --input ~/Downloads/mullvad_wireguard_macos_br_sao/br-sao-wg-202.conf
```

O script valida o perfil (chaves, `Address` IPv4, `AllowedIPs` full-tunnel `0.0.0.0/0`, Endpoint), remove
`PostUp/PreUp/PostDown/SaveConfig` e chaves desconhecidas, e grava `configs/vpn/active/gw-1.wg.conf` e
`gw-2.wg.conf` com permissão `600` (ignorados pelo `.gitignore`).

## 3. Subir e validar

```bash
docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http up -d gw-1 toolbox-1 gw-2 toolbox-2

docker compose exec toolbox-1 curl -sS https://check.torproject.org/api/ip
# esperado: {"IsTor":false,"IP":"<IP do servidor Mullvad>"}

docker compose exec toolbox-1 nmap -sS -Pn -p 80,443 example.com
docker compose exec toolbox-1 ping -c 2 1.1.1.1
```

No dashboard (<http://127.0.0.1:8088>): **Visão geral** mostra `Plano L3 · todos os protocolos: ativo —
VPN direta WireGuard (ex.: Mullvad)`; a aba **Gateways L3** mostra `WireGuard ativo`, modo e endpoint; no drawer
de uma sessão `l3` o **Playground L3** (`run_tool`) fica habilitado. `rotate` alterna `gw-1 ↔ gw-2` (exits diferentes).

## Observações

- O modo é escolhido automaticamente (`GATEWAY_MODE=auto`): existindo `gw-N.wg.conf`, usa WireGuard.
- Se o gateway reiniciar com "sem handshake" (`transfer: 0 B received`), confirme que ele está nas redes
  `egress` e `edge` (padrão do compose) e que a rede local não bloqueia UDP de saída para a porta 51820.
- Em Linux, o kernel do host precisa de suporte a WireGuard (`modprobe wireguard`); Docker Desktop (macOS/Windows) já suporta.
- `wireguard.conf.tmpl` mostra a estrutura de um `.conf` (placeholders; baixe sempre o arquivo real no painel).
