# Exemplo — egress próprio em VPS (WireGuard full-tunnel)

Use um **VPS seu** como saída L3 dedicada (por engajamento/cliente), integrada ao mesmo gateway L3 do egress
(modo WireGuard direto). Diferente da Mullvad, o IP de saída é **seu** (o VPS vê o seu IP; o alvo vê o IP do VPS).
Isso é útil para separar atribuição por cliente, ter IP fixo/reputação própria e todos os protocolos (TCP/UDP/ICMP/raw),
sem depender de provedor VPN. Para anonimato perante o provedor, combine com o modo OpenVPN sobre Tor.

## 1. No VPS (Debian/Ubuntu, IPv4)

```bash
# copie setup-vps-wireguard.sh para o VPS e rode como root
sudo bash setup-vps-wireguard.sh 51820
# gera /etc/wireguard/wg0.conf (servidor, NAT via nftables) e /root/egress-vps-client.conf (cliente)
```

O script: instala `wireguard`, gera chaves do servidor/cliente e preshared key, ativa `wg-quick@wg0`,
habilita `net.ipv4.ip_forward` e MASQUERADE na interface pública. Revise o firewall do VPS (libere UDP 51820;
mantenha SSH restrito). O exemplo cobre IPv4; para IPv6 use `AllowedIPs = 0.0.0.0/0` no cliente.

## 2. Na máquina do egress

```bash
scp root@SEU_VPS:/root/egress-vps-client.conf ~/Downloads/egress-vps-client.conf

python3 scripts/import_wireguard.py --name gw-1 --input ~/Downloads/egress-vps-client.conf
# (opcional) outro VPS/cliente para rotação L3: --name gw-2
docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http up -d gw-1 toolbox-1

docker compose exec toolbox-1 curl -sS https://check.torproject.org/api/ip   # deve mostrar o IP do VPS, IsTor:false
```

O perfil gerado já é full-tunnel (`AllowedIPs = 0.0.0.0/0,::/0`), tem `DNS` e `Endpoint IP:porta` — exatamente o que o
`import_wireguard.py` espera. O kill switch nftables do gateway continua valendo: só UDP ao Endpoint do VPS e `wg0`
saem do container; se o túnel cair, nada vaza pelo IP real.

## Observações

- O VPS é seu: para o **alvo**, o IP é o do VPS; para o **VPS**, o IP é o seu (ou o de onde o gateway sair). Não é
  anonimato contra o VPS — é separação de IP/atribuição e controle total do exit.
- `setup-vps-wireguard.sh` é um exemplo mínimo (systemd + nftables em Debian/Ubuntu). Para produção, prefira uma
  solução auditada (ex.: `wg-easy`, `firezone`, `netbird` ou WireGuard gerenciado) e restrinja o SSH.
- Outros provedores WireGuard (qualquer `.conf` wg-quick com `AllowedIPs=0.0.0.0/0`) funcionam com
  `scripts/import_wireguard.py`; provedores com OpenVPN TCP 443 (IVPN/AirVPN/OpenVPN próprio) funcionam com
  `scripts/import_ovpn.py` no modo VPN sobre Tor.
