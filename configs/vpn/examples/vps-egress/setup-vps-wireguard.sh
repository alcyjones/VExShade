#!/usr/bin/env bash
# ============================================================================
# EXEMPLO — configura um servidor WireGuard full-tunnel (IPv4) em um VPS Debian/Ubuntu
# e gera o perfil de cliente pronto para `scripts/import_wireguard.py`.
# Rode como root no VPS. É um ponto de partida: revise firewall/SSH e IPv6 antes de usar.
# Uso:  bash setup-vps-wireguard.sh [porta_wg]
# Saída: /etc/wireguard/wg0.conf (servidor) e /root/egress-vps-client.conf (cliente)
# ============================================================================
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "rode como root" >&2; exit 1; fi
PORT="${1:-51820}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null
apt-get install -y wireguard >/dev/null

mkdir -p /etc/wireguard && cd /etc/wireguard
umask 077
[ -f server_private.key ] || wg genkey > server_private.key
[ -f server_public.key ] || wg pubkey < server_private.key > server_public.key
[ -f client_private.key ] || wg genkey > client_private.key
[ -f client_public.key ] || wg pubkey < client_private.key > client_public.key
[ -f preshared.key ] || wg genpsk > preshared.key

IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
ADDR="$(ip -4 -o addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)"
[ -n "$IFACE" ] && [ -n "$ADDR" ] || { echo "não achei interface/IP público padrão" >&2; exit 1; }

cat > /etc/wireguard/wg0.conf <<CONF
[Interface]
Address = 10.66.66.1/24
ListenPort = ${PORT}
PrivateKey = $(cat server_private.key)
PostUp = sysctl -w net.ipv4.ip_forward=1; nft add table ip egressnat 2>/dev/null || true; nft 'add chain ip egressnat postrouting { type nat hook postrouting priority 100; }' 2>/dev/null || true; nft add rule ip egressnat postrouting oifname "${IFACE}" masquerade 2>/dev/null || true
PostDown = nft delete table ip egressnat 2>/dev/null || true

[Peer]
PublicKey = $(cat client_public.key)
PresharedKey = $(cat preshared.key)
AllowedIPs = 10.66.66.2/32
CONF

systemctl enable --now wg-quick@wg0

cat > /root/egress-vps-client.conf <<CONF
[Interface]
PrivateKey = $(cat client_private.key)
Address = 10.66.66.2/32
DNS = 1.1.1.1, 9.9.9.9

[Peer]
PublicKey = $(cat server_public.key)
PresharedKey = $(cat preshared.key)
Endpoint = ${ADDR}:${PORT}
AllowedIPs = 0.0.0.0/0,::/0
CONF
chmod 600 /root/egress-vps-client.conf /etc/wireguard/wg0.conf

echo "[ok] servidor WireGuard ativo em ${ADDR}:${PORT} (${IFACE})"
echo "     perfil do cliente: /root/egress-vps-client.conf"
echo "     copie para a sua máquina e importe:"
echo "       python3 scripts/import_wireguard.py --name gw-1 --input ~/Downloads/egress-vps-client.conf"
