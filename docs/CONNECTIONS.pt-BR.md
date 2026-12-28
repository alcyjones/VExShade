# Conexões VPN e proxies pelo dashboard

🌐 **Idioma:** [English](CONNECTIONS.md) · **Português**

A aba **Conexões VPN** reúne as opções de saída do VExShade. O **Tor é fixo** (sempre disponível no plano proxy,
sem configuração), e o administrador pode adicionar/editar/aplicar **WireGuard**, **OpenVPN sobre Tor** e
**proxies SOCKS5 estáticos** sem abrir terminal nem editar arquivos manualmente.

> **RBAC:** somente o papel `admin` (`WEB_TOKEN`) pode criar/editar/excluir/aplicar perfis VPN e proxies estáticos.
> `operator` e `viewer` veem status e metadados (nunca chaves/senhas), mas os campos e botões ficam desabilitados e
> a API responde `403` para mutações.

## 1. WireGuard direto (gateway L3)

1. No painel do provedor (ex.: Mullvad), baixe o arquivo **WireGuard configuration file** (`.conf`, full-tunnel).
2. Em **Conexões VPN → Perfis VPN**, escolha tipo **WireGuard direto (UDP)**, carregue o arquivo em *Configuração VPN*
   (ou cole o conteúdo), defina um nome, país/cidade/rótulo opcionais e clique em **Salvar perfil**.
3. Na lista **Perfis salvos**, clique em **aplicar em gw-1** ou **aplicar em gw-2**.

O que acontece:
- O broker valida/normaliza o perfil com o mesmo parser do `scripts/import_wireguard.py` (exige `[Interface]`
  `PrivateKey`/`Address`, `[Peer]` `PublicKey`/`Endpoint`/`AllowedIPs` com `0.0.0.0/0`; remove `PostUp`, `PreUp`,
  `SaveConfig`, etc.) e guarda a configuração em `configs/vpn/active/profiles.json` (chmod 600, gitignored).
- Aplicar grava `gw-N.wg.conf` (600) + `gw-N.geo.yaml`, remove `.ovpn`/`.auth` antigos e toca `gw-N.reload`.
- O `egress-gateway` agora é um **supervisor** (`src/egress/gateway/supervisor.py`): observa os arquivos em
  `/etc/egress/vpn`, para o worker anterior, reaplica o kill switch fail-closed e inicia o novo worker. Em ~1–3 s o
  túnel aparece em **Gateways L3** como *WireGuard ativo* (o handshake pode levar mais alguns segundos).
- Enquanto não há perfil válido, o supervisor mantém **lockdown** (`nftables drop`, só loopback) e o gateway aparece
  como *túnel fora do ar / lockdown* — o toolbox não tem saída.
- A lista de perfis nunca devolve config/chaves/senha; para trocar a configuração use **editar** e carregue/cole uma
  nova (em branco mantém a atual). Excluir um perfil só é permitido se ele não estiver aplicado em nenhum gateway.

Privacidade: no WireGuard direto o alvo vê o IP do servidor VPN, mas o provedor VPN vê o IP real do host (não há
salto Tor). O kill switch nftables continua fail-closed.

## 2. OpenVPN TCP sobre Tor (gateway L3)

1. Escolha tipo **OpenVPN TCP sobre Tor**, carregue/cole o `.ovpn` do provedor (IVPN/AirVPN/etc.) e informe
   **usuário** e **senha** da VPN (obrigatórios).
2. Salve e aplique em `gw-1`/`gw-2`.

O normalizador compartilhado (`src/egress/openvpn_conf.py`, o mesmo do `scripts/import_ovpn.py`) força
`proto tcp`/porta `443`, remove diretivas de script/plugin/up/down e preserva blocos inline (`<ca>`, `<cert>`, `<key>`,
`<tls-auth>`). Ao aplicar, o broker grava `gw-N.ovpn` + `gw-N.auth` (600) + `gw-N.geo.yaml`, remove o `.wg.conf`
antigo e o supervisor recarrega: o OpenVPN sai pelo SOCKS5 do `tor-core` (VPN sobre Tor; o provedor vê um exit Tor,
não seu IP real).

## 3. Proxies SOCKS5 estáticos (plano proxy/TCP)

Em **Conexões VPN → Proxies SOCKS5 estáticos**:
- Nome (identificador, `[a-z0-9][a-z0-9_.-]{0,40}`), host/IP, porta, usuário/senha (opcionais) e país/cidade/rótulo opcionais.
- **Salvar proxy** grava `configs/static_egress/proxies.yaml` (chmod 600, gitignored; o arquivo é montado rw nos brokers) e
  recarrega a lista na hora — o proxy aparece no seletor **Egress** da sessão proxy com a localização cadastrada.
- Em edição, o nome fica bloqueado e **senha em branco mantém a atual**; a API/lista nunca exibe a senha.
- Excluir remove o proxy do YAML (sessões existentes que o usam deixam de conectar).

O proxy vê o seu IP real; use somente servidores próprios/confiáveis. Suporta apenas TCP (UDP/ICMP/raw continuam
exigindo L3). Escolha de saída por país/continente/cidade funciona com os metadados cadastrados (ver
[`EXIT_SELECTION.md`](EXIT_SELECTION.md)).

## 4. API usada pelo dashboard (admin)

```bash
WT=$(grep '^WEB_TOKEN=' .env | cut -d= -f2-)
# perfis VPN (metadados; nunca config/senha)
curl -sS -H "X-Admin-Token: $WT" http://127.0.0.1:8088/api/vpn/profiles
# criar perfil WireGuard (config = conteúdo do .conf)
curl -sS -X POST -H "X-Admin-Token: $WT" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg cfg "$(cat perfil.conf)" '{name:"Mullvad DE",type:"wireguard",config:$cfg,country:"DE",city:"Frankfurt"}')" \
  http://127.0.0.1:8088/api/vpn/profiles
# aplicar no gateway / remover (lockdown)
curl -sS -X PUT -H "X-Admin-Token: $WT" -H 'Content-Type: application/json' \
  -d '{"profile_id":"vp-xxxxxxxx"}' http://127.0.0.1:8088/api/vpn/gateways/gw-1/profile
curl -sS -X DELETE -H "X-Admin-Token: $WT" http://127.0.0.1:8088/api/vpn/gateways/gw-1/profile
# proxies estáticos
curl -sS -H "X-Admin-Token: $WT" http://127.0.0.1:8088/api/static-egress
curl -sS -X PUT -H "X-Admin-Token: $WT" -H 'Content-Type: application/json' \
  -d '{"host":"203.0.113.10","port":1080,"username":"u","password":"p","country":"DE","city":"Frankfurt"}' \
  http://127.0.0.1:8088/api/static-egress/proxies/cliente-de
curl -sS -X DELETE -H "X-Admin-Token: $WT" http://127.0.0.1:8088/api/static-egress/proxies/cliente-de
```

Eventos de auditoria (sem segredos): `vpn_profile_create/update/delete/apply/detach`, `static_egress_update/delete`.

## 5. Arquivos e permissões

- `configs/vpn/active/profiles.json` — biblioteca de perfis (config + credenciais; 600; gitignored).
- `configs/vpn/active/gw-N.wg.conf` **ou** `gw-N.ovpn`+`gw-N.auth` — perfil ativo do gateway (600).
- `configs/vpn/active/gw-N.geo.yaml` — localização do gateway (lida pelo broker para escolha de saída).
- `configs/vpn/active/gw-N.reload` — marcador de recarga observado pelo supervisor (não é segredo).
- `configs/static_egress/proxies.yaml` — proxies SOCKS5 (600; gitignored).

No Docker Desktop (macOS/Windows) os bind mounts rw funcionam como em `policy/`. Em Linux, garanta que o uid do
container (`10001`) possa escrever nessas pastas: `sudo chown -R 10001:10001 configs/vpn/active configs/static_egress`
(e mantenha as permissões dos arquivos em 600). Os scripts de CLI (`import_wireguard.py`, `import_ovpn.py`) continuam
funcionando; ao alterar arquivos por fora do dashboard, o supervisor detecta e recarrega o gateway automaticamente.

## 6. Limitações

- Dois slots de gateway (`gw-1`/`gw-2`) no compose atual; a biblioteca pode guardar vários perfis e você alterna qual
  está aplicado em cada slot (rotação L3 usa os gateways ativos).
- O perfil OpenVPN precisa ser TCP/443 (VPN sobre Tor); provedores só-UDP não funcionam nesse modo (use WireGuard).
- O supervisor reinicia o túnel ao trocar de perfil: sessões L3 em uso podem falhar durante a troca (~5–20 s até o
  handshake); o kill switch permanece ativo o tempo todo.
- O broker não tem Docker socket; a recarga é feita pelo supervisor dentro do container do gateway via arquivos
  compartilhados. Se o gateway for parado, o perfil fica salvo e é aplicado no próximo start.
