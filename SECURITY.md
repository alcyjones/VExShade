# Security policy — VExShade

🌐 **Language:** **English** · [Português](SECURITY.pt-BR.md)

Thank you for helping keep VExShade safe. This document explains how to report vulnerabilities, which versions receive
fixes and which security boundaries you must know when operating the tool.

## Supported versions

| Version | Security support |
|---|---|
| `0.1.x` (current) | Yes |

## How to report a vulnerability

**Do not open a public issue for vulnerabilities.** Use the repository's private GitHub channel:

1. Open **Security → Report a vulnerability** (GitHub Security Advisories / private vulnerability reporting). If this
   feature is not enabled, contact the maintainer through the owner's GitHub profile/organization.
2. Include, when possible:
   - VExShade version/commit and OS/Docker details;
   - impact and exploitation scenario (step by step);
   - minimal proof of concept and/or **redacted** logs;
   - suggested fix, if you have one.

**Never send in issues, PRs, screenshots or public reports:** `.env`, tokens (`BROKER_TOKEN`, `WEB_TOKEN`,
`MCP_AUTH_TOKEN`, `REPORT_SIGNING_KEY`), VPN profiles (`.wg.conf`, `.ovpn`, `.auth`), proxy credentials, real client
`policy/scope.yaml`, `audit.jsonl`, `engagements.json` or any engagement data. For reproduction use example domains/ranges
(`example.com`, `93.184.216.0/24`).

We aim to acknowledge receipt within 3 business days and agree on a fix timeline according to severity. We ask for a
reasonable period before any public disclosure (coordinated disclosure). We do not test third-party infrastructure;
research must use your own local instance.

## Scope of this policy

In scope: the code in this repository (`src/egress`, `images`, `scripts`, `docker-compose*.yml`, web templates and MCP)
and its default configuration.

Out of scope: vulnerabilities in Tor, WireGuard, OpenVPN, Redis, VPN/proxy providers, ARTEX or other third-party
dependencies (report them directly to the responsible projects); attacks on real targets without authorization; social
engineering; volumetric denial of service.

## Security model and known limitations

VExShade is designed for **authorized pentests**, focused on fail-closed behavior and traceability. Important characteristics
(and known limitations):

- **Local ports:** all services (web `8088`, SOCKS5 `1080`, HTTP `8080`, MCP HTTP `8765`, metrics `9109`) are published
  only on `127.0.0.1`. Do not expose them directly to the internet; for remote access use a VPN, SSH tunnel or reverse proxy
  with strong authentication/TLS.
- **Static tokens and RBAC:** the web app uses per-role tokens (admin/operator/viewer) from `.env`, with no native
  OIDC/SSO/MFA. Use long random tokens (`scripts/setup.sh` generates them), rotate on leak and restrict who can access the
  machine/Docker volumes.
- **Broker admin socket:** the broker trusts the `X-Egress-Actor` / `X-Egress-Client` headers sent by web/MCP over the
  Unix socket (`egress_run` volume). Anyone with access to the admin socket or the volume has admin power. Protect the host,
  the Docker daemon and the volume.
- **Secrets at rest:** `.env`, `configs/vpn/active/*`, `configs/static_egress/proxies.yaml`, `policy/engagements.json`,
  `mcp_agents.json` and reports are stored in chmod `600` gitignored files, but are **not encrypted at rest**. Use full-disk
  encryption and host access control; Vault/KMS integration is future work.
- **MCP HTTP:** when `MCP_AUTH_TOKEN` is set, the endpoint requires Bearer; agent tokens have tool allowlists and optional
  human approval. Without auth (local stdio), MCP has no authentication — treat it as a trusted local interface. Never expose
  port `8765`.
- **Report signing:** reports/bundles use HMAC-SHA256 (symmetric key) + Ed25519 (public key from `/api/config`). For
  asymmetric verification with out-of-band trust, pin and distribute the Ed25519 public key separately; HMAC remains
  compatible. External checkpoints (`AUDIT_CHECKPOINT_URL`) are recommended to detect tail truncation of `audit.jsonl`.
- **Containers:** broker/web/MCP run as non-root (`egress`, uid 10001), `read_only`, `cap_drop: [ALL]` and
  `no-new-privileges`; L3 gateways require `NET_ADMIN`/`/dev/net/tun` and the toolbox requires `NET_RAW`/`DAC_OVERRIDE`
  (netns/VPN requirements) — treat them as sensitive components.
- **Linux and bind mounts:** the broker needs write access to `policy/`, `configs/vpn/active/` and
  `configs/static_egress/`. Use `scripts/setup.sh` to fix ownership (uid/gid 10001) on Linux.
- **Anonymity limits:** Tor protects only TCP proxy-plane traffic; WireGuard direct exposes your real IP to the VPN provider;
  static proxies see your real IP; OpenVPN over Tor depends on the Tor circuit. The real IP is never used as a connection
  fallback, but no tool guarantees absolute anonymity.
- **Legal use:** you are responsible for having written authorization for every target, complying with applicable law and the
  terms of service of your VPN/proxy providers and network.

## Recommended operator practices

- Run `scripts/setup.sh` (generates strong tokens and creates a deny-all `policy/scope.yaml` by default).
- Keep `WEB_OPERATOR_TOKEN`/`WEB_VIEWER_TOKEN` separate and enable only the roles you need.
- Configure a dedicated `REPORT_SIGNING_KEY`, store the Ed25519 public key and set `AUDIT_CHECKPOINT_URL` to a destination
  outside the container.
- Use engagement scopes with a validity window (`starts_at`/`ends_at`) and check the **Audit** tab (**Verify integrity** and
  checkpoints) before closing an engagement.
- Keep base images and dependencies updated (`docker compose build --pull`).
- Never use the project to access systems without authorization.
