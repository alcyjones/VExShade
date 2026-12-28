# Contributing to VExShade

🌐 **Language:** **English** · [Português](CONTRIBUTING.pt-BR.md)

Thank you for your interest in contributing! The project is maintained by **TrueHacking** and distributed under the
**VExShade Non-Commercial License 1.0** (see [`LICENSE`](LICENSE) and [`COMMERCIAL.md`](COMMERCIAL.md)). Contributions are
welcome as long as they follow the terms below.

## Before you start

- Read [`SECURITY.md`](SECURITY.md) and never include secrets, `.env`, real VPN profiles, proxy credentials, client
  scopes/logs or personal data in issues, commits or PRs. Use only public examples (`example.com`, documentation ranges
  such as `93.184.216.0/24` or `203.0.113.0/24` when the test accepts them).
- VExShade is a tool for **authorized pentests and research**. Do not open issues asking for help attacking targets without
  authorization.
- For vulnerabilities, follow [`SECURITY.md`](SECURITY.md) (private report); do not open a public issue.

## Development environment

Requirements: Python 3.11+ (3.12 recommended), Docker + Compose v2 and Node.js (only to check dashboard JS syntax).

```bash
# 1) prepare local configs (idempotent; never overwrites existing .env/scope)
./scripts/setup.sh

# 2) start the stack (optional for development)
docker compose up -d --build
```

### Tests

With no host dependencies (recommended):

```bash
docker run --rm -v "$PWD":/app -w /app python:3.12-slim-bookworm \
  sh -c "pip install -q pyyaml 'httpx[socks]' pytest cryptography fastapi pydantic && PYTHONPATH=src python -m pytest -q"
```

Or in a local virtualenv (installs all dependencies, including `fastmcp` for MCP governance tests):

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
```

### Validations used in CI

```bash
# embedded dashboard JS syntax (English and Portuguese templates)
for f in index.html index.pt.html; do
  node -e "const fs=require('fs');const h=fs.readFileSync('src/egress/web/templates/$f','utf8');const m=h.match(/<script>([\s\S]*)<\/script>/);fs.writeFileSync('/tmp/egress_web_check.js',m[1]);" \
    && node --check /tmp/egress_web_check.js
done
rm -f /tmp/egress_web_check.js

# setup script syntax
bash -n scripts/setup.sh

# Compose (all profiles)
BROKER_TOKEN=x WEB_TOKEN=y docker compose -f docker-compose.yml -f docker-compose.artex.yml \
  --profile vpn --profile mcp-http --profile gw-extra --profile ha config -q
```

The workflow in `.github/workflows/ci.yml` runs these checks (and the `app` image build) on every push/PR.

## Code guidelines

- **Python:** keep the existing style (Python 3.11+, type hints, `from __future__ import annotations`, small testable
  modules, no new dashboard dependencies). Every policy, scope, security or audit rule must have a test in `tests/`.
- **Dashboard:** `src/egress/web/templates/index.html` (English, default) and `index.pt.html` (Portuguese) are single files
  with no build step, no CDN and no framework; vanilla JS + SVG. Preserve the Graphite Pro theme (orange only on
  logo/primary CTA/first KPI/active nav when applicable) and check JS syntax with `node --check`. Always escape HTML
  (`esc()`). **When changing UI text, update both templates** — English first, Portuguese second.
- **Configuration/secrets:** new environment variables must be added to `.env.example`, `docker-compose.yml` and the
  documentation (`README.md`/`README.pt-BR.md` and `docs/`). Never commit real values.
- **MCP:** new tools must be registered in `src/egress/integrations.py` (`MCP_TOOLS`), pass through `_governance(...)`,
  update `tests/test_integrations.py` and the documentation (English first, Portuguese after). Resources/prompts must be
  read-only.
- **Reports/signatures:** keep compatibility with HMAC-SHA256 and the `egress-report/v1` schema; changes to signing/bundle
  require verification tests and tamper checks. Reports default to English and support `lang=pt` for Portuguese.
- **Fail-closed:** never add a fallback to a direct connection, an allowlist bypass or execution outside scope/rate limit
  rules. Scope/policy errors must continue to deny by default.
- **Language:** user-facing product text is **English first, Portuguese second**; internal identifiers remain in English.
  Error messages should be clear for operators.

## Contribution workflow

1. Open an issue (or discuss on an existing one) describing the problem/use case before large changes (new integrations,
   schema changes, new network planes).
2. Fork the repository and create a descriptive branch (`feat/...`, `fix/...`, `docs/...`).
3. Add/update tests and docs; run `pytest`, JS syntax check and `compose config`.
4. Open the PR explaining what changed, how you tested it and risks/limitations. Prefer small, focused PRs.
5. If applicable, sign off your commits (`git commit -s`) indicating DCO compliance.

By submitting a contribution you agree to Section 5 of the [`LICENSE`](LICENSE): your contribution is licensed to the
Copyright Holder under the same project terms and the Copyright Holder may also distribute it under commercial licenses
(see [`COMMERCIAL.md`](COMMERCIAL.md)). You represent that you created the contribution or have the right to license it.

## Code of conduct

Be respectful and technical in discussions. Harassment, discrimination, disclosure of client/third-party data and requests
for unauthorized use are not tolerated. The maintainer may remove content or block accounts that violate these rules or the
license.

## License questions

Non-commercial use is free under the [`LICENSE`](LICENSE). Commercial use, licensing questions and commercial license
requests: see [`COMMERCIAL.md`](COMMERCIAL.md) — only the Copyright Holder (TrueHacking) can grant commercial licenses.
