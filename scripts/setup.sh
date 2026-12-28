#!/usr/bin/env bash
# Bootstrap idempotente do VExShade para um clone novo:
#  - cria .env a partir de .env.example com tokens fortes (chmod 600);
#  - cria policy/scope.yaml em modo NEGA TUDO se ainda não existir;
#  - cria diretórios de bind mount necessários;
#  - no Linux, ajusta o dono dos diretórios graváveis pelo broker (uid/gid 10001 do container).
# Não sobrescreve .env nem policy/scope.yaml existentes. Nunca imprime segredos.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NO_CHOWN=0
for arg in "$@"; do
  case "$arg" in
    --no-chown) NO_CHOWN=1 ;;
    -h|--help)
      cat <<'EOF'
Uso: ./scripts/setup.sh [--no-chown]

  --no-chown   não tenta ajustar permissões no Linux (útil em CI/ambientes gerenciados)
  -h, --help   mostra esta ajuda

O script é idempotente: preserva .env e policy/scope.yaml existentes.
EOF
      exit 0
      ;;
    *)
      echo "argumento desconhecido: $arg (use --help)" >&2
      exit 2
      ;;
  esac
done

ENV_FILE="$ROOT/.env"
ENV_EXAMPLE="$ROOT/.env.example"
SCOPE_FILE="$ROOT/policy/scope.yaml"
SCOPE_EXAMPLE="$ROOT/policy/scope.example.yaml"

if [ ! -f "$ENV_EXAMPLE" ]; then
  echo "erro: .env.example não encontrado em $ROOT" >&2
  exit 1
fi

gen_hex() {
  local n="${1:-24}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$n"
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))" "$n"
    return
  fi
  # fallback POSIX: n bytes aleatórios em hex (2*n caracteres)
  head -c "$n" /dev/urandom | od -An -tx1 | tr -d ' \n'
  echo
}

get_env() {
  awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE"
}

set_env() {
  local key="$1" value="$2" tmp
  tmp="${ENV_FILE}.tmp.$$"
  awk -v k="$key" -v v="$value" 'BEGIN { FS = OFS = "=" } $1 == k { $0 = k "=" v; found = 1 } { print } END { if (!found) print k "=" v }' "$ENV_FILE" > "$tmp"
  chmod 600 "$tmp" 2>/dev/null || true
  mv "$tmp" "$ENV_FILE"
}

# 1) diretórios usados por bind mounts rw
mkdir -p "$ROOT/policy" "$ROOT/configs/vpn/active" "$ROOT/configs/static_egress"

# 2) .env (nunca sobrescreve)
if [ ! -f "$ENV_FILE" ]; then
  cp "$ENV_EXAMPLE" "$ENV_FILE"
  chmod 600 "$ENV_FILE" 2>/dev/null || true
  echo "criado .env a partir de .env.example"
else
  echo ".env existente preservado (nenhum segredo alterado)"
fi

ensure_secret() {
  local key="$1" bytes="$2" current
  current="$(get_env "$key" || true)"
  case "$current" in
    ""|troque-*|changeme*|CHANGE_ME*)
      set_env "$key" "$(gen_hex "$bytes")"
      echo "  $key: gerado token aleatório"
      ;;
    *)
      echo "  $key: mantido (já configurado)"
      ;;
  esac
}

echo "verificando segredos em .env:"
ensure_secret BROKER_TOKEN 24
ensure_secret WEB_TOKEN 24
ensure_secret TOR_CONTROL_PASSWORD 24
ensure_secret REPORT_SIGNING_KEY 32
ensure_secret MCP_AUTH_TOKEN 24
chmod 600 "$ENV_FILE" 2>/dev/null || true

# tokens opcionais de RBAC ficam vazios por padrão (papéis desabilitados); não geramos para evitar surpresa.

# 3) escopo inicial fail-closed (nunca sobrescreve escopo existente)
if [ ! -f "$SCOPE_FILE" ]; then
  cat > "$SCOPE_FILE" <<'YAML'
# Escopo ativo criado pelo scripts/setup.sh em modo NEGA TUDO (fail-closed).
# Adicione alvos públicos autorizados pela aba Escopo do dashboard ou edite este arquivo.
# Exemplo de formato: policy/scope.example.yaml
version: 1
default: deny
allow:
  domains: []
  cidrs: []
rate_limit:
  per_target_rps: 2.0
  burst: 5
YAML
  chmod 644 "$SCOPE_FILE" 2>/dev/null || true
  echo "criado policy/scope.yaml (nega tudo — adicione alvos autorizados depois)"
else
  echo "policy/scope.yaml existente preservado"
fi

# 4) permissões dos bind mounts rw no Linux (broker roda como uid/gid 10001 no container)
if [ "$(uname -s)" = "Linux" ] && [ "$NO_CHOWN" -eq 0 ]; then
  TARGET_UID="${EGRESS_UID:-10001}"
  TARGET_GID="${EGRESS_GID:-10001}"
  echo "Linux detectado: garantindo escrita do broker (uid ${TARGET_UID}) em policy/, configs/vpn/active/ e configs/static_egress/"
  if ! chown -R "${TARGET_UID}:${TARGET_GID}" policy configs/vpn/active configs/static_egress 2>/dev/null; then
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
      sudo chown -R "${TARGET_UID}:${TARGET_GID}" policy configs/vpn/active configs/static_egress || true
    elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
      echo "  (é necessário sudo para ajustar o dono desses diretórios)"
      sudo chown -R "${TARGET_UID}:${TARGET_GID}" policy configs/vpn/active configs/static_egress || \
        echo "AVISO: chown falhou; rode manualmente: sudo chown -R ${TARGET_UID}:${TARGET_GID} policy configs/vpn/active configs/static_egress" >&2
    else
      echo "AVISO: não foi possível ajustar o dono; rode manualmente: sudo chown -R ${TARGET_UID}:${TARGET_GID} policy configs/vpn/active configs/static_egress" >&2
    fi
  fi
fi

WEB_PORT_VAL="$(get_env WEB_PORT || true)"
WEB_PORT_VAL="${WEB_PORT_VAL:-8088}"

cat <<EOF

Setup concluído.

  .env                : configuração local (chmod 600; tokens fortes gerados)
  policy/scope.yaml   : escopo ativo (padrão NEGA TUDO)
  exemplo de escopo   : $SCOPE_EXAMPLE

Próximos passos:
  1. docker compose up -d --build
  2. abra http://127.0.0.1:${WEB_PORT_VAL} e entre com o WEB_TOKEN do .env:
       grep '^WEB_TOKEN=' .env
  3. adicione os alvos públicos autorizados na aba Escopo (ou edite policy/scope.yaml)

Licença: uso não comercial é livre sob LICENSE; uso comercial é exclusivo do titular
(TrueHacking) e exige licença separada — veja COMMERCIAL.md.
EOF
