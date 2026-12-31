#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${DEVHUB_DATA_DIR:-/data}"
CONFIG_PATH="${DEVHUB_CONFIG:-$DATA_DIR/config.json}"
DB_PATH="${DEVHUB_DB_PATH:-$DATA_DIR/project.db}"
STATIC_ROOT="${DEVHUB_STATIC_ROOT:-/app}"
CERT_DIR="$DATA_DIR/certs"

mkdir -p "$DATA_DIR" "$CERT_DIR"

if [ ! -f "$CONFIG_PATH" ]; then
  echo "[devhub] Initializing default config at $CONFIG_PATH"
  cp /app/config.docker.json "$CONFIG_PATH"
fi

if [ ! -f "$CERT_DIR/localhost.pem" ] && [ ! -f "$CERT_DIR/localhost-key.pem" ]; then
  echo "[devhub] Generating self-signed TLS certificate in $CERT_DIR"
  /app/devhub generate-cert --directory "$CERT_DIR"
fi

if [ ! -f "$CERT_DIR/login-private-key.pem" ]; then
  echo "[devhub] Generating RSA-3072 login encryption private key in $CERT_DIR"
  /app/devhub generate-login-key --output "$CERT_DIR/login-private-key.pem"
fi

exec /app/devhub \
  --config "$CONFIG_PATH" \
  --db "$DB_PATH" \
  --static-root "$STATIC_ROOT" \
  "$@"
