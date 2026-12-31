#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BIN=""
if [ -x "$ROOT_DIR/devhub" ]; then
  BIN="$ROOT_DIR/devhub"
elif [ -x "$ROOT_DIR/target/release/devhub" ]; then
  BIN="$ROOT_DIR/target/release/devhub"
elif command -v cargo >/dev/null 2>&1; then
  echo "Building DevHub release binary..."
  cargo build --release
  BIN="$ROOT_DIR/target/release/devhub"
else
  echo "DevHub binary not found and cargo is unavailable. Please build with 'cargo build --release' first." >&2
  exit 1
fi

mkdir -p "$ROOT_DIR/certs"
if [ ! -f "$ROOT_DIR/certs/localhost.pem" ] && [ ! -f "$ROOT_DIR/certs/localhost-key.pem" ]; then
  "$BIN" generate-cert --directory "$ROOT_DIR/certs"
fi
if [ ! -f "$ROOT_DIR/certs/login-private-key.pem" ]; then
  "$BIN" generate-login-key --output "$ROOT_DIR/certs/login-private-key.pem"
fi

exec "$BIN" --config "$ROOT_DIR/config.json" --db "$ROOT_DIR/project.db" --static-root "$ROOT_DIR" "$@"
