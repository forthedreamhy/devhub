#!/usr/bin/env bash
set -euo pipefail

echo "[devhub env-setup] Starting cloud environment setup (Rust + Python/Node baseline)..."

run_privileged() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo "$@"
  else
    return 1
  fi
}

# 1. Ensure C compiler/linker, pkg-config, and curl exist for Rust & native crate builds
if ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "[devhub env-setup] Installing build-essential, pkg-config, and curl..."
    run_privileged apt-get update -qq || true
    run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      build-essential pkg-config curl ca-certificates || true
  fi
fi

# 2. Install Rust stable toolchain (rustc, cargo, clippy, rustfmt) via rustup if missing
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export PATH="$CARGO_HOME/bin:$PATH"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[devhub env-setup] Installing Rust stable toolchain via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile default --default-toolchain stable --component clippy,rustfmt
else
  echo "[devhub env-setup] Rust already present: $(rustc --version)"
  if command -v rustup >/dev/null 2>&1; then
    rustup component add clippy rustfmt >/dev/null 2>&1 || true
  fi
fi

# Persist Cargo PATH for login and interactive shells
for rc in "$HOME/.profile" "$HOME/.bashrc"; do
  if [ -f "$CARGO_HOME/env" ] && ! grep -qs '\.cargo/env' "$rc" 2>/dev/null; then
    printf '\n[ -f "%s/env" ] && . "%s/env"\n' "$CARGO_HOME" "$CARGO_HOME" >> "$rc"
  fi
done

# Symlink rustup/cargo proxies into /usr/local/bin when possible so non-interactive shells find them directly
if [ -d "$CARGO_HOME/bin" ]; then
  for bin in rustup rustc cargo rustfmt cargo-fmt cargo-clippy clippy-driver; do
    if [ -x "$CARGO_HOME/bin/$bin" ] && [ ! -e "/usr/local/bin/$bin" ]; then
      if [ -w /usr/local/bin ]; then
        ln -sf "$CARGO_HOME/bin/$bin" "/usr/local/bin/$bin"
      else
        run_privileged ln -sf "$CARGO_HOME/bin/$bin" "/usr/local/bin/$bin" || true
      fi
    fi
  done
fi

# 3. Prepare Python virtual environment for legacy Python reference tests
if command -v python3 >/dev/null 2>&1; then
  if [ ! -x .venv/bin/python ] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
    rm -rf .venv
    echo "[devhub env-setup] Creating .venv for Python baseline tests..."
    python3 -m venv .venv || rm -rf .venv
  fi
  if [ -x .venv/bin/python ] && .venv/bin/python -m pip --version >/dev/null 2>&1; then
    echo "[devhub env-setup] Installing requirements.txt into .venv..."
    .venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
  elif command -v uv >/dev/null 2>&1; then
    echo "[devhub env-setup] Creating .venv with uv..."
    rm -rf .venv
    uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt
  else
    echo "[devhub env-setup] Fallback: installing requirements.txt for user Python..."
    python3 -m pip install --quiet --user --break-system-packages -r requirements.txt \
      || python3 -m pip install --quiet --user -r requirements.txt || true
  fi
fi

# 4. Pre-fetch Cargo crates once Cargo.toml exists
if [ -f Cargo.toml ]; then
  echo "[devhub env-setup] Pre-fetching Cargo dependencies..."
  cargo fetch
fi

echo "[devhub env-setup] Toolchain summary:"
rustc --version
cargo --version
cargo clippy --version || true
rustfmt --version || true
if [ -x .venv/bin/python ]; then
  .venv/bin/python --version
  .venv/bin/python -c "import cryptography; print('cryptography', cryptography.__version__)" || true
elif command -v python3 >/dev/null 2>&1; then
  python3 --version
fi
if command -v node >/dev/null 2>&1; then
  node --version
else
  echo "node: not installed"
fi
echo "[devhub env-setup] Done."
