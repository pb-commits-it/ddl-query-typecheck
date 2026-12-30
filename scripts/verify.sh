#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ROOT="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
REL_BIN="$TARGET_ROOT/release/ddl-query-typecheck"

MSRV_TMP=""
cleanup() {
  if [ -n "$MSRV_TMP" ] && [ -d "$MSRV_TMP" ]; then
    rm -rf "$MSRV_TMP"
  fi
}
trap cleanup EXIT

echo "=== [1/10] cargo fmt --check ==="
cargo fmt --check

echo "=== [2/10] cargo clippy --all-targets --locked --offline -- -D warnings ==="
cargo clippy --all-targets --locked --offline -- -D warnings

echo "=== [3/10] cargo test --locked --offline ==="
cargo test --locked --offline

echo "=== [4/10] cargo build --release --locked --offline ==="
cargo build --release --locked --offline

echo "=== [5/10] MSRV 1.85.0 test & release build ==="
MSRV_BIN=""
HAS_MSRV=0
if command -v rustup >/dev/null 2>&1; then
  TC_LIST="$(rustup toolchain list)"
  case "$TC_LIST" in
    *1.85.0*)
      HAS_MSRV=1
      ;;
  esac
fi

if [ "$HAS_MSRV" -eq 1 ]; then
  MSRV_TMP="$(mktemp -d /tmp/dqt-msrv-verify.XXXXXX)"
  CARGO_TARGET_DIR="$MSRV_TMP" cargo +1.85.0 test --locked --offline
  CARGO_TARGET_DIR="$MSRV_TMP" cargo +1.85.0 build --release --locked --offline
  MSRV_BIN="$MSRV_TMP/release/ddl-query-typecheck"
elif [ "${REQUIRE_MSRV:-0}" = "1" ]; then
  echo "FAIL: REQUIRE_MSRV=1 set, but rustup toolchain 1.85.0 is not installed" >&2
  exit 1
else
  echo "SKIP: rustup toolchain 1.85.0 not installed (set REQUIRE_MSRV=1 to require)"
fi

echo "=== [6/10] Frozen v0.1 black-box contract suite ==="
python3 -I -B tests/contract.py --bin "$REL_BIN"
if [ -n "$MSRV_BIN" ]; then
  python3 -I -B tests/contract.py --bin "$MSRV_BIN"
fi

echo "=== [7/10] v0.2 contract & PostgreSQL 14+ witness oracle ==="
python3 -I -B tests/v2_contract.py --bin "$REL_BIN"
if [ -n "$MSRV_BIN" ]; then
  python3 -I -B tests/v2_contract.py --bin "$MSRV_BIN"
fi

echo "=== [8/10] v0.2 adversarial anti-DoS torture suite ==="
python3 -I -B tests/v2_fuzz.py --bin "$REL_BIN"

echo "=== [9/10] Offline repository hygiene & AST zero-assert guard ==="
if [ "${STRICT_PUBLIC:-0}" = "1" ]; then
  python3 -I -B tests/hygiene.py --repo "$REPO_ROOT" --bin "$REL_BIN" --strict-public
else
  python3 -I -B tests/hygiene.py --repo "$REPO_ROOT" --bin "$REL_BIN"
fi

echo "=== [10/10] Deterministic benchmark smoke verification ==="
python3 -I -B scripts/bench.py --bin "$REL_BIN" --smoke

echo "PASS scripts/verify.sh (offline, zero external crates)"
