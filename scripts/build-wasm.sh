#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_DIR}"

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "[build-wasm] ERROR: wasm-bindgen CLI not found. Install matching version from Cargo.lock." >&2
  exit 1
fi

LOCK_VER="$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/"/, "", $3); print $3; exit}' Cargo.lock)"
CLI_VER="$(wasm-bindgen --version | awk '{print $2}')"
if [[ "${LOCK_VER}" != "${CLI_VER}" ]]; then
  echo "[build-wasm] ERROR: version mismatch: Cargo.lock=${LOCK_VER} vs wasm-bindgen CLI=${CLI_VER}" >&2
  exit 1
fi

echo "[build-wasm] Building uarch-wasm (release, wasm32-unknown-unknown)..."
cargo build --release -p uarch-wasm --target wasm32-unknown-unknown

rm -rf web/src/wasm-pkg
mkdir -p web/src/wasm-pkg
wasm-bindgen --target web --out-dir web/src/wasm-pkg target/wasm32-unknown-unknown/release/uarch_wasm.wasm

# Verify oracle solutions/solvers are NOT compiled into the browser WASM bundle
if grep -qa "li s2, 0x2000" web/src/wasm-pkg/uarch_wasm_bg.wasm; then
  echo "[build-wasm] SECURITY ERROR: oracle HARD program leaked into WASM binary!" >&2
  exit 1
fi
for sym in \
  solve_par \
  enumerate_thread_variants \
  "mov32 r0, -2147483648; arsh32 r0, 1" \
  "lddw r0, 0x8000000000000000; mov r1, -1; sdiv r0, r1" \
  "mov r3, 99; mov r0, 10"; do
  if grep -qa "${sym}" web/src/wasm-pkg/uarch_wasm_bg.wasm; then
    echo "[build-wasm] SECURITY ERROR: oracle secret '${sym}' leaked into WASM binary!" >&2
    exit 1
  fi
done

WASM_BYTES="$(stat -c '%s' web/src/wasm-pkg/uarch_wasm_bg.wasm)"
echo "[build-wasm] OK: web/src/wasm-pkg/uarch_wasm_bg.wasm (${WASM_BYTES} bytes, HARD/solve_par/witnesses absent, version=${CLI_VER})"
