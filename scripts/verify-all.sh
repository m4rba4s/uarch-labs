#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_DIR}"

echo "[verify-all] 1/5 Cargo tests (workspace + oracle features) & clippy..."
cargo test --workspace --release
cargo test -p barrier-core --release --features oracle-solver
cargo test -p jit-core --release --features oracle-solutions
cargo clippy --workspace --all-targets -- -D warnings

echo "[verify-all] 2/5 Release CLI build, oracle suites & benchmarks..."
cargo build --release -p uarch-cli
./target/release/uarch-cli glitch
./target/release/uarch-cli glitch-bench
./target/release/uarch-cli barrier
./target/release/uarch-cli barrier-bench
./target/release/uarch-cli jit
./target/release/uarch-cli jit-bench

echo "[verify-all] 3/5 Cross-language Python <-> Rust differential oracles..."
python3 scripts/diff_glitch_oracle.py
python3 scripts/diff_barrier_oracle.py
python3 scripts/diff_jit_oracle.py

echo "[verify-all] 4/5 WASM bundle verifiers..."
node scripts/verify_barrier_wasm.mjs
node scripts/verify_jit_wasm.mjs

echo "[verify-all] 5/5 Reference & hygiene checks..."
test ! -e reference/__pycache__
git diff --exit-code reference/

echo "[verify-all] ALL CHECKS PASSED."
