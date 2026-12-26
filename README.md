# uarch-labs

Zero-backend Rust/WASM workbench for three low-level security labs:

1. **Glitch Arena** — Fault injection (`SKIP` + single-bit `FLIP`) on a 32-bit RISC-V subset boot verifier (Red & Blue modes).
2. **Barrier Golf** — Weak memory ordering (`SC` / `TSO` / `WEAK`), 16 litmus tests, and minimal barrier placement.
3. **JIT Liar** — Differential eBPF-to-T86 JIT bug hunting with static rule verification and corpus testing.

## Layout

- `reference/` — Read-only Python reference oracles (`glitch.py`, `barrier.py`, `litmus.py`, `jit.py`, `jit_rules.json`). **Never modify.**
- `crates/glitch-core/` — Pure Rust core for Glitch Arena (no WASM).
- `crates/barrier-core/` — Pure Rust core for Barrier Golf (no WASM).
- `crates/jit-core/` — Pure Rust core for JIT Liar (no WASM).
- `crates/wasm/` — Single `wasm-bindgen` JSON envelope entrypoint.
- `crates/cli/` — Terminal runner for checking reference numbers.
- `web/` — TypeScript + Vite frontend (no UI framework, strict CSP, Web Worker execution).

## Allowed Dependencies

- Rust: `serde`, `serde_json`, `wasm-bindgen`
- Web: `vite`, `typescript`

## Engineering Rules

- `unsafe_code = "forbid"` workspace-wide; no panics on user input.
- Deterministic cores (no wall-clock time, randomness, or `HashMap` iteration order in outputs).
- Strict CSP served via HTTP headers (`assetsInlineLimit: 0`, zero inline scripts/styles, zero `eval`).
- `reference/` stays untouched (`git diff reference/` must stay empty).

## Roadmap

- **Stage 0 (done):** Reference oracles verified, Cargo workspace + Vite/TS skeleton ready.
- **Glitch Arena:** Stage 1 (Core + CLI) → Stage 2 (WASM + Worker) → Stage 3 (UI) → Stage 4 (Fuzz / Robustness).
- **Barrier Golf:** Stage 1 → Stage 2 → Stage 3 → Stage 4.
- **JIT Liar:** Stage 1 → Stage 2 → Stage 3 → Stage 4.

## License

[MIT](LICENSE)
