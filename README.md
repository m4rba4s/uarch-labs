# uarch-labs

Zero-backend Rust/WASM security workbench uniting three deterministic microarchitecture and compiler verification labs:

1. **Glitch Arena** — Fault injection (`SKIP` + single-bit `FLIP`) against a 32-bit RISC-V subset boot verifier (Red & Blue modes, 3 levels, 32-bit flip inspector).
2. **Barrier Golf** — Weak memory ordering (`SC` / `TSO` / `WEAK`), 16 litmus tests, and minimal barrier placement across `MP`, `SB`, `RING`, and `SEQLOCK`.
3. **JIT Liar** — Differential eBPF-to-T86 JIT bug hunting across 8 mutated lowering rules (`L1`–`L8`), static forward-only rule validation, and a 1.79M-case deterministic corpus.

## Quick Start

```bash
# Local dev server (serves strict CSP headers)
cd web && npm install && npm run dev

# Rebuild WASM (requires matching wasm-bindgen version from Cargo.lock)
./scripts/build-wasm.sh

# Run full verification battery (tests, clippy, CLI oracles, benchmarks, Python diffs, WASM checks)
./scripts/verify-all.sh
```

## Verified Control Numbers & Measured Throughput

All numbers verified against the read-only Python oracles in `reference/` on Linux x86_64 (`uarch-cli --release`):

### Glitch Arena (`crates/glitch-core`)
- **8/8** exact oracle matches (`vuln`, `naive_double_branch`, `two_pass_shared_ptrs`, `hardened` across vectors `A` and `B`).
- **2,016/2,016** cross-language differential checks (`scripts/diff_glitch_oracle.py`).
- Throughput (`uarch-cli glitch-bench`):
  - `VULN_L3`: `83,412` runs in `45.13 ms` (**~1.85M runs/s**)
  - `HARD_L3`: `45,678` runs in `14.64 ms` (**~3.12M runs/s**)

### Barrier Golf (`crates/barrier-core`)
- **12/12** level/model explorations (`SC`, `TSO`, `WEAK`), **8/8** optimal `PAR` scores, **16/16** litmus verdicts.
- **672/672** cross-language differential checks (`scripts/diff_barrier_oracle.py`, full canonical outcome sets).
- Throughput (`uarch-cli barrier-bench`):
  - `SEQLOCK_WEAK_x100`: `105,000` states in `64.18 ms` (**~1.64M states/s**)
  - `SEQLOCK_PAR_SOLVE`: `3,718.02 ms` (`PAR=10`, 1 optimal solution)

### JIT Liar (`crates/jit-core`)
- **35/35** lowering rules pass `1,793,040` test cases with `0` failures.
- **8/8** mutants (`L1`–`L8`) match exact corpus & failure counts (`435,120` mutant cases, **`139,509`** total failures):
  - `L1` `mov.32`: `13,500 / 54,720`
  - `L2` `arsh.32`: `9,290 / 54,720`
  - `L3` `lsh.64`: `48,310 / 54,720`
  - `L4` `div.64`: `47,079 / 54,720`
  - `L5` `mod.32`: `1,700 / 54,720`
  - `L6` `movsx8_32.32`: `15,190 / 52,080`
  - `L7` `div.32`: `4,340 / 54,720` (`TRAP(DE)`)
  - `L8` `sdiv.64`: `100 / 54,720` (`TRAP(DE)`)
- **1,224/1,224** cross-language differential checks (`scripts/diff_jit_oracle.py`).
- Throughput (`uarch-cli jit-bench`):
  - `JIT_GOOD_35_RULES`: `1,793,040` cases in `86.64 ms` (**~20.7M cases/s**)
  - `JIT_MUTANTS_L1_L8`: `435,120` cases in `24.30 ms` (**~17.9M cases/s**)

## Repository Layout

- `reference/` — Read-only Python reference oracles (`glitch.py`, `barrier.py`, `litmus.py`, `jit.py`, `jit_rules.json`). **Never modify.**
- `crates/glitch-core/` — Pure Rust RV32I subset VM & fault verifier (`oracle-programs` gates reference solutions).
- `crates/barrier-core/` — Pure Rust `SC`/`TSO`/`WEAK` BFS explorer & litmus suite (`oracle-solver` gates `solve_par`).
- `crates/jit-core/` — Pure Rust eBPF subset interpreter, T86 VM, static forward-only rule verifier (`oracle-solutions` gates mutant witnesses).
- `crates/wasm/` — Single `wasm-bindgen` JSON envelope entrypoint (no oracle secrets compiled in).
- `crates/cli/` — Terminal oracle runner, JSONL diff harness endpoints, and benchmarks.
- `web/` — Zero-framework TypeScript + Vite frontend running WASM inside a dedicated Web Worker.
- `scripts/` — `build-wasm.sh`, `verify-all.sh`, differential Python↔Rust harnesses, and Node WASM verifiers.

## Security Architecture

- `unsafe_code = "forbid"` workspace-wide; zero panics on user input (including `idiv32`/`idiv64` signed overflow guards and forward-only rule DAG validation).
- Deterministic cores: no wall-clock time, randomness, or `HashMap` iteration order in outputs.
- Oracle leak gating: `HARD` (Glitch), `solve_par` / `enumerate_thread_variants` (Barrier), and JIT mutant `witness` strings are feature-gated out of `uarch-wasm` and checked post-build by `scripts/build-wasm.sh`.
- Strict CSP served via HTTP headers (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; worker-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`). `assetsInlineLimit: 0`, zero inline scripts/styles, zero `eval`.
- Subpath-portable Vite build (`base: "./"`), deployed standalone or under `/labs/uarch/`.
- Client-side persistence uses `localStorage` keys `lab.glitch.v1`, `lab.barrier.v1`, and `lab.jit.v1`.

## What It Does Not Do / Known Limitations

- **Educational `WEAK` memory model:** Barrier Golf's `WEAK` semantics is a clean, deterministic teaching model and has **not** been formally cross-checked against `herd7` or full ARMv8/RISC-V axiomatic specifications.
- **Subset ISAs, not silicon or kernel execution:** Glitch Arena simulates a single-cycle RV32I subset; JIT Liar targets a virtual T86 machine with 35 arithmetic/movsx rules (no control flow, memory loads/stores, or kernel verifier).
- **Single-fault model only:** Glitch Arena explores single `SKIP` and single-bit `FLIP` faults; multi-fault double-glitching and analog EM/voltage physics are out of scope.
- **Bounded search:** Barrier Golf stops BFS at `DEFAULT_MAX_STATES`; JIT Liar verifies rules over the fixed 24-value/11-immediate corpus rather than SMT equivalence proofs.

## License

[MIT](LICENSE)
