import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { dispatch, initSync } from "../web/src/wasm-pkg/uarch_wasm.js";

const repoDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const wasmBytes = readFileSync(resolve(repoDir, "web/src/wasm-pkg/uarch_wasm_bg.wasm"));
const mod = new WebAssembly.Module(wasmBytes);
initSync({ module: mod });

const refJson = JSON.parse(readFileSync(resolve(repoDir, "reference/jit_rules.json"), "utf8"));

let nextId = 1;
function call(lab, op, payload = {}) {
  const id = nextId++;
  const raw = dispatch(JSON.stringify({ id, lab, op, payload }));
  const resp = JSON.parse(raw);
  assert.equal(resp.id, id, `response id mismatch for ${lab}:${op}`);
  return resp;
}

const t0 = performance.now();
let checks = 0;

// 1. jit:levels (verify no witness leaks)
const levelsResp = call("jit", "levels");
assert.equal(levelsResp.ok, true);
assert.equal(levelsResp.data.levels.length, 8);
assert.equal(levelsResp.data.init_regs[0], "0x1111111111111111");
assert.equal(levelsResp.data.init_regs[10], "0x000000007fff0000");
for (const lvl of levelsResp.data.levels) {
  assert.equal("witness" in lvl, false, `witness leaked in jit:levels for ${lvl.id}`);
}
checks++;

// 2. jit:attack on L1..L8 with reference witnesses (verify 64-bit hex precision & DE traps)
const expectedMutants = [
  ["L1", 54720, 13500, [0], null],
  ["L2", 54720, 9290, [0], null],
  ["L3", 54720, 48310, [4], null],
  ["L4", 54720, 47079, [3], null],
  ["L5", 54720, 1700, [0], null],
  ["L6", 52080, 15190, [0], null],
  ["L7", 54720, 4340, [], "DE"],
  ["L8", 54720, 100, [], "DE"],
];

for (const [lid, expTotal, expFail, expDiff, expTrap] of expectedMutants) {
  const m = refJson.mutants[lid];
  const atk = call("jit", "attack", { level: lid, source: m.witness });
  assert.equal(atk.ok, true, `${lid} attack failed: ${JSON.stringify(atk.error)}`);
  assert.equal(atk.data.passed, true, `${lid} expected attack pass`);
  assert.equal(atk.data.good_report.diverged, false, `${lid} good JIT diverged`);
  assert.equal(atk.data.mutant_report.diverged, true, `${lid} mutant JIT did not diverge`);
  assert.deepEqual(atk.data.mutant_report.diff_regs, expDiff, `${lid} diff_regs`);
  if (expTrap) {
    assert.equal(atk.data.mutant_report.jit_outcome.kind, "trap");
    assert.equal(atk.data.mutant_report.jit_outcome.value, expTrap);
  } else {
    assert.equal(atk.data.mutant_report.jit_outcome.kind, "regs");
    assert.match(atk.data.mutant_report.jit_outcome.value[0], /^0x[0-9a-f]{16}$/);
  }
  checks++;

  // 3. Chunked fix_slice sweep on mutated rule body
  let total = 0;
  let failing = 0;
  for (let dStart = 0; dStart < 10; dStart += 2) {
    const sl = call("jit", "fix_slice", {
      level: lid,
      rule_lines: m.body,
      d_start: dStart,
      d_end: dStart + 2,
      stop_first: false,
    });
    assert.equal(sl.ok, true, `${lid} slice error: ${JSON.stringify(sl.error)}`);
    total += sl.data.total;
    failing += sl.data.failing;
  }
  assert.equal(total, expTotal, `${lid} corpus total`);
  assert.equal(failing, expFail, `${lid} failing count`);
  checks++;
}

// 4. Verify exact 64-bit hex strings (no JS float precision loss!)
const a1 = call("jit", "attack", { level: "L1", source: "mov32 r0, -1" });
assert.equal(a1.data.mutant_report.interp_regs[0], "0x00000000ffffffff");
assert.equal(a1.data.mutant_report.jit_outcome.value[0], "0xffffffffffffffff");
const a8 = call("jit", "attack", {
  level: "L8",
  source: "lddw r0, 0x8000000000000000; mov r1, -1; sdiv r0, r1",
});
assert.equal(a8.data.mutant_report.interp_regs[0], "0x8000000000000000");
checks++;

// 5. Repaired L1 and L6 pass full corpus with 0 failures
for (const [lid, body] of [
  ["L1", ["mov32 {dst}, {src}"]],
  ["L6", ["movsx8_32 {dst}, {src}"]],
]) {
  const fix = call("jit", "fix", { level: lid, rule_lines: body });
  assert.equal(fix.ok, true);
  assert.equal(fix.data.passed, true);
  assert.equal(fix.data.failing, 0);
  checks++;
}

// 6. Negative static validation tests
const badR10 = call("jit", "attack", { level: "L1", source: "mov r10, 1" });
assert.equal(badR10.ok, false);
assert.match(badR10.error.message, /r10 is read-only/);
checks++;

const badBack = call("jit", "fix_validate", {
  level: "L1",
  rule_lines: ["L:", "mov64 rax, rax", "jmp L"],
});
assert.equal(badBack.ok, false);
assert.match(badBack.error.message, /forward-only/);
checks++;

const badSelf = call("jit", "fix_validate", {
  level: "L1",
  rule_lines: ["L:", "jmp L"],
});
assert.equal(badSelf.ok, false);
assert.match(badSelf.error.message, /forward-only/);
checks++;

const badOp = call("jit", "fix_validate", {
  level: "L1",
  rule_lines: ["syscall"],
});
assert.equal(badOp.ok, false);
assert.match(badOp.error.message, /unknown T86 opcode/);
checks++;

// 7. Regression check for idiv32 i64::MIN / -1 Trap::De guard (no WASM panic)
const idiv32Guard = call("jit", "fix_slice", {
  level: "L7",
  rule_lines: [
    "movi64 rdx, 0x80000000",
    "movi64 rax, 0",
    "movi64 r10, -1",
    "idiv32 r10",
  ],
  d_start: 0,
  d_end: 1,
  stop_first: true,
});
assert.equal(idiv32Guard.ok, true);
assert.equal(idiv32Guard.data.failing, 1);
assert.equal(idiv32Guard.data.first_failure.jit_outcome.kind, "trap");
assert.equal(idiv32Guard.data.first_failure.jit_outcome.value, "DE");
checks++;

const totalMs = (performance.now() - t0).toFixed(2);
console.log(`JIT WASM VERIFY PASSED: ${checks}/${checks} checks in ${totalMs} ms (wasm=${wasmBytes.length} bytes)`);
