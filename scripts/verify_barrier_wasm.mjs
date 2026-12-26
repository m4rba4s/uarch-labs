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

// 1. system:ping
const ping = call("system", "ping");
assert.equal(ping.ok, true);
assert.deepEqual(ping.data.labs, ["glitch", "barrier", "jit"]);
checks++;

// 2. barrier:levels
const levelsResp = call("barrier", "levels");
assert.equal(levelsResp.ok, true);
assert.deepEqual(
  levelsResp.data.levels.map((l) => l.id),
  ["MP", "SB", "RING", "SEQLOCK"],
);
assert.deepEqual(levelsResp.data.costs, { st: 3, ld: 3, sy: 6, acq: 2, rel: 2 });
assert.equal(levelsResp.data.max_states, 2_000_000);
checks++;

// 3. barrier:litmus
const lit0 = performance.now();
const litmusResp = call("barrier", "litmus");
const litMs = (performance.now() - lit0).toFixed(2);
assert.equal(litmusResp.ok, true);
assert.equal(litmusResp.data.length, 16);
for (const r of litmusResp.data) {
  assert.equal(r.passed, true, `litmus ${r.name}: expected ${r.expected} got ${r.got}`);
  checks++;
}

// 4. barrier:check unannotated (12 level/model pairs)
const expectedLevels = [
  ["MP", "SC", 12, 2, false, true, null],
  ["MP", "TSO", 12, 2, false, true, null],
  ["MP", "WEAK", 40, 3, true, true, 5],
  ["SB", "SC", 28, 3, false, true, null],
  ["SB", "TSO", 47, 4, true, true, 6],
  ["SB", "WEAK", 64, 4, true, true, 6],
  ["RING", "SC", 31, 3, false, true, null],
  ["RING", "TSO", 37, 3, false, true, null],
  ["RING", "WEAK", 158, 6, true, true, 8],
  ["SEQLOCK", "SC", 89, 3, false, true, null],
  ["SEQLOCK", "TSO", 89, 3, false, true, null],
  ["SEQLOCK", "WEAK", 1050, 9, true, true, 10],
];
for (const [level, model, states, outcomes, violated, canPass, traceLen] of expectedLevels) {
  const resp = call("barrier", "check", { level, model });
  assert.equal(resp.ok, true, `${level}/${model} failed: ${JSON.stringify(resp.error)}`);
  const d = resp.data;
  assert.equal(d.states_explored, states, `${level}/${model} states`);
  assert.equal(d.outcomes, outcomes, `${level}/${model} outcomes`);
  assert.equal(d.violated, violated, `${level}/${model} violated`);
  assert.equal(d.each_thread_can_pass, canPass, `${level}/${model} can_pass`);
  assert.equal(d.truncated, false, `${level}/${model} truncated`);
  assert.equal(d.counterexample ? d.counterexample.trace.length : null, traceLen, `${level}/${model} traceLen`);
  checks++;
}

// 5. barrier:check optimal annotations (5 violated pairs)
const optimal = [
  ["MP", "WEAK", 4, [{ fences: {}, acq_rel: [1] }, { fences: {}, acq_rel: [0] }]],
  ["SB", "TSO", 12, [{ fences: { 1: "sy" }, acq_rel: [] }, { fences: { 1: "sy" }, acq_rel: [] }]],
  ["SB", "WEAK", 8, [{ fences: {}, acq_rel: [0, 1] }, { fences: {}, acq_rel: [0, 1] }]],
  ["RING", "WEAK", 6, [{ fences: {}, acq_rel: [1] }, { fences: {}, acq_rel: [0, 3] }]],
  ["SEQLOCK", "WEAK", 10, [{ fences: { 1: "st" }, acq_rel: [3] }, { fences: { 4: "ld" }, acq_rel: [0] }]],
];
for (const [level, model, par, annotations] of optimal) {
  const resp = call("barrier", "check", { level, model, annotations });
  assert.equal(resp.ok, true, `${level}/${model} optimal failed: ${JSON.stringify(resp.error)}`);
  assert.equal(resp.data.passed, true, `${level}/${model} expected passed=true`);
  assert.equal(resp.data.violated, false, `${level}/${model} expected violated=false`);
  assert.equal(resp.data.cost, par, `${level}/${model} cost`);
  assert.equal(resp.data.par, par, `${level}/${model} par`);
  checks++;
}

// 6. Negative tests via WASM
const badGap = call("barrier", "check", {
  level: "MP",
  model: "WEAK",
  annotations: [{ fences: { 0: "sy" }, acq_rel: [] }, { fences: {}, acq_rel: [] }],
});
assert.equal(badGap.ok, false);
assert.equal(typeof badGap.error.line, "number");
assert.match(badGap.error.message, /invalid fence gap/);
checks++;

const badReq = call("barrier", "check", {
  level: "MP",
  model: "WEAK",
  annotations: [{ fences: {}, acq_rel: [] }, { fences: {}, acq_rel: [1] }],
});
assert.equal(badReq.ok, false);
assert.equal(typeof badReq.error.line, "number");
assert.match(badReq.error.message, /not a load\/store/);
checks++;

const badLvl = call("barrier", "check", { level: "NOPE", model: "WEAK" });
assert.equal(badLvl.ok, false);
assert.equal(typeof badLvl.error.line, "number");
assert.match(badLvl.error.message, /unknown Barrier Golf level/);
checks++;

const trunc = call("barrier", "check", { level: "SEQLOCK", model: "WEAK", max_states: 10 });
assert.equal(trunc.ok, true);
assert.equal(trunc.data.truncated, true);
assert.equal(trunc.data.passed, false);
assert.equal(trunc.data.states_explored, 10);
checks++;

const totalMs = (performance.now() - t0).toFixed(2);
console.log(
  `BARRIER WASM VERIFY PASSED: ${checks}/${checks} checks in ${totalMs} ms (16 litmus in ${litMs} ms, wasm=${wasmBytes.length} bytes)`,
);
