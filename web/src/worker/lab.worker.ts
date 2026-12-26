import initWasm, { dispatch } from "../wasm-pkg/uarch_wasm";
import type { WorkerProgress, WorkerRequest, WorkerResponse } from "./protocol";

interface OutcomeCounts {
  boot: number;
  reject: number;
  crash: number;
  hang: number;
}

interface Bypass {
  vector: string;
  fault: { kind: "skip"; t: number } | { kind: "flip"; t: number; reg: number; bit: number };
  steps: number;
}

interface SliceTask {
  vector: string;
  t: number;
  include_flips: boolean;
  runs: number;
}

interface CheckPrepData {
  level: number;
  static_size: number;
  dynamic_steps_valid_e: number;
  passed_functional: boolean;
  functional_failures: Array<{ kind: string; expected: string; got: string; steps: number }>;
  tasks: SliceTask[];
}

interface VectorSearchResult {
  t: number;
  runs: number;
  skip_bypasses: number;
  flip_bypasses: number;
  counts: OutcomeCounts;
  bypasses: Bypass[];
}

interface CheckResult {
  level: number;
  static_size: number;
  dynamic_steps_valid_e: number;
  passed_functional: boolean;
  functional_failures: Array<{ kind: string; expected: string; got: string; steps: number }>;
  runs: number;
  counts: OutcomeCounts;
  skip_bypasses: number;
  flip_bypasses: number;
  bypasses: Bypass[];
  passed_level: boolean;
}

const SLICE_STEP_COUNT = 6;
const MAX_BYPASSES = 100;

const ctx = self as unknown as DedicatedWorkerGlobalScope;
let readyPromise: Promise<void> | null = null;

function ensureInit(): Promise<void> {
  if (!readyPromise) {
    readyPromise = initWasm().then(() => undefined);
  }
  return readyPromise;
}

function callWasm<T>(id: number, lab: string, op: string, payload: unknown): WorkerResponse<T> {
  const raw = dispatch(JSON.stringify({ id, lab, op, payload }));
  return JSON.parse(raw) as WorkerResponse<T>;
}

function runChunkedGlitchCheck(
  id: number,
  payload: { source?: string; level?: number },
): WorkerResponse<CheckResult> {
  const source = typeof payload.source === "string" ? payload.source : "";
  const level = typeof payload.level === "number" ? payload.level : 0;

  const prepResp = callWasm<CheckPrepData>(id, "glitch", "check_prep", { source, level });
  if (!prepResp.ok || !prepResp.data) {
    return prepResp as unknown as WorkerResponse<CheckResult>;
  }

  const prep = prepResp.data;
  if (!prep.passed_functional) {
    return {
      id,
      ok: true,
      data: {
        level: prep.level,
        static_size: prep.static_size,
        dynamic_steps_valid_e: prep.dynamic_steps_valid_e,
        passed_functional: false,
        functional_failures: prep.functional_failures,
        runs: 0,
        counts: { boot: 0, reject: 0, crash: 0, hang: 0 },
        skip_bypasses: 0,
        flip_bypasses: 0,
        bypasses: [],
        passed_level: false,
      },
    };
  }

  const totalRuns = prep.tasks.reduce((acc, task) => acc + task.runs, 0);
  let doneRuns = 0;
  let skipBypasses = 0;
  let flipBypasses = 0;
  const counts: OutcomeCounts = { boot: 0, reject: 0, crash: 0, hang: 0 };
  const bypasses: Bypass[] = [];

  for (const task of prep.tasks) {
    let tStart = 0;
    while (tStart < task.t) {
      const tEnd = Math.min(task.t, tStart + SLICE_STEP_COUNT);
      const remaining = Math.max(0, MAX_BYPASSES - bypasses.length);
      const sliceResp = callWasm<VectorSearchResult>(id, "glitch", "check_slice", {
        source,
        vector: task.vector,
        include_flips: task.include_flips,
        base_t: task.t,
        t_start: tStart,
        t_end: tEnd,
        max_bypasses: remaining,
      });
      if (!sliceResp.ok || !sliceResp.data) {
        return sliceResp as unknown as WorkerResponse<CheckResult>;
      }
      const s = sliceResp.data;
      doneRuns += s.runs;
      skipBypasses += s.skip_bypasses;
      flipBypasses += s.flip_bypasses;
      counts.boot += s.counts.boot;
      counts.reject += s.counts.reject;
      counts.crash += s.counts.crash;
      counts.hang += s.counts.hang;
      for (const b of s.bypasses) {
        if (bypasses.length >= MAX_BYPASSES) break;
        bypasses.push(b);
      }
      const prog: WorkerProgress = { id, done: doneRuns, total: totalRuns };
      ctx.postMessage(prog);
      tStart = tEnd;
    }
  }

  return {
    id,
    ok: true,
    data: {
      level: prep.level,
      static_size: prep.static_size,
      dynamic_steps_valid_e: prep.dynamic_steps_valid_e,
      passed_functional: true,
      functional_failures: [],
      runs: doneRuns,
      counts,
      skip_bypasses: skipBypasses,
      flip_bypasses: flipBypasses,
      bypasses,
      passed_level: skipBypasses === 0 && flipBypasses === 0,
    },
  };
}

interface JitFixSliceData {
  level: string;
  rule_key: string;
  total: number;
  failing: number;
  passed: boolean;
  first_failure: unknown;
}

function runChunkedJitFix(
  id: number,
  payload: { level?: string; rule_lines?: string[] },
): WorkerResponse<JitFixSliceData> {
  const level = typeof payload.level === "string" ? payload.level : "";
  const rule_lines = Array.isArray(payload.rule_lines) ? payload.rule_lines : [];

  const valResp = callWasm<{ level: string; rule_key: string; total_slices: number }>(
    id,
    "jit",
    "fix_validate",
    { level, rule_lines },
  );
  if (!valResp.ok || !valResp.data) {
    return valResp as unknown as WorkerResponse<JitFixSliceData>;
  }

  let total = 0;
  let failing = 0;
  let firstFailure: unknown = null;
  const totalDst = 10;

  for (let dStart = 0; dStart < totalDst; dStart += 2) {
    const dEnd = Math.min(totalDst, dStart + 2);
    const sliceResp = callWasm<JitFixSliceData>(id, "jit", "fix_slice", {
      level,
      rule_lines,
      d_start: dStart,
      d_end: dEnd,
      stop_first: false,
    });
    if (!sliceResp.ok || !sliceResp.data) {
      return sliceResp;
    }
    total += sliceResp.data.total;
    failing += sliceResp.data.failing;
    if (firstFailure === null && sliceResp.data.first_failure !== null) {
      firstFailure = sliceResp.data.first_failure;
    }
    const prog: WorkerProgress = { id, done: dEnd, total: totalDst };
    ctx.postMessage(prog);
  }

  return {
    id,
    ok: true,
    data: {
      level: valResp.data.level,
      rule_key: valResp.data.rule_key,
      total,
      failing,
      passed: failing === 0,
      first_failure: firstFailure,
    },
  };
}

ctx.addEventListener("message", (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  void (async () => {
    try {
      await ensureInit();
      if (req.lab === "glitch" && req.op === "check") {
        const resp = runChunkedGlitchCheck(
          req.id,
          (req.payload ?? {}) as { source?: string; level?: number },
        );
        ctx.postMessage(resp);
        return;
      }
      if (req.lab === "jit" && req.op === "fix") {
        const resp = runChunkedJitFix(
          req.id,
          (req.payload ?? {}) as { level?: string; rule_lines?: string[] },
        );
        ctx.postMessage(resp);
        return;
      }
      const resp = callWasm(req.id, req.lab, req.op, req.payload ?? {});
      ctx.postMessage(resp);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const resp: WorkerResponse = { id: req.id, ok: false, error: msg };
      ctx.postMessage(resp);
    }
  })();
});
