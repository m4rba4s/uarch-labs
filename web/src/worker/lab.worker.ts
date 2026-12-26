import type { WorkerRequest, WorkerResponse } from "./protocol";

const ctx = self as unknown as DedicatedWorkerGlobalScope;

ctx.addEventListener("message", (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  if (req.lab === "system" && req.op === "ping") {
    const resp: WorkerResponse<{ labs: string[]; stage: number }> = {
      id: req.id,
      ok: true,
      data: { labs: ["glitch", "barrier", "jit"], stage: 0 },
    };
    ctx.postMessage(resp);
    return;
  }
  const resp: WorkerResponse = {
    id: req.id,
    ok: false,
    error: `not implemented: ${req.lab}:${req.op}`,
  };
  ctx.postMessage(resp);
});
