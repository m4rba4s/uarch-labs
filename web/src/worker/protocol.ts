export type LabId = "system" | "glitch" | "barrier" | "jit";

export interface InputError {
  line: number;
  message: string;
}

export interface WorkerRequest<TPayload = unknown> {
  id: number;
  lab: LabId;
  op: string;
  payload: TPayload;
}

export interface WorkerProgress {
  id: number;
  done: number;
  total: number;
}

export interface WorkerResponse<TData = unknown> {
  id: number;
  ok: boolean;
  data?: TData;
  error?: string | InputError;
}

export type WorkerMessage = WorkerProgress | WorkerResponse;

interface PendingCall {
  resolve: (value: WorkerResponse) => void;
  onProgress?: (done: number, total: number) => void;
}

export class LabWorkerClient {
  private worker: Worker;
  private nextId = 1;
  private readonly pending = new Map<number, PendingCall>();

  constructor(private readonly createWorker: () => Worker) {
    this.worker = this.spawn();
  }

  private spawn(): Worker {
    const w = this.createWorker();
    w.addEventListener("message", (event: MessageEvent<WorkerMessage>) => {
      const msg = event.data;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      if ("done" in msg && "total" in msg) {
        entry.onProgress?.(msg.done, msg.total);
        return;
      }
      this.pending.delete(msg.id);
      entry.resolve(msg);
    });
    return w;
  }

  call<TPayload, TData>(
    lab: LabId,
    op: string,
    payload: TPayload,
    onProgress?: (done: number, total: number) => void,
  ): Promise<WorkerResponse<TData>> {
    const id = this.nextId;
    this.nextId += 1;
    const req: WorkerRequest<TPayload> = { id, lab, op, payload };
    return new Promise((resolve) => {
      this.pending.set(id, {
        resolve: resolve as (value: WorkerResponse) => void,
        onProgress,
      });
      this.worker.postMessage(req);
    });
  }

  cancelAll(): void {
    this.worker.terminate();
    for (const [id, entry] of this.pending.entries()) {
      entry.resolve({ id, ok: false, error: "cancelled" });
    }
    this.pending.clear();
    this.worker = this.spawn();
  }
}
