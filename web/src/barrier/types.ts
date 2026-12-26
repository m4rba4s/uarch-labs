export type MemoryModel = "SC" | "TSO" | "WEAK";
export type BarrierLevelId = "MP" | "SB" | "RING" | "SEQLOCK";
export type FenceKind = "st" | "ld" | "sy";
export type CmpOp = "==" | "!=" | ">=" | "even";

export type ValueRef =
  | { kind: "imm"; value: number }
  | { kind: "reg"; value: string };

export type HighOp =
  | { op: "load"; reg: string; addr: string; acq: boolean }
  | { op: "store"; addr: string; val: ValueRef; rel: boolean }
  | { op: "fence"; kind: FenceKind }
  | { op: "req"; reg: string; cmp: CmpOp; rhs: ValueRef };

export interface BarrierCosts {
  st: number;
  ld: number;
  sy: number;
  acq: number;
  rel: number;
}

export interface LevelSpec {
  id: BarrierLevelId;
  title: string;
  description: string;
  init: Record<string, number>;
  threads: HighOp[][];
  par_tso: number;
  par_weak: number;
}

export interface BarrierLevelsData {
  levels: LevelSpec[];
  costs: BarrierCosts;
  models: MemoryModel[];
  max_states: number;
}

export interface ThreadAnnotations {
  fences: Record<string, FenceKind>;
  acq_rel: number[];
}

export interface TraceEvent {
  step: number;
  thread: number;
  op_idx: number;
  op_text: string;
  aborted_thread: boolean;
  mem_snapshot: Record<string, number>;
}

export interface Counterexample {
  trace: TraceEvent[];
  aborted: boolean[];
  regs: Record<string, number>;
  mem: Record<string, number>;
}

export interface LevelCheckResult {
  level: BarrierLevelId;
  model: MemoryModel;
  cost: number;
  par: number;
  outcomes: number;
  states_explored: number;
  truncated: boolean;
  violated: boolean;
  each_thread_can_pass: boolean;
  passed: boolean;
  counterexample: Counterexample | null;
  annotated_threads: string[][];
}

export interface LitmusResult {
  name: string;
  expected: string;
  got: string;
  passed: boolean;
  states_sc: number;
  states_tso: number;
  states_weak: number;
}

export interface BarrierBest {
  bestCost: number;
  parHit: boolean;
}

export interface BarrierProgress {
  cleared: Record<string, BarrierBest>;
}
