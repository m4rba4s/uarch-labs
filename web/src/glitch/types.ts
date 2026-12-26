export type GlitchLevel = 1 | 2 | 3;
export type GlitchMode = "red" | "blue";
export type VectorName = "A" | "B" | "E";
export type Outcome = "BOOT" | "REJECT" | "CRASH" | "HANG";

export type Fault =
  | { kind: "skip"; t: number }
  | { kind: "flip"; t: number; reg: number; bit: number };

export interface VulnVectors {
  E: [number, number, number, number];
  A: [number, number, number, number];
  B: [number, number, number, number];
}

export interface VulnData {
  source: string;
  vectors: VulnVectors;
  boot_magic: number;
  reject_magic: number;
}

export interface AssembledInsn {
  pc: number;
  line: number;
  text: string;
}

export interface RegChange {
  reg: number;
  name: string;
  before: number;
  after: number;
}

export interface TraceStep {
  t: number;
  pc: number;
  text: string;
  fault_applied: string | null;
  changed_regs: RegChange[];
}

export interface TraceResult {
  outcome: Outcome;
  steps: number;
  trace: TraceStep[];
}

export interface OutcomeCounts {
  boot: number;
  reject: number;
  crash: number;
  hang: number;
}

export interface Bypass {
  vector: string;
  fault: Fault;
  steps: number;
}

export interface FunctionalFailure {
  kind: string;
  expected: Outcome;
  got: Outcome;
  steps: number;
}

export interface CheckResult {
  level: number;
  static_size: number;
  dynamic_steps_valid_e: number;
  passed_functional: boolean;
  functional_failures: FunctionalFailure[];
  runs: number;
  counts: OutcomeCounts;
  skip_bypasses: number;
  flip_bypasses: number;
  bypasses: Bypass[];
  passed_level: boolean;
}

export interface BlueScore {
  staticSize: number;
  dynamicSteps: number;
}

export interface GlitchProgress {
  red: Record<GlitchLevel, boolean>;
  blue: Record<GlitchLevel, boolean>;
  bestBlue: Partial<Record<GlitchLevel, BlueScore>>;
}

export interface LevelMeta {
  level: GlitchLevel;
  title: string;
  shortRule: string;
  redGoal: string;
  blueGoal: string;
  defaultVector: VectorName;
  allowFlip: boolean;
}
