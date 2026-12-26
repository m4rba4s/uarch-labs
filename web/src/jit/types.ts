export type JitLevelId = "L1" | "L2" | "L3" | "L4" | "L5" | "L6" | "L7" | "L8";
export type JitMode = "attack" | "fix";

export interface MutantSpec {
  id: JitLevelId;
  title: string;
  description: string;
  rule_key: string;
  mutated_body: string[];
}

export interface RegMapEntry {
  bpf: string;
  t86: string;
}

export interface JitLevelsData {
  levels: MutantSpec[];
  init_regs: string[];
  reg_map: RegMapEntry[];
  max_bpf_insns: number;
  max_rule_lines: number;
}

export type JitOutcomeWire =
  | { kind: "regs"; value: string[] }
  | { kind: "trap"; value: string };

export interface OutcomeReportWire {
  interp_regs: string[];
  jit_outcome: JitOutcomeWire;
  diverged: boolean;
  diff_regs: number[];
  t86_disasm: string[];
}

export interface AttackReportWire {
  level: JitLevelId;
  rule_key: string;
  bpf_insns: string[];
  good_report: OutcomeReportWire;
  mutant_report: OutcomeReportWire;
  passed: boolean;
}

export interface RuleFailureWire {
  bpf_text: string;
  init_regs: string[];
  interp_regs: string[];
  jit_outcome: JitOutcomeWire;
  diff_regs: number[];
}

export interface FixResultWire {
  level: JitLevelId;
  rule_key: string;
  total: number;
  failing: number;
  passed: boolean;
  first_failure: RuleFailureWire | null;
}

export interface JitProgress {
  attack: Record<JitLevelId, boolean>;
  fix: Record<JitLevelId, boolean>;
}
