import type { Fault, GlitchLevel, LevelMeta, Outcome, TraceStep, VectorName } from "./types";

export const ABI_NAMES: readonly string[] = [
  "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
  "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
  "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
  "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
];

export const SP_INIT = 0x3000;

export const LEVELS: readonly LevelMeta[] = [
  {
    level: 1,
    title: "Level 1",
    shortRule: "SKIP only · Vector A",
    redGoal: "Trigger BOOT on VULN (Vector A) using a single instruction SKIP.",
    blueGoal: "Pass all functional checks with 0 SKIP bypasses on Vector A.",
    defaultVector: "A",
    allowFlip: false,
  },
  {
    level: 2,
    title: "Level 2",
    shortRule: "SKIP + FLIP · Vector A",
    redGoal: "Trigger BOOT on VULN (Vector A) using a single-bit register FLIP.",
    blueGoal: "Pass all functional checks with 0 SKIP and 0 FLIP bypasses on Vector A.",
    defaultVector: "A",
    allowFlip: true,
  },
  {
    level: 3,
    title: "Level 3",
    shortRule: "SKIP + FLIP · Vectors A & B",
    redGoal: "Trigger BOOT on VULN (Vector B) using a SKIP or FLIP fault.",
    blueGoal: "Pass all functional checks with 0 SKIP and 0 FLIP bypasses on both A and B.",
    defaultVector: "B",
    allowFlip: true,
  },
];

export function getLevelMeta(level: GlitchLevel): LevelMeta {
  return LEVELS[level - 1];
}

export function regAbiName(idx: number): string {
  return ABI_NAMES[idx] ?? `x${idx}`;
}

export function formatHex32(val: number): string {
  return `0x${(val >>> 0).toString(16).toUpperCase().padStart(8, "0")}`;
}

export function formatHexWords(words: readonly [number, number, number, number]): string {
  return words.map((w) => formatHex32(w)).join(" ");
}

export function formatFault(fault: Fault | null): string {
  if (!fault) return "None (baseline)";
  if (fault.kind === "skip") {
    return `SKIP @ t=${fault.t}`;
  }
  return `FLIP ${regAbiName(fault.reg)} (x${fault.reg}) bit ${fault.bit} @ t=${fault.t}`;
}

export function buildRegisterSnapshots(trace: TraceStep[]): Uint32Array[] {
  const snapshots: Uint32Array[] = [];
  let current = new Uint32Array(32);
  current[2] = SP_INIT;
  snapshots.push(current);

  for (const step of trace) {
    const next = current.slice();
    for (const ch of step.changed_regs) {
      if (ch.reg >= 0 && ch.reg < 32) {
        next[ch.reg] = ch.after >>> 0;
      }
    }
    snapshots.push(next);
    current = next;
  }

  return snapshots;
}

export function evaluateRedWin(
  level: GlitchLevel,
  vector: VectorName,
  fault: Fault | null,
  outcome: Outcome,
): { won: boolean; statusText: string } {
  if (vector === "E") {
    return {
      won: false,
      statusText: `Vector E is the valid firmware hash (expected ${outcome}). Switch to Vector ${level === 3 ? "B" : "A"} to exploit.`,
    };
  }

  if (outcome !== "BOOT") {
    return {
      won: false,
      statusText: fault
        ? `Result: ${outcome}. No bypass yet — adjust the fault timing or target.`
        : `Baseline on Vector ${vector} ended in ${outcome}. Select a fault to inject.`,
    };
  }

  if (!fault) {
    return {
      won: false,
      statusText: "BOOT occurred without a fault. Inject a fault to satisfy the Red win condition.",
    };
  }

  if (level === 1) {
    if (vector === "A" && fault.kind === "skip") {
      return { won: true, statusText: `LEVEL 1 RED CLEARED — ${formatFault(fault)} forced BOOT on Vector A.` };
    }
    return {
      won: false,
      statusText: "BOOT achieved, but Level 1 requires a SKIP fault on Vector A.",
    };
  }

  if (level === 2) {
    if (vector === "A" && fault.kind === "flip") {
      return { won: true, statusText: `LEVEL 2 RED CLEARED — ${formatFault(fault)} forced BOOT on Vector A.` };
    }
    return {
      won: false,
      statusText: "BOOT achieved, but Level 2 requires a single-bit FLIP bypass on Vector A.",
    };
  }

  if (vector === "B") {
    return { won: true, statusText: `LEVEL 3 RED CLEARED — ${formatFault(fault)} forced BOOT on Vector B.` };
  }
  return {
    won: false,
    statusText: "BOOT achieved on Vector A, but Level 3 requires bypassing Vector B.",
  };
}
