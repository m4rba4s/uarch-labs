import type { JitLevelId, JitProgress } from "./types";

export const JIT_STORAGE_KEY = "lab.jit.v1";

const LEVEL_IDS: readonly JitLevelId[] = ["L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8"];

export function defaultJitProgress(): JitProgress {
  return {
    attack: {
      L1: false,
      L2: false,
      L3: false,
      L4: false,
      L5: false,
      L6: false,
      L7: false,
      L8: false,
    },
    fix: {
      L1: false,
      L2: false,
      L3: false,
      L4: false,
      L5: false,
      L6: false,
      L7: false,
      L8: false,
    },
  };
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

export function loadJitProgress(): JitProgress {
  const base = defaultJitProgress();
  try {
    const raw = window.localStorage.getItem(JIT_STORAGE_KEY);
    if (!raw) return base;
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) return base;

    if (isRecord(parsed.attack)) {
      for (const id of LEVEL_IDS) {
        if (parsed.attack[id] === true) base.attack[id] = true;
      }
    }
    if (isRecord(parsed.fix)) {
      for (const id of LEVEL_IDS) {
        if (parsed.fix[id] === true) base.fix[id] = true;
      }
    }
  } catch {
    return base;
  }
  return base;
}

export function saveJitProgress(progress: JitProgress): void {
  try {
    window.localStorage.setItem(JIT_STORAGE_KEY, JSON.stringify(progress));
  } catch {
    // Ignore storage errors in hardened browser contexts.
  }
}

export function resetJitProgress(): JitProgress {
  const fresh = defaultJitProgress();
  try {
    window.localStorage.removeItem(JIT_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors.
  }
  return fresh;
}

export function recordJitAttackWin(progress: JitProgress, level: JitLevelId): JitProgress {
  const next: JitProgress = {
    attack: { ...progress.attack, [level]: true },
    fix: { ...progress.fix },
  };
  saveJitProgress(next);
  return next;
}

export function recordJitFixWin(progress: JitProgress, level: JitLevelId): JitProgress {
  const next: JitProgress = {
    attack: { ...progress.attack },
    fix: { ...progress.fix, [level]: true },
  };
  saveJitProgress(next);
  return next;
}
