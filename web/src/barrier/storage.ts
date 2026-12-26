import type { BarrierBest, BarrierLevelId, BarrierProgress, MemoryModel } from "./types";

export const BARRIER_STORAGE_KEY = "lab.barrier.v1";

const VALID_LEVELS = new Set<string>(["MP", "SB", "RING", "SEQLOCK"]);
const VALID_MODELS = new Set<string>(["SC", "TSO", "WEAK"]);

export function progressKey(level: BarrierLevelId, model: MemoryModel): string {
  return `${level}:${model}`;
}

export function defaultBarrierProgress(): BarrierProgress {
  return { cleared: {} };
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function isValidKey(key: string): boolean {
  const parts = key.split(":");
  if (parts.length !== 2) return false;
  return VALID_LEVELS.has(parts[0]) && VALID_MODELS.has(parts[1]);
}

function parseBest(val: unknown): BarrierBest | null {
  if (!isRecord(val)) return null;
  const bestCost = val.bestCost;
  const parHit = val.parHit;
  if (
    typeof bestCost !== "number" ||
    !Number.isInteger(bestCost) ||
    bestCost < 0 ||
    typeof parHit !== "boolean"
  ) {
    return null;
  }
  return { bestCost, parHit };
}

export function loadBarrierProgress(): BarrierProgress {
  const base = defaultBarrierProgress();
  try {
    const raw = window.localStorage.getItem(BARRIER_STORAGE_KEY);
    if (!raw) return base;
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed) || !isRecord(parsed.cleared)) return base;

    for (const [k, v] of Object.entries(parsed.cleared)) {
      if (!isValidKey(k)) continue;
      const entry = parseBest(v);
      if (entry) {
        base.cleared[k] = entry;
      }
    }
  } catch {
    return base;
  }
  return base;
}

export function saveBarrierProgress(progress: BarrierProgress): void {
  try {
    window.localStorage.setItem(BARRIER_STORAGE_KEY, JSON.stringify(progress));
  } catch {
    // Storage may be unavailable or full in hardened browser contexts.
  }
}

export function resetBarrierProgress(): BarrierProgress {
  const fresh = defaultBarrierProgress();
  try {
    window.localStorage.removeItem(BARRIER_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors.
  }
  return fresh;
}

export function recordBarrierClear(
  progress: BarrierProgress,
  level: BarrierLevelId,
  model: MemoryModel,
  cost: number,
  par: number,
): BarrierProgress {
  const key = progressKey(level, model);
  const prev = progress.cleared[key];
  const isParHit = cost <= par;
  const nextEntry: BarrierBest = prev
    ? {
        bestCost: Math.min(prev.bestCost, cost),
        parHit: prev.parHit || isParHit,
      }
    : { bestCost: cost, parHit: isParHit };
  const next: BarrierProgress = {
    cleared: { ...progress.cleared, [key]: nextEntry },
  };
  saveBarrierProgress(next);
  return next;
}
