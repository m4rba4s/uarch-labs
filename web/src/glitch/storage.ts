import type { BlueScore, GlitchLevel, GlitchProgress } from "./types";

export const GLITCH_STORAGE_KEY = "lab.glitch.v1";

const LEVELS: readonly GlitchLevel[] = [1, 2, 3];

export function defaultProgress(): GlitchProgress {
  return {
    red: { 1: false, 2: false, 3: false },
    blue: { 1: false, 2: false, 3: false },
    bestBlue: {},
  };
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function parseScore(val: unknown): BlueScore | null {
  if (!isRecord(val)) return null;
  const staticSize = val.staticSize;
  const dynamicSteps = val.dynamicSteps;
  if (
    typeof staticSize !== "number" ||
    !Number.isInteger(staticSize) ||
    staticSize < 0 ||
    typeof dynamicSteps !== "number" ||
    !Number.isInteger(dynamicSteps) ||
    dynamicSteps < 0
  ) {
    return null;
  }
  return { staticSize, dynamicSteps };
}

export function loadProgress(): GlitchProgress {
  const base = defaultProgress();
  try {
    const raw = window.localStorage.getItem(GLITCH_STORAGE_KEY);
    if (!raw) return base;
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) return base;

    if (isRecord(parsed.red)) {
      for (const lvl of LEVELS) {
        if (parsed.red[String(lvl)] === true) {
          base.red[lvl] = true;
        }
      }
    }

    if (isRecord(parsed.blue)) {
      for (const lvl of LEVELS) {
        if (parsed.blue[String(lvl)] === true) {
          base.blue[lvl] = true;
        }
      }
    }

    if (isRecord(parsed.bestBlue)) {
      for (const lvl of LEVELS) {
        const score = parseScore(parsed.bestBlue[String(lvl)]);
        if (score) {
          base.bestBlue[lvl] = score;
        }
      }
    }
  } catch {
    return base;
  }
  return base;
}

export function saveProgress(progress: GlitchProgress): void {
  try {
    window.localStorage.setItem(GLITCH_STORAGE_KEY, JSON.stringify(progress));
  } catch {
    // Storage may be unavailable or full in hardened browser contexts.
  }
}

export function resetProgress(): GlitchProgress {
  const fresh = defaultProgress();
  try {
    window.localStorage.removeItem(GLITCH_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors.
  }
  return fresh;
}

export function recordRedWin(progress: GlitchProgress, level: GlitchLevel): GlitchProgress {
  const next: GlitchProgress = {
    red: { ...progress.red, [level]: true },
    blue: { ...progress.blue },
    bestBlue: { ...progress.bestBlue },
  };
  saveProgress(next);
  return next;
}

export function recordBlueWin(
  progress: GlitchProgress,
  level: GlitchLevel,
  staticSize: number,
  dynamicSteps: number,
): GlitchProgress {
  const bestBlue: Partial<Record<GlitchLevel, BlueScore>> = { ...progress.bestBlue };
  const prev = bestBlue[level];
  const isBetter =
    !prev ||
    dynamicSteps < prev.dynamicSteps ||
    (dynamicSteps === prev.dynamicSteps && staticSize < prev.staticSize);
  if (isBetter) {
    bestBlue[level] = { staticSize, dynamicSteps };
  }
  const next: GlitchProgress = {
    red: { ...progress.red },
    blue: { ...progress.blue, [level]: true },
    bestBlue,
  };
  saveProgress(next);
  return next;
}
