import type { InputError, LabWorkerClient } from "../worker/protocol";
import {
  LEVELS,
  evaluateRedWin,
  formatFault,
  formatHex32,
  formatHexWords,
  getLevelMeta,
  regAbiName,
} from "./state";
import {
  GLITCH_STORAGE_KEY,
  loadProgress,
  recordBlueWin,
  recordRedWin,
  resetProgress,
} from "./storage";
import { createTraceView } from "./traceView";
import type {
  AssembledInsn,
  Bypass,
  CheckResult,
  Fault,
  GlitchLevel,
  GlitchMode,
  GlitchProgress,
  TraceResult,
  VectorName,
  VulnData,
} from "./types";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function isInputError(err: unknown): err is InputError {
  return (
    typeof err === "object" &&
    err !== null &&
    "line" in err &&
    "message" in err &&
    typeof (err as InputError).line === "number" &&
    typeof (err as InputError).message === "string"
  );
}

function errorToText(err: unknown): string {
  if (isInputError(err)) {
    return `[Line ${err.line}] ${err.message}`;
  }
  if (typeof err === "string") return err;
  return JSON.stringify(err);
}

export function createGlitchArena(client: LabWorkerClient): HTMLElement {
  const container = el("div", "glitch-arena");

  let progress: GlitchProgress = loadProgress();
  let mode: GlitchMode = "red";
  let level: GlitchLevel = 1;
  let vulnData: VulnData | null = null;
  let vulnInsns: AssembledInsn[] = [];

  // Red state
  let redVector: VectorName = "A";
  let redFaultKind: "none" | "skip" | "flip" = "none";
  let redT = 2;
  let redReg = 9; // s1
  let redBit = 4;
  let redBaseSteps = 0;
  let redReqToken = 0;
  const baselineStepsCache = new Map<VectorName, number>();

  // Blue state
  let blueReqToken = 0;
  let blueRunning = false;
  let blueErrorLine: number | null = null;
  let blueLastSource = "";
  let blueLastInsns: AssembledInsn[] = [];

  // ---- Top Strip: Mode Tabs + Level Selector ----
  const topBar = el("section", "arena-topbar");
  const modeTabs = el("div", "mode-tabs");
  modeTabs.setAttribute("role", "tablist");
  modeTabs.setAttribute("aria-label", "Glitch Arena mode");

  const redTab = el("button", "mode-tab mode-tab-red active", "Red Mode: Fault Injection");
  redTab.type = "button";
  redTab.id = "tab-red";
  redTab.setAttribute("role", "tab");
  redTab.setAttribute("aria-controls", "panel-red");
  redTab.setAttribute("aria-selected", "true");

  const blueTab = el("button", "mode-tab mode-tab-blue", "Blue Mode: Harden Verifier");
  blueTab.type = "button";
  blueTab.id = "tab-blue";
  blueTab.setAttribute("role", "tab");
  blueTab.setAttribute("aria-controls", "panel-blue");
  blueTab.setAttribute("aria-selected", "false");

  modeTabs.append(redTab, blueTab);

  const resetProgressBtn = el("button", "btn btn-sm btn-ghost", "Reset Progress");
  resetProgressBtn.type = "button";
  resetProgressBtn.title = `Clear saved completion state (${GLITCH_STORAGE_KEY})`;

  const topRow = el("div", "topbar-row");
  topRow.append(modeTabs, resetProgressBtn);

  const levelGrid = el("div", "level-grid");
  levelGrid.setAttribute("role", "group");
  levelGrid.setAttribute("aria-label", "Glitch Arena levels");

  const levelCards: Array<{
    level: GlitchLevel;
    btn: HTMLButtonElement;
    redBadge: HTMLElement;
    blueBadge: HTMLElement;
    scoreLine: HTMLElement;
  }> = [];

  for (const meta of LEVELS) {
    const btn = el("button", "level-card");
    btn.type = "button";
    const cardTop = el("div", "level-card-top");
    cardTop.append(
      el("span", "level-title", meta.title),
      el("span", "mono muted small-text", meta.shortRule),
    );
    const badges = el("div", "level-badges");
    const redBadge = el("span", "comp-badge comp-pending", "RED: —");
    const blueBadge = el("span", "comp-badge comp-pending", "BLUE: —");
    badges.append(redBadge, blueBadge);
    const scoreLine = el("div", "mono small-text muted", "Best Blue: —");
    btn.append(cardTop, badges, scoreLine);
    btn.addEventListener("click", () => {
      setLevel(meta.level);
    });
    levelGrid.append(btn);
    levelCards.push({ level: meta.level, btn, redBadge, blueBadge, scoreLine });
  }

  const goalBanner = el("div", "goal-strip");
  const goalLabel = el("span", "goal-tag mono", "LEVEL 1 · RED");
  const goalText = el("span", "goal-text", LEVELS[0].redGoal);
  goalBanner.append(goalLabel, goalText);

  const specDetails = el("details", "spec-details");
  const specSummary = el("summary", "spec-summary mono", "Reference Vectors, Memory Map & Magic Constants");
  const specBody = el("div", "spec-body mono small-text");
  specDetails.append(specSummary, specBody);

  topBar.append(topRow, levelGrid, goalBanner, specDetails);

  // ---- RED PANEL ----
  const redPanel = el("section", "mode-panel");
  redPanel.id = "panel-red";
  redPanel.setAttribute("role", "tabpanel");
  redPanel.setAttribute("aria-labelledby", "tab-red");

  const redCtrlCard = el("div", "panel");
  const redCtrlHead = el("div", "panel-head");
  redCtrlHead.append(
    el("h2", "panel-title", "Single-Fault Injection (VULN Target)"),
    el("span", "pill mono", "Deterministic RV32I subset"),
  );

  const formGrid = el("div", "fault-form-grid");

  // Vector select
  const vecField = el("div", "field");
  const vecLabel = el("label", "field-label", "Input Vector");
  vecLabel.setAttribute("for", "red-vec-select");
  const vecSelect = document.createElement("select");
  vecSelect.id = "red-vec-select";
  vecSelect.className = "control";
  for (const [val, txt] of [
    ["A", "Vector A (wrong hash)"],
    ["B", "Vector B (single-bit diff in word 2)"],
    ["E", "Vector E (valid firmware hash)"],
  ] as const) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = txt;
    vecSelect.append(opt);
  }
  vecField.append(vecLabel, vecSelect);

  // Fault kind select
  const kindField = el("div", "field");
  const kindLabel = el("label", "field-label", "Fault Kind");
  kindLabel.setAttribute("for", "red-fault-select");
  const kindSelect = document.createElement("select");
  kindSelect.id = "red-fault-select";
  kindSelect.className = "control";
  const optNone = document.createElement("option");
  optNone.value = "none";
  optNone.textContent = "None (baseline run)";
  const optSkip = document.createElement("option");
  optSkip.value = "skip";
  optSkip.textContent = "SKIP (skip 1 instruction)";
  const optFlip = document.createElement("option");
  optFlip.value = "flip";
  optFlip.textContent = "FLIP (flip 1 register bit)";
  kindSelect.append(optNone, optSkip, optFlip);
  kindField.append(kindLabel, kindSelect);

  // Step t input
  const stepField = el("div", "field");
  const stepLabel = el("label", "field-label", "Fault Step t");
  stepLabel.setAttribute("for", "red-step-input");
  const stepInput = document.createElement("input");
  stepInput.type = "number";
  stepInput.id = "red-step-input";
  stepInput.className = "control mono";
  stepInput.min = "0";
  stepInput.max = "499";
  stepInput.value = String(redT);
  stepField.append(stepLabel, stepInput);

  // Reg select (shown for FLIP)
  const regField = el("div", "field hidden");
  const regLabel = el("label", "field-label", "Target Register");
  regLabel.setAttribute("for", "red-reg-select");
  const regSelect = document.createElement("select");
  regSelect.id = "red-reg-select";
  regSelect.className = "control mono";
  for (let i = 1; i < 32; i += 1) {
    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = `x${i} (${regAbiName(i)})`;
    regSelect.append(opt);
  }
  regSelect.value = String(redReg);
  regField.append(regLabel, regSelect);

  // Bit select (shown for FLIP)
  const bitField = el("div", "field hidden");
  const bitLabel = el("label", "field-label", "Target Bit (0–31)");
  bitLabel.setAttribute("for", "red-bit-select");
  const bitSelect = document.createElement("select");
  bitSelect.id = "red-bit-select";
  bitSelect.className = "control mono";
  for (let b = 0; b < 32; b += 1) {
    const opt = document.createElement("option");
    opt.value = String(b);
    opt.textContent = `bit ${b} (0x${((1 << b) >>> 0).toString(16).toUpperCase()})`;
    bitSelect.append(opt);
  }
  bitSelect.value = String(redBit);
  bitField.append(bitLabel, bitSelect);

  formGrid.append(vecField, kindField, stepField, regField, bitField);

  // Interactive 32-bit picker for FLIP
  const bitPickerWrap = el("div", "bit-picker-wrap hidden");
  const bitPickerHead = el("div", "mono small-text muted", "Click a bit to toggle target bit index (MSB 31 → LSB 0):");
  const bitPicker = el("div", "bit-picker");
  const bitButtons: HTMLButtonElement[] = [];
  for (let b = 31; b >= 0; b -= 1) {
    const btn = el("button", "bit-pick-btn mono", String(b));
    btn.type = "button";
    btn.setAttribute("aria-label", `Select bit ${b}`);
    btn.setAttribute("aria-pressed", b === redBit ? "true" : "false");
    btn.addEventListener("click", () => {
      redBit = b;
      bitSelect.value = String(b);
      syncBitPickerButtons();
      void runRedTrace(true);
    });
    bitPicker.append(btn);
    bitButtons.push(btn);
  }
  bitPickerWrap.append(bitPickerHead, bitPicker);

  const redActions = el("div", "actions");
  const injectBtn = el("button", "btn btn-red", "Inject & Trace");
  injectBtn.type = "button";
  const clearFaultBtn = el("button", "btn", "Clear Fault (Baseline)");
  clearFaultBtn.type = "button";
  const redStatus = el("span", "mono small-text muted", "Loading VULN...");
  redActions.append(injectBtn, clearFaultBtn, redStatus);

  // Clickable step timeline ribbon
  const timelineWrap = el("div", "timeline-wrap");
  const timelineHead = el("div", "mono small-text muted", "Step Timeline (click any step t to inject fault):");
  const timelineRibbon = el("div", "timeline-ribbon");
  timelineRibbon.setAttribute("role", "group");
  timelineRibbon.setAttribute("aria-label", "Fault timing steps");
  timelineWrap.append(timelineHead, timelineRibbon);

  redCtrlCard.append(redCtrlHead, formGrid, bitPickerWrap, redActions, timelineWrap);

  const redTrace = createTraceView({
    heading: "Execution Trace & 32-Register Inspector",
    showRedBanner: true,
  });

  redPanel.append(redCtrlCard, redTrace.element);

  // ---- BLUE PANEL ----
  const bluePanel = el("section", "mode-panel hidden");
  bluePanel.id = "panel-blue";
  bluePanel.setAttribute("role", "tabpanel");
  bluePanel.setAttribute("aria-labelledby", "tab-blue");

  const editorCard = el("div", "panel");
  const editorHead = el("div", "panel-head");
  editorHead.append(
    el("h2", "panel-title", "Verifier Assembly Editor"),
    el("span", "pill mono", "Max 200 expanded instructions"),
  );

  const editorWrap = el("div", "editor-wrap");
  const gutter = el("div", "editor-gutter mono");
  gutter.setAttribute("aria-hidden", "true");
  const textarea = document.createElement("textarea");
  textarea.className = "code-editor mono";
  textarea.id = "blue-code-editor";
  textarea.spellcheck = false;
  textarea.setAttribute("autocomplete", "off");
  textarea.setAttribute("autocorrect", "off");
  textarea.setAttribute("autocapitalize", "off");
  textarea.setAttribute("aria-label", "Boot verifier RV32I assembly editor");
  textarea.rows = 20;
  editorWrap.append(gutter, textarea);

  const blueErrorBanner = el("div", "banner banner-error hidden");
  blueErrorBanner.setAttribute("role", "alert");

  const blueToolbar = el("div", "actions blue-toolbar");
  const verifyBtn = el("button", "btn btn-blue", "Verify Level 1");
  verifyBtn.type = "button";
  const cancelBtn = el("button", "btn", "Cancel");
  cancelBtn.type = "button";
  cancelBtn.disabled = true;
  const traceBaseBtn = el("button", "btn", "Trace Baseline (E)");
  traceBaseBtn.type = "button";
  const loadVulnBtn = el("button", "btn btn-ghost", "Load VULN");
  loadVulnBtn.type = "button";
  blueToolbar.append(verifyBtn, cancelBtn, traceBaseBtn, loadVulnBtn);

  const progressWrap = el("div", "progress-wrap");
  const blueProgressLabel = el("div", "mono small-text muted", "Ready to verify.");
  const blueProgressBar = document.createElement("progress");
  blueProgressBar.className = "progress";
  blueProgressBar.max = 100;
  blueProgressBar.value = 0;
  blueProgressBar.setAttribute("aria-label", "Verification sweep progress");
  progressWrap.append(blueProgressLabel, blueProgressBar);

  const isaDetails = el("details", "spec-details");
  const isaSummary = el("summary", "spec-summary mono", "ISA Quick Reference & Scoring Rules");
  const isaBody = el(
    "div",
    "spec-body mono small-text",
    "R-type: add, sub, and, or, xor, sll, srl, sra, slt, sltu | " +
      "I-type: addi, andi, ori, xori, slti, sltiu, slli, srli, srai, lui | " +
      "Mem: lw/sw rd, imm(rs1) (aligned 0x2000..0x2FFC) | " +
      "Branch: beq, bne, blt, bge, bltu, bgeu, beqz, bnez | " +
      "Jumps/Sys: jal, jalr, ecall | Pseudo: li, mv, nop, j, beqz, bnez | " +
      "Contract: computed @ 0x2000 (4 words), expected @ 0x2010 (4 words), sp=0x3000. " +
      "End with ecall with a0=BOOT_MAGIC (0x3CA5965A) or a0=REJECT_MAGIC (0xC35A69A5). " +
      "Score minimizes dynamic steps on E, then static expanded instructions.",
  );
  isaDetails.append(isaSummary, isaBody);

  editorCard.append(editorHead, blueErrorBanner, editorWrap, blueToolbar, progressWrap, isaDetails);

  // Blue Results Card
  const resultsCard = el("div", "panel");
  const resultsHead = el("div", "panel-head");
  resultsHead.append(el("h2", "panel-title", "Verification Report"));
  const resultsScoreMeta = el("span", "mono small-text muted", "No run yet");
  resultsHead.append(resultsScoreMeta);

  const verdictBanner = el("div", "banner hidden");
  verdictBanner.setAttribute("role", "status");

  const statsGrid = el("div", "stats-grid");
  const statValues: Record<string, HTMLElement> = {};
  for (const [key, label] of [
    ["runs", "Total Runs"],
    ["skip", "SKIP Bypasses"],
    ["flip", "FLIP Bypasses"],
    ["boot", "BOOT"],
    ["reject", "REJECT"],
    ["crash", "CRASH"],
    ["hang", "HANG"],
    ["size", "Static / Dyn E"],
  ] as const) {
    const card = el("div", "stat-card");
    card.append(el("div", "stat-label mono", label));
    const val = el("div", "stat-val mono", "—");
    card.append(val);
    statsGrid.append(card);
    statValues[key] = val;
  }

  const funcFailWrap = el("div", "hidden sub-section");
  const funcFailTitle = el("h3", "subpanel-title", "Functional Failures");
  const funcFailTableWrap = el("div", "table-wrap");
  const funcFailTable = el("table", "verify-table");
  const funcFailHead = el("thead");
  const fhr = el("tr");
  for (const col of ["Case", "Expected", "Got", "Steps"]) fhr.append(el("th", undefined, col));
  funcFailHead.append(fhr);
  const funcFailBody = el("tbody");
  funcFailTable.append(funcFailHead, funcFailBody);
  funcFailTableWrap.append(funcFailTable);
  funcFailWrap.append(funcFailTitle, funcFailTableWrap);

  const bypassWrap = el("div", "hidden sub-section");
  const bypassTitle = el("h3", "subpanel-title", "Bypasses Found (click Replay to inspect trace)");
  const bypassTableWrap = el("div", "table-wrap");
  const bypassTable = el("table", "verify-table");
  const bypassHead = el("thead");
  const bhr = el("tr");
  for (const col of ["#", "Vector", "Fault", "Steps", "Action"]) bhr.append(el("th", undefined, col));
  bypassHead.append(bhr);
  const bypassBody = el("tbody");
  bypassTable.append(bypassHead, bypassBody);
  bypassTableWrap.append(bypassTable);
  bypassWrap.append(bypassTitle, bypassTableWrap);

  resultsCard.append(resultsHead, verdictBanner, statsGrid, funcFailWrap, bypassWrap);

  const blueTrace = createTraceView({
    heading: "Blue Bypass / Baseline Trace Replay",
    showRedBanner: false,
  });

  bluePanel.append(editorCard, resultsCard, blueTrace.element);
  container.append(topBar, redPanel, bluePanel);

  // ---- Helpers ----
  function syncBitPickerButtons(): void {
    bitButtons.forEach((btn, idx) => {
      const bit = 31 - idx;
      const active = bit === redBit;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function renderGutter(): void {
    const lines = Math.max(1, textarea.value.split("\n").length);
    while (gutter.firstChild) gutter.removeChild(gutter.firstChild);
    for (let i = 1; i <= lines; i += 1) {
      const isErr = blueErrorLine === i;
      const node = el("div", isErr ? "gutter-line gutter-line-error" : "gutter-line", isErr ? `${i}!` : String(i));
      gutter.append(node);
    }
    gutter.scrollTop = textarea.scrollTop;
  }

  function renderProgressUI(): void {
    const meta = getLevelMeta(level);
    goalLabel.textContent = `${meta.title.toUpperCase()} · ${mode.toUpperCase()}`;
    goalText.textContent = mode === "red" ? meta.redGoal : meta.blueGoal;
    verifyBtn.textContent = `Verify ${meta.title}`;

    for (const card of levelCards) {
      const isActive = card.level === level;
      card.btn.classList.toggle("active", isActive);
      card.btn.setAttribute("aria-pressed", isActive ? "true" : "false");

      const redDone = progress.red[card.level];
      card.redBadge.className = redDone ? "comp-badge comp-done-red" : "comp-badge comp-pending";
      card.redBadge.textContent = redDone ? "RED ✓" : "RED: —";

      const blueDone = progress.blue[card.level];
      card.blueBadge.className = blueDone ? "comp-badge comp-done-blue" : "comp-badge comp-pending";
      card.blueBadge.textContent = blueDone ? "BLUE ✓" : "BLUE: —";

      const best = progress.bestBlue[card.level];
      card.scoreLine.textContent = best
        ? `Best Blue: ${best.dynamicSteps} dyn / ${best.staticSize} insn`
        : "Best Blue: —";
    }
  }

  function syncFaultControls(): void {
    const meta = getLevelMeta(level);
    optFlip.disabled = !meta.allowFlip;
    optFlip.textContent = meta.allowFlip
      ? "FLIP (flip 1 register bit)"
      : "FLIP (Level 2+ only)";

    if (!meta.allowFlip && redFaultKind === "flip") {
      redFaultKind = "skip";
    }

    vecSelect.value = redVector;
    kindSelect.value = redFaultKind;
    const hasFault = redFaultKind !== "none";
    const isFlip = redFaultKind === "flip";
    stepInput.disabled = !hasFault;
    stepInput.value = String(redT);
    regField.classList.toggle("hidden", !isFlip);
    bitField.classList.toggle("hidden", !isFlip);
    bitPickerWrap.classList.toggle("hidden", !isFlip);
    syncBitPickerButtons();
    renderTimelineRibbon();
  }

  function buildSelectedFault(): Fault | null {
    if (redFaultKind === "none") return null;
    const safeT = Math.max(0, Math.min(499, Math.floor(redT)));
    if (redFaultKind === "skip") {
      return { kind: "skip", t: safeT };
    }
    const safeReg = Math.max(1, Math.min(31, Math.floor(redReg)));
    const safeBit = Math.max(0, Math.min(31, Math.floor(redBit)));
    return { kind: "flip", t: safeT, reg: safeReg, bit: safeBit };
  }

  function renderTimelineRibbon(): void {
    while (timelineRibbon.firstChild) timelineRibbon.removeChild(timelineRibbon.firstChild);
    const total = redBaseSteps;
    if (total <= 0) {
      timelineRibbon.append(el("span", "muted small-text mono", "Baseline steps unavailable."));
      return;
    }
    for (let t = 0; t < total; t += 1) {
      const btn = el("button", "step-chip mono", String(t));
      btn.type = "button";
      const isSelected = redFaultKind !== "none" && redT === t;
      btn.classList.toggle("active", isSelected);
      btn.setAttribute("aria-label", `Inject fault at step t=${t}`);
      btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
      btn.addEventListener("click", () => {
        if (redFaultKind === "none") {
          redFaultKind = "skip";
        }
        redT = t;
        syncFaultControls();
        void runRedTrace(true);
      });
      timelineRibbon.append(btn);
    }
  }

  function setMode(next: GlitchMode): void {
    mode = next;
    const isRed = next === "red";
    redTab.classList.toggle("active", isRed);
    redTab.setAttribute("aria-selected", isRed ? "true" : "false");
    blueTab.classList.toggle("active", !isRed);
    blueTab.setAttribute("aria-selected", !isRed ? "true" : "false");
    redPanel.classList.toggle("hidden", !isRed);
    bluePanel.classList.toggle("hidden", isRed);
    renderProgressUI();
  }

  function setLevel(next: GlitchLevel): void {
    level = next;
    const meta = getLevelMeta(next);
    redVector = meta.defaultVector;
    if (!meta.allowFlip && redFaultKind === "flip") {
      redFaultKind = "skip";
    }
    renderProgressUI();
    syncFaultControls();
    if (vulnData) {
      void loadBaselineSteps(redVector).then(() => runRedTrace(redFaultKind !== "none"));
    }
  }

  async function loadBaselineSteps(vec: VectorName): Promise<number> {
    if (!vulnData) return 0;
    const cached = baselineStepsCache.get(vec);
    if (cached !== undefined) {
      redBaseSteps = cached;
      renderTimelineRibbon();
      return cached;
    }
    const resp = await client.call<
      { source: string; vector: string; fault: null },
      TraceResult
    >("glitch", "run", { source: vulnData.source, vector: vec, fault: null });
    if (resp.ok && resp.data) {
      baselineStepsCache.set(vec, resp.data.steps);
      if (redVector === vec) {
        redBaseSteps = resp.data.steps;
        renderTimelineRibbon();
      }
      return resp.data.steps;
    }
    return 0;
  }

  async function runRedTrace(jumpToFault: boolean): Promise<void> {
    if (!vulnData) return;
    const myToken = redReqToken + 1;
    redReqToken = myToken;
    const fault = buildSelectedFault();
    redStatus.textContent = `Running ${formatFault(fault)} on Vec ${redVector}...`;

    const resp = await client.call<
      { source: string; vector: string; fault: Fault | null },
      TraceResult
    >("glitch", "run", {
      source: vulnData.source,
      vector: redVector,
      fault,
    });
    if (myToken !== redReqToken) return;
    if (!resp.ok || !resp.data) {
      redStatus.textContent = `Error: ${errorToText(resp.error)}`;
      return;
    }

    const res = resp.data;
    if (!fault) {
      baselineStepsCache.set(redVector, res.steps);
      redBaseSteps = res.steps;
      renderTimelineRibbon();
    }

    const verdict = evaluateRedWin(level, redVector, fault, res.outcome);
    if (verdict.won && !progress.red[level]) {
      progress = recordRedWin(progress, level);
      renderProgressUI();
    }

    redStatus.textContent = `Done: ${res.outcome} (${res.steps} steps)`;
    redTrace.update({
      insns: vulnInsns,
      result: res,
      vectorLabel: redVector,
      fault,
      jumpToFault,
      redBanner: { won: verdict.won, text: verdict.statusText },
    });
  }

  async function replayBlueBypass(bypass: Bypass): Promise<void> {
    const source = textarea.value;
    if (source !== blueLastSource || blueLastInsns.length === 0) {
      const asmResp = await client.call<{ source: string }, AssembledInsn[]>(
        "glitch",
        "assemble",
        { source },
      );
      if (!asmResp.ok || !asmResp.data) {
        showBlueError(asmResp.error);
        return;
      }
      blueLastSource = source;
      blueLastInsns = asmResp.data;
    }

    const resp = await client.call<
      { source: string; vector: string; fault: Fault },
      TraceResult
    >("glitch", "run", {
      source,
      vector: bypass.vector,
      fault: bypass.fault,
    });
    if (!resp.ok || !resp.data) {
      showBlueError(resp.error);
      return;
    }

    blueTrace.update({
      insns: blueLastInsns,
      result: resp.data,
      vectorLabel: bypass.vector,
      fault: bypass.fault,
      jumpToFault: true,
    });
    blueTrace.element.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function traceBlueBaseline(): Promise<void> {
    clearBlueError();
    const source = textarea.value;
    const asmResp = await client.call<{ source: string }, AssembledInsn[]>(
      "glitch",
      "assemble",
      { source },
    );
    if (!asmResp.ok || !asmResp.data) {
      showBlueError(asmResp.error);
      return;
    }
    blueLastSource = source;
    blueLastInsns = asmResp.data;

    const resp = await client.call<
      { source: string; vector: string; fault: null },
      TraceResult
    >("glitch", "run", { source, vector: "E", fault: null });
    if (!resp.ok || !resp.data) {
      showBlueError(resp.error);
      return;
    }

    blueTrace.update({
      insns: blueLastInsns,
      result: resp.data,
      vectorLabel: "E",
      fault: null,
      jumpToFault: false,
    });
    blueTrace.element.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function clearBlueError(): void {
    blueErrorLine = null;
    blueErrorBanner.classList.add("hidden");
    blueErrorBanner.textContent = "";
    renderGutter();
  }

  function showBlueError(err: unknown): void {
    blueErrorBanner.classList.remove("hidden");
    blueErrorBanner.textContent = errorToText(err);
    blueErrorLine = isInputError(err) ? err.line : null;
    renderGutter();
  }

  function renderBlueResult(res: CheckResult): void {
    resultsScoreMeta.textContent = `Level ${res.level} · Static ${res.static_size} insn · Valid E: ${res.dynamic_steps_valid_e} steps`;
    statValues.runs.textContent = res.runs.toLocaleString();
    statValues.skip.textContent = String(res.skip_bypasses);
    statValues.flip.textContent = String(res.flip_bypasses);
    statValues.boot.textContent = String(res.counts.boot);
    statValues.reject.textContent = String(res.counts.reject);
    statValues.crash.textContent = String(res.counts.crash);
    statValues.hang.textContent = String(res.counts.hang);
    statValues.size.textContent = `${res.static_size} / ${res.dynamic_steps_valid_e}`;

    verdictBanner.classList.remove("hidden", "banner-ok", "banner-error", "banner-info");
    if (!res.passed_functional) {
      verdictBanner.classList.add("banner-error");
      verdictBanner.textContent = `FUNCTIONAL CHECK FAILED — ${res.functional_failures.length} failing test vector(s). Fault sweep skipped.`;
    } else if (res.passed_level) {
      verdictBanner.classList.add("banner-ok");
      verdictBanner.textContent =
        `LEVEL ${res.level} CLEARED — 0 bypasses across ${res.runs.toLocaleString()} fault runs ` +
        `(static ${res.static_size} insn, dynamic E ${res.dynamic_steps_valid_e} steps).`;
      const lvl = res.level as GlitchLevel;
      if (lvl === 1 || lvl === 2 || lvl === 3) {
        progress = recordBlueWin(progress, lvl, res.static_size, res.dynamic_steps_valid_e);
        renderProgressUI();
      }
    } else {
      verdictBanner.classList.add("banner-error");
      verdictBanner.textContent =
        `BYPASSES DETECTED — ${res.skip_bypasses} SKIP + ${res.flip_bypasses} FLIP bypass(es) ` +
        `out of ${res.runs.toLocaleString()} runs. Click any bypass below to inspect its trace.`;
    }

    // Functional failures table
    while (funcFailBody.firstChild) funcFailBody.removeChild(funcFailBody.firstChild);
    if (!res.passed_functional) {
      funcFailWrap.classList.remove("hidden");
      const shown = res.functional_failures.slice(0, 50);
      funcFailTitle.textContent =
        `Functional Failures (${res.functional_failures.length}` +
        `${res.functional_failures.length > shown.length ? `, showing first ${shown.length}` : ""})`;
      for (const f of shown) {
        const tr = el("tr");
        tr.append(
          el("td", "mono", f.kind),
          el("td", "mono", f.expected),
          el("td", "mono badge-fail", f.got),
          el("td", "mono", String(f.steps)),
        );
        funcFailBody.append(tr);
      }
    } else {
      funcFailWrap.classList.add("hidden");
    }

    // Bypasses table
    while (bypassBody.firstChild) bypassBody.removeChild(bypassBody.firstChild);
    if (res.bypasses.length > 0) {
      bypassWrap.classList.remove("hidden");
      const totalByp = res.skip_bypasses + res.flip_bypasses;
      bypassTitle.textContent =
        `Bypasses Found (showing ${res.bypasses.length} of ${totalByp}) — click Replay to trace`;
      res.bypasses.forEach((b, idx) => {
        const tr = el("tr", "bypass-row");
        const actTd = el("td");
        const replayBtn = el("button", "btn btn-sm btn-accent", "Replay");
        replayBtn.type = "button";
        replayBtn.setAttribute("aria-label", `Replay bypass ${idx + 1}: ${formatFault(b.fault)} on Vector ${b.vector}`);
        replayBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          void replayBlueBypass(b);
        });
        actTd.append(replayBtn);

        tr.append(
          el("td", "mono muted", String(idx + 1)),
          el("td", "mono", b.vector),
          el("td", "mono", formatFault(b.fault)),
          el("td", "mono", String(b.steps)),
          actTd,
        );
        tr.addEventListener("click", () => {
          void replayBlueBypass(b);
        });
        bypassBody.append(tr);
      });
    } else {
      bypassWrap.classList.add("hidden");
    }
  }

  async function runBlueCheck(): Promise<void> {
    if (blueRunning) return;
    clearBlueError();
    const myToken = blueReqToken + 1;
    blueReqToken = myToken;
    blueRunning = true;
    verifyBtn.disabled = true;
    cancelBtn.disabled = false;
    blueProgressBar.value = 0;
    blueProgressLabel.textContent = `Starting Level ${level} verification sweep...`;

    const source = textarea.value;
    const asmResp = await client.call<{ source: string }, AssembledInsn[]>(
      "glitch",
      "assemble",
      { source },
    );
    if (myToken !== blueReqToken) return;
    if (!asmResp.ok || !asmResp.data) {
      blueRunning = false;
      verifyBtn.disabled = false;
      cancelBtn.disabled = true;
      blueProgressLabel.textContent = "Assembly failed.";
      showBlueError(asmResp.error);
      return;
    }
    blueLastSource = source;
    blueLastInsns = asmResp.data;

    const resp = await client.call<{ source: string; level: number }, CheckResult>(
      "glitch",
      "check",
      { source, level },
      (done, total) => {
        if (myToken !== blueReqToken) return;
        const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
        blueProgressBar.value = pct;
        blueProgressLabel.textContent = `Sweeping faults: ${done.toLocaleString()} / ${total.toLocaleString()} runs (${pct}%)`;
      },
    );

    if (myToken !== blueReqToken) return;
    blueRunning = false;
    verifyBtn.disabled = false;
    cancelBtn.disabled = true;

    if (!resp.ok || !resp.data) {
      blueProgressBar.value = 0;
      blueProgressLabel.textContent = "Verification failed.";
      showBlueError(resp.error);
      return;
    }

    blueProgressBar.value = 100;
    blueProgressLabel.textContent = resp.data.passed_functional
      ? `Completed ${resp.data.runs.toLocaleString()} runs.`
      : "Stopped after functional check failure.";
    renderBlueResult(resp.data);
  }

  // ---- Wire Events ----
  redTab.addEventListener("click", () => setMode("red"));
  blueTab.addEventListener("click", () => setMode("blue"));

  resetProgressBtn.addEventListener("click", () => {
    progress = resetProgress();
    renderProgressUI();
  });

  vecSelect.addEventListener("change", () => {
    const val = vecSelect.value;
    if (val === "A" || val === "B" || val === "E") {
      redVector = val;
      void loadBaselineSteps(redVector).then(() => runRedTrace(redFaultKind !== "none"));
    }
  });

  kindSelect.addEventListener("change", () => {
    const val = kindSelect.value;
    if (val === "none" || val === "skip" || val === "flip") {
      redFaultKind = val;
      syncFaultControls();
    }
  });

  stepInput.addEventListener("input", () => {
    const parsed = Number.parseInt(stepInput.value, 10);
    if (!Number.isNaN(parsed)) {
      redT = Math.max(0, Math.min(499, parsed));
      renderTimelineRibbon();
    }
  });

  regSelect.addEventListener("change", () => {
    const parsed = Number.parseInt(regSelect.value, 10);
    if (!Number.isNaN(parsed)) {
      redReg = Math.max(1, Math.min(31, parsed));
    }
  });

  bitSelect.addEventListener("change", () => {
    const parsed = Number.parseInt(bitSelect.value, 10);
    if (!Number.isNaN(parsed)) {
      redBit = Math.max(0, Math.min(31, parsed));
      syncBitPickerButtons();
    }
  });

  injectBtn.addEventListener("click", () => {
    void runRedTrace(redFaultKind !== "none");
  });

  clearFaultBtn.addEventListener("click", () => {
    redFaultKind = "none";
    syncFaultControls();
    void runRedTrace(false);
  });

  textarea.addEventListener("input", () => {
    if (blueErrorLine !== null) {
      blueErrorLine = null;
    }
    renderGutter();
  });

  textarea.addEventListener("scroll", () => {
    gutter.scrollTop = textarea.scrollTop;
  });

  verifyBtn.addEventListener("click", () => {
    void runBlueCheck();
  });

  cancelBtn.addEventListener("click", () => {
    blueReqToken += 1;
    blueRunning = false;
    client.cancelAll();
    verifyBtn.disabled = false;
    cancelBtn.disabled = true;
    blueProgressBar.value = 0;
    blueProgressLabel.textContent = "Cancelled — worker terminated and respawned cleanly.";
  });

  traceBaseBtn.addEventListener("click", () => {
    void traceBlueBaseline();
  });

  loadVulnBtn.addEventListener("click", () => {
    if (vulnData) {
      textarea.value = vulnData.source;
      clearBlueError();
      renderGutter();
    }
  });

  // ---- Initial Load ----
  renderProgressUI();
  syncFaultControls();
  renderGutter();

  void (async () => {
    const vulnResp = await client.call<Record<string, never>, VulnData>("glitch", "vuln", {});
    if (!vulnResp.ok || !vulnResp.data) {
      redStatus.textContent = `Init error: ${errorToText(vulnResp.error)}`;
      return;
    }
    vulnData = vulnResp.data;
    textarea.value = vulnData.source;
    renderGutter();

    specBody.textContent =
      `E (valid):  ${formatHexWords(vulnData.vectors.E)} | ` +
      `A (bad):    ${formatHexWords(vulnData.vectors.A)} | ` +
      `B (1-bit):  ${formatHexWords(vulnData.vectors.B)} | ` +
      `RAM: 0x2000..0x200F computed, 0x2010..0x201F expected, sp=0x3000 | ` +
      `BOOT_MAGIC=${formatHex32(vulnData.boot_magic)}, REJECT_MAGIC=${formatHex32(vulnData.reject_magic)}`;

    const asmResp = await client.call<{ source: string }, AssembledInsn[]>(
      "glitch",
      "assemble",
      { source: vulnData.source },
    );
    if (asmResp.ok && asmResp.data) {
      vulnInsns = asmResp.data;
      blueLastSource = vulnData.source;
      blueLastInsns = asmResp.data;
    }

    await loadBaselineSteps(redVector);
    await runRedTrace(false);
  })();

  return container;
}
