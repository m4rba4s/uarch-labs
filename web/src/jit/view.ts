import type { InputError, LabWorkerClient } from "../worker/protocol";
import {
  JIT_STORAGE_KEY,
  loadJitProgress,
  recordJitAttackWin,
  recordJitFixWin,
  resetJitProgress,
} from "./storage";
import type {
  AttackReportWire,
  FixResultWire,
  JitLevelId,
  JitLevelsData,
  JitMode,
  JitProgress,
  MutantSpec,
  RegMapEntry,
  RuleFailureWire,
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

function renderGutter(gutter: HTMLElement, text: string, errLine: number | null): void {
  const count = Math.max(1, text.split("\n").length);
  while (gutter.firstChild) gutter.removeChild(gutter.firstChild);
  for (let i = 1; i <= count; i += 1) {
    const isErr = errLine === i;
    gutter.append(
      el("div", isErr ? "gutter-line gutter-line-error" : "gutter-line", isErr ? `${i}!` : String(i)),
    );
  }
}

export function createJitLiar(client: LabWorkerClient): HTMLElement {
  const container = el("div", "jit-liar");

  let progress: JitProgress = loadJitProgress();
  let levels: MutantSpec[] = [];
  let initRegs: string[] = [];
  let regMap: RegMapEntry[] = [];
  let maxBpfInsns = 64;
  let maxRuleLines = 64;

  let mode: JitMode = "attack";
  let activeLevelId: JitLevelId = "L1";
  let attackErrLine: number | null = null;
  let fixErrLine: number | null = null;
  let fixReqToken = 0;
  let fixRunning = false;

  // Per-level in-memory drafts for Red BPF source & Blue T86 rule text
  const attackDrafts = new Map<JitLevelId, string>();
  const fixDrafts = new Map<JitLevelId, string>();

  function currentSpec(): MutantSpec | null {
    return levels.find((l) => l.id === activeLevelId) ?? null;
  }

  // ---- Top Control Strip ----
  const topBar = el("section", "arena-topbar");
  const topRow = el("div", "topbar-row");

  const modeTabs = el("div", "mode-tabs");
  modeTabs.setAttribute("role", "tablist");
  modeTabs.setAttribute("aria-label", "JIT Liar mode");

  const attackTab = el("button", "mode-tab mode-tab-red active", "Red Mode: Expose JIT Bug");
  attackTab.type = "button";
  attackTab.id = "jit-tab-attack";
  attackTab.setAttribute("role", "tab");
  attackTab.setAttribute("aria-controls", "jit-panel-attack");
  attackTab.setAttribute("aria-selected", "true");

  const fixTab = el("button", "mode-tab mode-tab-blue", "Blue Mode: Patch T86 Rule");
  fixTab.type = "button";
  fixTab.id = "jit-tab-fix";
  fixTab.setAttribute("role", "tab");
  fixTab.setAttribute("aria-controls", "jit-panel-fix");
  fixTab.setAttribute("aria-selected", "false");

  modeTabs.append(attackTab, fixTab);

  const resetProgressBtn = el("button", "btn btn-sm btn-ghost", "Reset Progress");
  resetProgressBtn.type = "button";
  resetProgressBtn.title = `Clear saved completion state (${JIT_STORAGE_KEY})`;
  topRow.append(modeTabs, resetProgressBtn);

  const levelGrid = el("div", "jit-level-grid");
  levelGrid.setAttribute("role", "group");
  levelGrid.setAttribute("aria-label", "JIT Liar levels");

  const goalStrip = el("div", "goal-strip");
  const goalTag = el("span", "goal-tag mono", "L1 · RED");
  const goalText = el("span", "goal-text", "Loading levels...");
  goalStrip.append(goalTag, goalText);

  const refDetails = el("details", "spec-details");
  refDetails.append(
    el("summary", "spec-summary mono", "Register Map (r0–r10 → T86), Initial Values & ISA Reference"),
  );
  const refBody = el("div", "spec-body mono small-text");
  refDetails.append(refBody);

  topBar.append(topRow, levelGrid, goalStrip, refDetails);

  // ---- RED PANEL (Attack / Differential Test) ----
  const attackPanel = el("section", "mode-panel");
  attackPanel.id = "jit-panel-attack";
  attackPanel.setAttribute("role", "tabpanel");
  attackPanel.setAttribute("aria-labelledby", "jit-tab-attack");

  const attackTopCard = el("div", "panel");
  const attackSplit = el("div", "jit-split");

  // Left: eBPF editor
  const attackEditorCol = el("div", "trace-col");
  const aeHead = el("div", "panel-head");
  aeHead.append(
    el("h2", "panel-title", "eBPF Differential Probe"),
    el("span", "pill mono", "Max 64 insns · r10 RO"),
  );

  const attackErrBanner = el("div", "banner banner-error hidden");
  attackErrBanner.setAttribute("role", "alert");

  const attackEditorWrap = el("div", "editor-wrap");
  const attackGutter = el("div", "editor-gutter mono");
  attackGutter.setAttribute("aria-hidden", "true");
  const attackTextarea = document.createElement("textarea");
  attackTextarea.id = "jit-attack-editor";
  attackTextarea.className = "code-editor code-editor-compact mono";
  attackTextarea.spellcheck = false;
  attackTextarea.placeholder = "Enter eBPF subset instructions (e.g. mov32 r0, -1)...";
  attackTextarea.setAttribute("autocomplete", "off");
  attackTextarea.setAttribute("autocorrect", "off");
  attackTextarea.setAttribute("autocapitalize", "off");
  attackTextarea.setAttribute("aria-label", "eBPF differential program editor");
  attackTextarea.rows = 10;
  attackEditorWrap.append(attackGutter, attackTextarea);

  const attackActions = el("div", "actions");
  const runAttackBtn = el("button", "btn btn-red", "Run Differential Test");
  runAttackBtn.type = "button";
  const clearAttackBtn = el("button", "btn btn-ghost", "Clear");
  clearAttackBtn.type = "button";
  attackActions.append(runAttackBtn, clearAttackBtn);

  attackEditorCol.append(aeHead, attackErrBanner, attackEditorWrap, attackActions);

  // Right: Read-only Mutated T86 Rule
  const ruleInspectCol = el("div", "trace-col");
  const riHead = el("div", "panel-head");
  const mutatedRuleTitle = el("h2", "panel-title", "Mutated T86 Rule (Read-Only)");
  const mutatedRuleKeyPill = el("span", "pill mono pill-fail", "—");
  riHead.append(mutatedRuleTitle, mutatedRuleKeyPill);

  const mutatedRuleBox = el("div", "mutated-rule-box mono small-text");
  ruleInspectCol.append(riHead, mutatedRuleBox);

  attackSplit.append(attackEditorCol, ruleInspectCol);
  attackTopCard.append(attackSplit);

  // Red Report Card
  const attackReportCard = el("div", "panel");
  const arHead = el("div", "panel-head");
  arHead.append(el("h2", "panel-title", "Differential Execution Report"));
  const attackMeta = el("span", "mono small-text muted", "Idle");
  arHead.append(attackMeta);

  const attackVerdict = el("div", "banner hidden");
  attackVerdict.setAttribute("role", "status");

  const attackTableWrap = el("div", "table-wrap hidden");
  const attackTable = el("table", "verify-table");
  const attackThead = el("thead");
  const ahr = el("tr");
  for (const col of ["BPF", "T86", "Interpreter (64-bit hex)", "Mutant JIT (hex / TRAP)", "Status"]) {
    ahr.append(el("th", undefined, col));
  }
  attackThead.append(ahr);
  const attackTbody = el("tbody");
  attackTable.append(attackThead, attackTbody);
  attackTableWrap.append(attackTable);

  const disasmDetails = el("details", "spec-details hidden");
  disasmDetails.append(el("summary", "spec-summary mono", "Lowered T86 Disassembly (Mutant JIT)"));
  const disasmBox = el("div", "t86-disasm mono small-text");
  disasmDetails.append(disasmBox);

  attackReportCard.append(arHead, attackVerdict, attackTableWrap, disasmDetails);
  attackPanel.append(attackTopCard, attackReportCard);

  // ---- BLUE PANEL (Fix Rule / Corpus Verification) ----
  const fixPanel = el("section", "mode-panel hidden");
  fixPanel.id = "jit-panel-fix";
  fixPanel.setAttribute("role", "tabpanel");
  fixPanel.setAttribute("aria-labelledby", "jit-tab-fix");

  const fixEditorCard = el("div", "panel");
  const feHead = el("div", "panel-head");
  const fixRuleTitle = el("h2", "panel-title", "T86 Lowering Rule Editor");
  const fixRulePill = el("span", "pill mono", "Forward-only · max 64 lines");
  feHead.append(fixRuleTitle, fixRulePill);

  const fixErrBanner = el("div", "banner banner-error hidden");
  fixErrBanner.setAttribute("role", "alert");

  const fixEditorWrap = el("div", "editor-wrap");
  const fixGutter = el("div", "editor-gutter mono");
  fixGutter.setAttribute("aria-hidden", "true");
  const fixTextarea = document.createElement("textarea");
  fixTextarea.id = "jit-fix-editor";
  fixTextarea.className = "code-editor code-editor-compact mono";
  fixTextarea.spellcheck = false;
  fixTextarea.setAttribute("autocomplete", "off");
  fixTextarea.setAttribute("autocorrect", "off");
  fixTextarea.setAttribute("autocapitalize", "off");
  fixTextarea.setAttribute("aria-label", "T86 lowering rule editor");
  fixTextarea.rows = 14;
  fixEditorWrap.append(fixGutter, fixTextarea);

  const fixActions = el("div", "actions blue-toolbar");
  const verifyFixBtn = el("button", "btn btn-blue", "Verify Full Corpus");
  verifyFixBtn.type = "button";
  const cancelFixBtn = el("button", "btn", "Cancel");
  cancelFixBtn.type = "button";
  cancelFixBtn.disabled = true;
  const resetRuleBtn = el("button", "btn btn-ghost", "Reset to Mutated Rule");
  resetRuleBtn.type = "button";
  fixActions.append(verifyFixBtn, cancelFixBtn, resetRuleBtn);

  const fixProgressWrap = el("div", "progress-wrap");
  const fixProgressLabel = el("div", "mono small-text muted", "Ready to verify rule corpus.");
  const fixProgressBar = document.createElement("progress");
  fixProgressBar.className = "progress";
  fixProgressBar.max = 100;
  fixProgressBar.value = 0;
  fixProgressBar.setAttribute("aria-label", "JIT rule corpus verification progress");
  fixProgressWrap.append(fixProgressLabel, fixProgressBar);

  fixEditorCard.append(feHead, fixErrBanner, fixEditorWrap, fixActions, fixProgressWrap);

  // Blue Report Card
  const fixReportCard = el("div", "panel");
  const frHead = el("div", "panel-head");
  frHead.append(el("h2", "panel-title", "Corpus Verification Report"));
  const fixMeta = el("span", "mono small-text muted", "No run yet");
  frHead.append(fixMeta);

  const fixVerdict = el("div", "banner hidden");
  fixVerdict.setAttribute("role", "status");

  const fixStats = el("div", "stats-grid");
  const fixStatVals: Record<string, HTMLElement> = {};
  for (const [k, label] of [
    ["rule", "Rule Key"],
    ["total", "Total Cases"],
    ["failing", "Failing Cases"],
    ["status", "Status"],
  ] as const) {
    const card = el("div", "stat-card");
    card.append(el("div", "stat-label mono", label));
    const v = el("div", "stat-val mono", "—");
    card.append(v);
    fixStats.append(card);
    fixStatVals[k] = v;
  }

  const firstFailWrap = el("div", "sub-section hidden");
  const firstFailTitle = el("h3", "subpanel-title", "First Failing Counterexample");
  const firstFailMeta = el("div", "mono small-text muted fail-meta", "");
  const firstFailTableWrap = el("div", "table-wrap");
  const firstFailTable = el("table", "verify-table");
  const ffThead = el("thead");
  const fhr = el("tr");
  for (const col of ["BPF", "Initial (hex64)", "Interpreter (hex64)", "Patched JIT (hex / TRAP)", "Status"]) {
    fhr.append(el("th", undefined, col));
  }
  ffThead.append(fhr);
  const ffTbody = el("tbody");
  firstFailTable.append(ffThead, ffTbody);
  firstFailTableWrap.append(firstFailTable);
  firstFailWrap.append(firstFailTitle, firstFailMeta, firstFailTableWrap);

  fixReportCard.append(frHead, fixVerdict, fixStats, firstFailWrap);
  fixPanel.append(fixEditorCard, fixReportCard);

  container.append(topBar, attackPanel, fixPanel);

  // ---- Helpers ----
  function renderRefDetails(): void {
    const mapText = regMap.map((m) => `${m.bpf}->${m.t86}`).join(", ");
    const initText = initRegs.map((v, i) => `r${i}=${v}`).join(" ");
    refBody.textContent =
      `BPF→T86 map: ${mapText} | Scratch: r9, r10, r11 (POISON=0xdeadbeefcafef00d) | ` +
      `Initial regs: ${initText} | ` +
      `eBPF ops: lddw, mov, neg, add, sub, mul, div, sdiv, mod, smod, or, and, xor, lsh, rsh, arsh (+32 variants), movsx8/16/32, movsx8_32/16_32, exit | ` +
      `Limits: ${maxBpfInsns} eBPF insns, ${maxRuleLines} T86 rule lines, strictly forward-only jumps (no loops).`;
  }

  function renderLevelCards(): void {
    while (levelGrid.firstChild) levelGrid.removeChild(levelGrid.firstChild);
    for (const spec of levels) {
      const btn = el("button", "level-card");
      btn.type = "button";
      const active = spec.id === activeLevelId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");

      const top = el("div", "level-card-top");
      top.append(
        el("span", "level-title", spec.id),
        el("span", "mono muted small-text", spec.rule_key),
      );
      const badges = el("div", "level-badges");
      const atkDone = progress.attack[spec.id];
      const fixDone = progress.fix[spec.id];
      badges.append(
        el("span", atkDone ? "comp-badge comp-done-red" : "comp-badge comp-pending", atkDone ? "RED ✓" : "RED: —"),
        el("span", fixDone ? "comp-badge comp-done-blue" : "comp-badge comp-pending", fixDone ? "BLUE ✓" : "BLUE: —"),
      );
      btn.append(top, badges);
      btn.addEventListener("click", () => {
        saveDrafts();
        activeLevelId = spec.id;
        loadLevelIntoViews();
      });
      levelGrid.append(btn);
    }
  }

  function saveDrafts(): void {
    attackDrafts.set(activeLevelId, attackTextarea.value);
    fixDrafts.set(activeLevelId, fixTextarea.value);
  }

  function loadLevelIntoViews(): void {
    const spec = currentSpec();
    if (!spec) return;

    goalTag.textContent = `${spec.id} · ${mode === "attack" ? "RED" : "BLUE"}`;
    goalText.textContent = `${spec.title.replace(/^[^—]+—\s*/, "")}: ${spec.description}`;

    mutatedRuleKeyPill.textContent = spec.rule_key;
    while (mutatedRuleBox.firstChild) mutatedRuleBox.removeChild(mutatedRuleBox.firstChild);
    spec.mutated_body.forEach((line, idx) => {
      const row = el("div", "rule-line");
      row.append(
        el("span", "rule-line-no muted", String(idx + 1)),
        el("span", "rule-line-text", line),
      );
      mutatedRuleBox.append(row);
    });

    fixRuleTitle.textContent = `T86 Lowering Rule Editor (${spec.rule_key})`;

    attackTextarea.value = attackDrafts.get(spec.id) ?? "";
    attackErrLine = null;
    attackErrBanner.classList.add("hidden");
    renderGutter(attackGutter, attackTextarea.value, null);

    fixTextarea.value = fixDrafts.get(spec.id) ?? spec.mutated_body.join("\n");
    fixErrLine = null;
    fixErrBanner.classList.add("hidden");
    renderGutter(fixGutter, fixTextarea.value, null);

    renderLevelCards();
  }

  function setMode(next: JitMode): void {
    mode = next;
    const isAttack = next === "attack";
    attackTab.classList.toggle("active", isAttack);
    attackTab.setAttribute("aria-selected", isAttack ? "true" : "false");
    fixTab.classList.toggle("active", !isAttack);
    fixTab.setAttribute("aria-selected", !isAttack ? "true" : "false");
    attackPanel.classList.toggle("hidden", !isAttack);
    fixPanel.classList.toggle("hidden", isAttack);
    const spec = currentSpec();
    if (spec) {
      goalTag.textContent = `${spec.id} · ${isAttack ? "RED" : "BLUE"}`;
    }
  }

  function renderAttackReport(rep: AttackReportWire): void {
    attackMeta.textContent = `${rep.level} · rule ${rep.rule_key} · ${rep.bpf_insns.length} BPF insn(s)`;
    attackVerdict.classList.remove("hidden", "banner-ok", "banner-error", "banner-info");

    const mutOut = rep.mutant_report.jit_outcome;
    if (rep.passed) {
      attackVerdict.classList.add("banner-ok");
      const detail =
        mutOut.kind === "trap"
          ? `Mutant JIT trapped with ${mutOut.value}`
          : `Diverged register(s): ${rep.mutant_report.diff_regs.map((r) => `r${r}`).join(", ")}`;
      attackVerdict.textContent = `LEVEL ${rep.level} RED CLEARED — Good JIT matches interpreter; ${detail}.`;
      if (!progress.attack[rep.level]) {
        progress = recordJitAttackWin(progress, rep.level);
        renderLevelCards();
      }
    } else if (rep.good_report.diverged) {
      attackVerdict.classList.add("banner-error");
      attackVerdict.textContent = "Unexpected: reference JIT diverged from interpreter.";
    } else {
      attackVerdict.classList.add("banner-info");
      attackVerdict.textContent = "NO DIVERGENCE — Mutant JIT matched the interpreter on this program. Try a different input or register!";
    }

    attackTableWrap.classList.remove("hidden");
    while (attackTbody.firstChild) attackTbody.removeChild(attackTbody.firstChild);

    const diffSet = new Set(rep.mutant_report.diff_regs);
    for (let i = 0; i < 11; i += 1) {
      const tr = el("tr");
      const isTrap = mutOut.kind === "trap";
      const isDiff = diffSet.has(i);
      if (isDiff) tr.classList.add("row-diff");

      const t86Name = regMap[i]?.t86 ?? "?";
      const interpHex = rep.mutant_report.interp_regs[i] ?? "—";
      const jitCell = el("td", "mono");
      if (isTrap) {
        jitCell.append(el("span", "trap-pill", `TRAP(${mutOut.value})`));
      } else {
        jitCell.textContent = mutOut.value[i] ?? "—";
      }

      const statusText = isTrap ? "TRAP" : isDiff ? "DIFF" : "ok";
      const statusCls = isTrap || isDiff ? "mono badge-fail" : "mono muted";
      tr.append(
        el("td", "mono", `r${i}`),
        el("td", "mono muted", t86Name),
        el("td", "mono", interpHex),
        jitCell,
        el("td", statusCls, statusText),
      );
      attackTbody.append(tr);
    }

    disasmDetails.classList.remove("hidden");
    while (disasmBox.firstChild) disasmBox.removeChild(disasmBox.firstChild);
    rep.mutant_report.t86_disasm.forEach((line, pc) => {
      const row = el("div", "rule-line");
      row.append(
        el("span", "rule-line-no muted", String(pc)),
        el("span", "rule-line-text", line),
      );
      disasmBox.append(row);
    });
  }

  function renderFirstFailure(ff: RuleFailureWire | null): void {
    while (ffTbody.firstChild) ffTbody.removeChild(ffTbody.firstChild);
    if (!ff) {
      firstFailWrap.classList.add("hidden");
      return;
    }
    firstFailWrap.classList.remove("hidden");
    const out = ff.jit_outcome;
    const summary =
      out.kind === "trap"
        ? `TRAP(${out.value})`
        : `diff regs: ${ff.diff_regs.map((r) => `r${r}`).join(", ")}`;
    firstFailMeta.textContent = `Input: ${ff.bpf_text} · ${summary}`;

    const diffSet = new Set(ff.diff_regs);
    for (let i = 0; i < 11; i += 1) {
      const tr = el("tr");
      const isDiff = diffSet.has(i);
      const isTrap = out.kind === "trap";
      if (isDiff) tr.classList.add("row-diff");

      const jitTd = el("td", "mono");
      if (isTrap) {
        jitTd.append(el("span", "trap-pill", `TRAP(${out.value})`));
      } else {
        jitTd.textContent = out.value[i] ?? "—";
      }

      tr.append(
        el("td", "mono", `r${i}`),
        el("td", "mono muted", ff.init_regs[i] ?? "—"),
        el("td", "mono", ff.interp_regs[i] ?? "—"),
        jitTd,
        el("td", isTrap || isDiff ? "mono badge-fail" : "mono muted", isTrap ? "TRAP" : isDiff ? "DIFF" : "ok"),
      );
      ffTbody.append(tr);
    }
  }

  function renderFixResult(res: FixResultWire): void {
    fixMeta.textContent = `${res.level} · rule ${res.rule_key} · ${res.total.toLocaleString()} cases`;
    fixStatVals.rule.textContent = res.rule_key;
    fixStatVals.total.textContent = res.total.toLocaleString();
    fixStatVals.failing.textContent = res.failing.toLocaleString();
    fixStatVals.status.textContent = res.passed ? "PASS" : "FAIL";

    fixVerdict.classList.remove("hidden", "banner-ok", "banner-error", "banner-info");
    if (res.passed) {
      fixVerdict.classList.add("banner-ok");
      fixVerdict.textContent = `LEVEL ${res.level} BLUE CLEARED — 0 / ${res.total.toLocaleString()} failures!`;
      if (!progress.fix[res.level]) {
        progress = recordJitFixWin(progress, res.level);
        renderLevelCards();
      }
    } else {
      fixVerdict.classList.add("banner-error");
      fixVerdict.textContent = `RULE FAILED — ${res.failing.toLocaleString()} / ${res.total.toLocaleString()} failing cases. Inspect first failure below.`;
    }

    renderFirstFailure(res.first_failure);
  }

  async function runAttack(): Promise<void> {
    const spec = currentSpec();
    if (!spec) return;
    attackErrLine = null;
    attackErrBanner.classList.add("hidden");
    renderGutter(attackGutter, attackTextarea.value, null);
    attackMeta.textContent = "Running differential test...";

    const resp = await client.call<{ level: JitLevelId; source: string }, AttackReportWire>(
      "jit",
      "attack",
      { level: spec.id, source: attackTextarea.value },
    );

    if (!resp.ok || !resp.data) {
      attackMeta.textContent = "Error";
      attackErrBanner.classList.remove("hidden");
      attackErrBanner.textContent = errorToText(resp.error);
      attackErrLine = isInputError(resp.error) ? resp.error.line : null;
      renderGutter(attackGutter, attackTextarea.value, attackErrLine);
      return;
    }

    renderAttackReport(resp.data);
  }

  async function runFix(): Promise<void> {
    const spec = currentSpec();
    if (!spec || fixRunning) return;

    fixErrLine = null;
    fixErrBanner.classList.add("hidden");
    renderGutter(fixGutter, fixTextarea.value, null);

    const myToken = fixReqToken + 1;
    fixReqToken = myToken;
    fixRunning = true;
    verifyFixBtn.disabled = true;
    cancelFixBtn.disabled = false;
    fixProgressBar.value = 0;
    fixProgressLabel.textContent = `Validating and sweeping ${spec.rule_key}...`;

    const rule_lines = fixTextarea.value.split("\n");
    const resp = await client.call<
      { level: JitLevelId; rule_lines: string[] },
      FixResultWire
    >("jit", "fix", { level: spec.id, rule_lines }, (done, total) => {
      if (myToken !== fixReqToken) return;
      const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
      fixProgressBar.value = pct;
      fixProgressLabel.textContent = `Sweeping corpus: slice ${done} / ${total} (${pct}%)`;
    });

    if (myToken !== fixReqToken) return;
    fixRunning = false;
    verifyFixBtn.disabled = false;
    cancelFixBtn.disabled = true;

    if (!resp.ok || !resp.data) {
      fixProgressBar.value = 0;
      fixProgressLabel.textContent = "Validation/sweep failed.";
      fixErrBanner.classList.remove("hidden");
      fixErrBanner.textContent = errorToText(resp.error);
      fixErrLine = isInputError(resp.error) ? resp.error.line : null;
      renderGutter(fixGutter, fixTextarea.value, fixErrLine);
      return;
    }

    fixProgressBar.value = 100;
    fixProgressLabel.textContent = `Completed ${resp.data.total.toLocaleString()} cases.`;
    renderFixResult(resp.data);
  }

  // ---- Wire Events ----
  attackTab.addEventListener("click", () => setMode("attack"));
  fixTab.addEventListener("click", () => setMode("fix"));

  resetProgressBtn.addEventListener("click", () => {
    progress = resetJitProgress();
    renderLevelCards();
  });

  attackTextarea.addEventListener("input", () => {
    attackDrafts.set(activeLevelId, attackTextarea.value);
    if (attackErrLine !== null) attackErrLine = null;
    renderGutter(attackGutter, attackTextarea.value, null);
  });
  attackTextarea.addEventListener("scroll", () => {
    attackGutter.scrollTop = attackTextarea.scrollTop;
  });

  runAttackBtn.addEventListener("click", () => {
    void runAttack();
  });
  clearAttackBtn.addEventListener("click", () => {
    attackTextarea.value = "";
    attackDrafts.set(activeLevelId, "");
    attackErrLine = null;
    attackErrBanner.classList.add("hidden");
    renderGutter(attackGutter, "", null);
  });

  fixTextarea.addEventListener("input", () => {
    fixDrafts.set(activeLevelId, fixTextarea.value);
    if (fixErrLine !== null) fixErrLine = null;
    renderGutter(fixGutter, fixTextarea.value, null);
  });
  fixTextarea.addEventListener("scroll", () => {
    fixGutter.scrollTop = fixTextarea.scrollTop;
  });

  verifyFixBtn.addEventListener("click", () => {
    void runFix();
  });
  cancelFixBtn.addEventListener("click", () => {
    if (!fixRunning) return;
    fixReqToken += 1;
    fixRunning = false;
    client.cancelAll();
    verifyFixBtn.disabled = false;
    cancelFixBtn.disabled = true;
    fixProgressBar.value = 0;
    fixProgressLabel.textContent = "Cancelled — worker terminated and respawned.";
  });
  resetRuleBtn.addEventListener("click", () => {
    const spec = currentSpec();
    if (!spec) return;
    const text = spec.mutated_body.join("\n");
    fixTextarea.value = text;
    fixDrafts.set(spec.id, text);
    fixErrLine = null;
    fixErrBanner.classList.add("hidden");
    renderGutter(fixGutter, text, null);
  });

  // ---- Initial Load ----
  void (async () => {
    const resp = await client.call<Record<string, never>, JitLevelsData>("jit", "levels", {});
    if (!resp.ok || !resp.data) {
      goalText.textContent = `Init error: ${errorToText(resp.error)}`;
      return;
    }
    levels = resp.data.levels;
    initRegs = resp.data.init_regs;
    regMap = resp.data.reg_map;
    maxBpfInsns = resp.data.max_bpf_insns;
    maxRuleLines = resp.data.max_rule_lines;
    renderRefDetails();
    loadLevelIntoViews();
  })();

  return container;
}
