import type { InputError, LabWorkerClient } from "../worker/protocol";
import {
  BARRIER_STORAGE_KEY,
  loadBarrierProgress,
  progressKey,
  recordBarrierClear,
  resetBarrierProgress,
} from "./storage";
import type {
  BarrierCosts,
  BarrierLevelId,
  BarrierLevelsData,
  BarrierProgress,
  Counterexample,
  FenceKind,
  HighOp,
  LevelCheckResult,
  LevelSpec,
  LitmusResult,
  MemoryModel,
  ThreadAnnotations,
  ValueRef,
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

function formatVal(v: ValueRef): string {
  return String(v.value);
}

function formatOp(op: HighOp, markedAcqRel: boolean): string {
  switch (op.op) {
    case "load": {
      const mn = op.acq || markedAcqRel ? "LDAR" : "LD";
      return `${mn} ${op.reg}, [${op.addr}]`;
    }
    case "store": {
      const mn = op.rel || markedAcqRel ? "STLR" : "ST";
      return `${mn} [${op.addr}], ${formatVal(op.val)}`;
    }
    case "fence":
      return `dmb.${op.kind}`;
    case "req":
      return op.cmp === "even"
        ? `REQ ${op.reg} even`
        : `REQ ${op.reg} ${op.cmp} ${formatVal(op.rhs)}`;
  }
}

function modelNote(model: MemoryModel): string {
  switch (model) {
    case "SC":
      return "SC (Sequential Consistency): program order is strictly preserved; no reorderings allowed.";
    case "TSO":
      return "TSO (x86-like): only store → later load (different address) may reorder; non-sy fences and LDAR/STLR are ignored.";
    case "WEAK":
      return "WEAK (educational relaxed model, not cross-checked against herd7): independent ops may reorder unless ordered by same-addr, deps, fences, or LDAR/STLR.";
  }
}

function fenceCost(kind: FenceKind, costs: BarrierCosts): number {
  switch (kind) {
    case "st":
      return costs.st;
    case "ld":
      return costs.ld;
    case "sy":
      return costs.sy;
  }
}

function formatSnapshot(map: Record<string, number>): string {
  const entries = Object.entries(map).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return "—";
  return entries.map(([k, v]) => `${k}=${v}`).join(", ");
}

function levelPar(spec: LevelSpec, model: MemoryModel): number {
  if (model === "SC") return 0;
  return model === "TSO" ? spec.par_tso : spec.par_weak;
}

export function createBarrierGolf(client: LabWorkerClient): HTMLElement {
  const container = el("div", "barrier-golf");

  let progress: BarrierProgress = loadBarrierProgress();
  let levels: LevelSpec[] = [];
  let costs: BarrierCosts = { st: 3, ld: 3, sy: 6, acq: 2, rel: 2 };
  let maxStates = 2_000_000;
  let activeModel: MemoryModel = "WEAK";
  let activeLevelId: BarrierLevelId = "MP";
  let checkToken = 0;
  let running = false;

  // Per-level annotations: levelId -> threadIdx -> { fences, acqRel }
  const annStore = new Map<
    BarrierLevelId,
    Array<{ fences: Map<number, FenceKind>; acqRel: Set<number> }>
  >();

  // Counterexample playback state
  let currentCe: Counterexample | null = null;
  let ceStepIdx = 0;
  let ceRows: HTMLTableRowElement[] = [];

  function getAnnotationsFor(spec: LevelSpec) {
    let list = annStore.get(spec.id);
    if (!list || list.length !== spec.threads.length) {
      list = spec.threads.map(() => ({
        fences: new Map<number, FenceKind>(),
        acqRel: new Set<number>(),
      }));
      annStore.set(spec.id, list);
    }
    return list;
  }

  function currentSpec(): LevelSpec | null {
    return levels.find((l) => l.id === activeLevelId) ?? null;
  }

  function computeCost(spec: LevelSpec): number {
    const anns = getAnnotationsFor(spec);
    let total = 0;
    for (let t = 0; t < spec.threads.length; t += 1) {
      const a = anns[t];
      for (const fk of a.fences.values()) {
        total += fenceCost(fk, costs);
      }
      for (const idx of a.acqRel.values()) {
        const op = spec.threads[t]?.[idx];
        if (op?.op === "load") total += costs.acq;
        else if (op?.op === "store") total += costs.rel;
      }
    }
    return total;
  }

  function buildPayloadAnnotations(spec: LevelSpec): ThreadAnnotations[] {
    return getAnnotationsFor(spec).map((a) => {
      const fences: Record<string, FenceKind> = {};
      for (const [gap, fk] of a.fences.entries()) {
        fences[String(gap)] = fk;
      }
      const acq_rel = Array.from(a.acqRel.values()).sort((x, y) => x - y);
      return { fences, acq_rel };
    });
  }

  // ---- Top Control Strip ----
  const topBar = el("section", "arena-topbar");
  const topRow = el("div", "topbar-row");

  const modelTabs = el("div", "mode-tabs");
  modelTabs.setAttribute("role", "radiogroup");
  modelTabs.setAttribute("aria-label", "Memory model");

  const modelBtns = new Map<MemoryModel, HTMLButtonElement>();
  for (const m of ["SC", "TSO", "WEAK"] as const) {
    const btn = el("button", "mode-tab model-tab", m);
    btn.type = "button";
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", m === activeModel ? "true" : "false");
    btn.addEventListener("click", () => {
      activeModel = m;
      syncModelButtons();
      renderLevelCards();
      renderScoreStrip();
      void runCheck();
    });
    modelBtns.set(m, btn);
    modelTabs.append(btn);
  }

  const resetProgressBtn = el("button", "btn btn-sm btn-ghost", "Reset Progress");
  resetProgressBtn.type = "button";
  resetProgressBtn.title = `Clear saved completion state (${BARRIER_STORAGE_KEY})`;
  topRow.append(modelTabs, resetProgressBtn);

  const modelNoteEl = el("p", "muted small-text model-note", modelNote(activeModel));

  const levelGrid = el("div", "barrier-level-grid");
  levelGrid.setAttribute("role", "group");
  levelGrid.setAttribute("aria-label", "Barrier Golf levels");

  const goalStrip = el("div", "goal-strip");
  const goalTag = el("span", "goal-tag mono", "MP · WEAK");
  const goalText = el("span", "goal-text", "Loading levels...");
  goalStrip.append(goalTag, goalText);

  const scoreStrip = el("div", "actions barrier-score-strip");
  const costBadge = el("span", "pill mono cost-pill", "Cost: 0 / PAR: —");
  const checkBtn = el("button", "btn btn-blue", "Check Model");
  checkBtn.type = "button";
  const cancelBtn = el("button", "btn", "Cancel");
  cancelBtn.type = "button";
  cancelBtn.disabled = true;
  const clearAnnBtn = el("button", "btn btn-ghost", "Clear Annotations");
  clearAnnBtn.type = "button";
  scoreStrip.append(costBadge, checkBtn, cancelBtn, clearAnnBtn);

  const rulesDetails = el("details", "spec-details");
  rulesDetails.append(
    el("summary", "spec-summary mono", "Barrier Costs, Ordering Semantics & Limits"),
    el(
      "div",
      "spec-body mono small-text",
      "Costs: dmb.st (+3) orders store→store | dmb.ld (+3) orders load→load/store | " +
        "dmb.sy (+6) full barrier | LDAR acquire (+2) prevents later ops crossing before load | " +
        "STLR release (+2) prevents earlier ops crossing after store | " +
        "TSO ignores dmb.st, dmb.ld, LDAR, and STLR — only dmb.sy orders store→load. " +
        "Aborted threads (failed REQ) cancel only later ops in program order and drop their registers. " +
        "State cap: 2,000,000 BFS states.",
    ),
  );

  topBar.append(topRow, modelNoteEl, levelGrid, goalStrip, scoreStrip, rulesDetails);

  // ---- Interactive Thread Editor ----
  const editorCard = el("section", "panel");
  const editorHead = el("div", "panel-head");
  editorHead.append(
    el("h2", "panel-title", "Thread Annotation Editor"),
    el("span", "pill mono", "Fences & LDAR/STLR"),
  );
  const initLine = el("div", "mono small-text muted init-line", "Initial memory: —");
  const threadsGrid = el("div", "threads-grid");
  editorCard.append(editorHead, initLine, threadsGrid);

  // ---- Verification Report & Counterexample ----
  const reportCard = el("section", "panel");
  const reportHead = el("div", "panel-head");
  reportHead.append(el("h2", "panel-title", "Exhaustive BFS Verification Report"));
  const reportMeta = el("span", "mono small-text muted", "Idle");
  reportHead.append(reportMeta);

  const verdictBanner = el("div", "banner hidden");
  verdictBanner.setAttribute("role", "status");

  const statsGrid = el("div", "stats-grid");
  const statEls: Record<string, HTMLElement> = {};
  for (const [k, label] of [
    ["cost", "Cost / PAR"],
    ["states", "States Explored"],
    ["outcomes", "Outcomes"],
    ["canpass", "All Threads Can Pass"],
  ] as const) {
    const card = el("div", "stat-card");
    card.append(el("div", "stat-label mono", label));
    const v = el("div", "stat-val mono", "—");
    card.append(v);
    statsGrid.append(card);
    statEls[k] = v;
  }

  const ceWrap = el("div", "sub-section hidden");
  const ceHead = el("div", "panel-head");
  const ceTitle = el("h3", "subpanel-title", "Shortest Counterexample Trace");
  const ceFinal = el("div", "mono small-text muted", "");
  ceHead.append(ceTitle, ceFinal);

  const ceControls = el("div", "trace-controls");
  ceControls.setAttribute("role", "toolbar");
  ceControls.setAttribute("aria-label", "Counterexample trace playback");
  const ceBtnGroup = el("div", "btn-group");
  const ceFirstBtn = el("button", "btn btn-sm", "|<< First");
  ceFirstBtn.type = "button";
  const cePrevBtn = el("button", "btn btn-sm", "< Prev");
  cePrevBtn.type = "button";
  const ceNextBtn = el("button", "btn btn-sm", "Next >");
  ceNextBtn.type = "button";
  const ceLastBtn = el("button", "btn btn-sm", ">>| Last");
  ceLastBtn.type = "button";
  ceBtnGroup.append(ceFirstBtn, cePrevBtn, ceNextBtn, ceLastBtn);
  const ceStepLabel = el("span", "mono small-text muted", "Step 0 / 0");
  ceControls.append(ceBtnGroup, ceStepLabel);

  const ceMemBar = el("div", "mono small-text ce-mem-bar", "");

  const ceTableWrap = el("div", "table-wrap");
  const ceTable = el("table", "verify-table");
  const ceThead = el("thead");
  const chr = el("tr");
  for (const col of ["Step", "Thread", "Op #", "Operation", "Memory After", "Note"]) {
    chr.append(el("th", undefined, col));
  }
  ceThead.append(chr);
  const ceTbody = el("tbody");
  ceTable.append(ceThead, ceTbody);
  ceTableWrap.append(ceTable);

  ceWrap.append(ceHead, ceControls, ceMemBar, ceTableWrap);
  reportCard.append(reportHead, verdictBanner, statsGrid, ceWrap);

  // ---- 16 Litmus Reference Panel ----
  const litmusCard = el("section", "panel");
  const litmusHead = el("div", "panel-head");
  litmusHead.append(el("h2", "panel-title", "16 Canonical Litmus Tests (SC / TSO / WEAK)"));
  const litmusActions = el("div", "actions");
  const litmusSummary = el("span", "pill mono", "Pending");
  const litmusRunBtn = el("button", "btn btn-sm", "Re-run 16 Litmus Tests");
  litmusRunBtn.type = "button";
  litmusActions.append(litmusSummary, litmusRunBtn);
  litmusHead.append(litmusActions);

  const litmusNote = el(
    "p",
    "muted small-text model-note",
    "A = Allowed (reachable), F = Forbidden (unreachable). Expected column lists (SC, TSO, WEAK).",
  );
  const litmusWrap = el("div", "table-wrap");
  const litmusTable = el("table", "verify-table");
  const litmusThead = el("thead");
  const lhr = el("tr");
  for (const col of ["Test", "SC", "TSO", "WEAK", "Expected", "States (SC/TSO/WEAK)", "Status"]) {
    lhr.append(el("th", undefined, col));
  }
  litmusThead.append(lhr);
  const litmusTbody = el("tbody");
  litmusTable.append(litmusThead, litmusTbody);
  litmusWrap.append(litmusTable);
  litmusCard.append(litmusHead, litmusNote, litmusWrap);

  container.append(topBar, editorCard, reportCard, litmusCard);

  // ---- Renderers ----
  function syncModelButtons(): void {
    for (const [m, btn] of modelBtns.entries()) {
      const active = m === activeModel;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-checked", active ? "true" : "false");
    }
    modelNoteEl.textContent = modelNote(activeModel);
  }

  function renderScoreStrip(): void {
    const spec = currentSpec();
    if (!spec) return;
    const cost = computeCost(spec);
    const par = levelPar(spec, activeModel);
    goalTag.textContent = `${spec.id} · ${activeModel}`;
    goalText.textContent = spec.description;
    costBadge.textContent = `Cost: ${cost} / PAR: ${par}`;
  }

  function renderLevelCards(): void {
    while (levelGrid.firstChild) levelGrid.removeChild(levelGrid.firstChild);
    for (const spec of levels) {
      const btn = el("button", "level-card");
      btn.type = "button";
      const isActive = spec.id === activeLevelId;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");

      const top = el("div", "level-card-top");
      top.append(
        el("span", "level-title", spec.id),
        el("span", "mono muted small-text", `PAR ${levelPar(spec, activeModel)}`),
      );

      const saved = progress.cleared[progressKey(spec.id, activeModel)];
      const badgeRow = el("div", "level-badges");
      if (saved?.parHit) {
        badgeRow.append(el("span", "comp-badge comp-done-par", `PAR ✓ (${saved.bestCost})`));
      } else if (saved) {
        badgeRow.append(el("span", "comp-badge comp-done-blue", `SAFE (best ${saved.bestCost})`));
      } else {
        badgeRow.append(el("span", "comp-badge comp-pending", `${activeModel}: —`));
      }

      const sub = el("div", "small-text muted", spec.title.replace(/^[^—]+—\s*/, ""));
      btn.append(top, badgeRow, sub);
      btn.addEventListener("click", () => {
        activeLevelId = spec.id;
        renderLevelCards();
        renderScoreStrip();
        renderThreads();
        void runCheck();
      });
      levelGrid.append(btn);
    }
  }

  function renderThreads(): void {
    while (threadsGrid.firstChild) threadsGrid.removeChild(threadsGrid.firstChild);
    const spec = currentSpec();
    if (!spec) return;

    initLine.textContent = `Initial memory: ${formatSnapshot(spec.init)}`;
    const anns = getAnnotationsFor(spec);

    spec.threads.forEach((ops, tIdx) => {
      const tAnn = anns[tIdx];
      const card = el("div", "thread-card");
      card.append(el("div", "thread-head mono", `Thread T${tIdx}`));

      ops.forEach((op, opIdx) => {
        if (opIdx > 0) {
          const gapWrap = el("div", "fence-gap");
          const currentFence = tAnn.fences.get(opIdx) ?? "";
          gapWrap.classList.toggle("fence-gap-active", currentFence !== "");

          const selectId = `bg-gap-${spec.id}-t${tIdx}-g${opIdx}`;
          const lbl = el("label", "mono small-text muted fence-label", `Gap #${opIdx}`);
          lbl.setAttribute("for", selectId);

          const sel = document.createElement("select");
          sel.id = selectId;
          sel.className = "control fence-select mono";
          const options: Array<[string, string]> = [
            ["", "— no fence (0)"],
            ["st", `dmb.st (+${costs.st})`],
            ["ld", `dmb.ld (+${costs.ld})`],
            ["sy", `dmb.sy (+${costs.sy})`],
          ];
          for (const [val, text] of options) {
            const opt = document.createElement("option");
            opt.value = val;
            opt.textContent = text;
            sel.append(opt);
          }
          sel.value = currentFence;
          sel.addEventListener("change", () => {
            const v = sel.value;
            if (v === "st" || v === "ld" || v === "sy") {
              tAnn.fences.set(opIdx, v);
            } else {
              tAnn.fences.delete(opIdx);
            }
            gapWrap.classList.toggle("fence-gap-active", v !== "");
            renderScoreStrip();
            void runCheck();
          });

          gapWrap.append(lbl, sel);
          card.append(gapWrap);
        }

        const isMarked = tAnn.acqRel.has(opIdx);
        const row = el("div", "op-row");
        row.classList.toggle("op-row-marked", isMarked);
        row.append(
          el("span", "op-idx mono muted", `#${opIdx}`),
          el("span", "op-text mono", formatOp(op, isMarked)),
        );

        if (op.op === "load" || op.op === "store") {
          const isLoad = op.op === "load";
          const btnText = isMarked
            ? isLoad
              ? `LDAR ON (+${costs.acq})`
              : `STLR ON (+${costs.rel})`
            : isLoad
              ? `+acq LDAR (+${costs.acq})`
              : `+rel STLR (+${costs.rel})`;
          const toggle = el("button", isMarked ? "btn btn-sm btn-accent" : "btn btn-sm", btnText);
          toggle.type = "button";
          toggle.setAttribute("aria-pressed", isMarked ? "true" : "false");
          toggle.setAttribute(
            "aria-label",
            `Thread T${tIdx} op #${opIdx}: toggle ${isLoad ? "acquire LDAR" : "release STLR"}`,
          );
          toggle.addEventListener("click", () => {
            if (tAnn.acqRel.has(opIdx)) {
              tAnn.acqRel.delete(opIdx);
            } else {
              tAnn.acqRel.add(opIdx);
            }
            renderThreads();
            renderScoreStrip();
            void runCheck();
          });
          row.append(toggle);
        } else {
          row.append(el("span", "mono small-text muted", "ctrl"));
        }

        card.append(row);
      });

      threadsGrid.append(card);
    });
  }

  function renderCounterexampleStep(): void {
    if (!currentCe || currentCe.trace.length === 0) return;
    const total = currentCe.trace.length;
    ceStepIdx = Math.max(0, Math.min(total - 1, ceStepIdx));
    const ev = currentCe.trace[ceStepIdx];

    ceStepLabel.textContent = `Step ${ceStepIdx + 1} / ${total}`;
    ceFirstBtn.disabled = ceStepIdx <= 0;
    cePrevBtn.disabled = ceStepIdx <= 0;
    ceNextBtn.disabled = ceStepIdx >= total - 1;
    ceLastBtn.disabled = ceStepIdx >= total - 1;
    ceMemBar.textContent =
      `Step ${ev.step}: T${ev.thread} #${ev.op_idx} ${ev.op_text}` +
      `${ev.aborted_thread ? " [ABORT]" : ""} · Memory: ${formatSnapshot(ev.mem_snapshot)}`;

    ceRows.forEach((tr, idx) => {
      const active = idx === ceStepIdx;
      tr.classList.toggle("ce-step-active", active);
      if (active) tr.setAttribute("aria-current", "step");
      else tr.removeAttribute("aria-current");
    });
  }

  function renderCounterexample(ce: Counterexample | null): void {
    currentCe = ce;
    while (ceTbody.firstChild) ceTbody.removeChild(ceTbody.firstChild);
    ceRows = [];

    if (!ce || ce.trace.length === 0) {
      ceWrap.classList.add("hidden");
      return;
    }

    ceWrap.classList.remove("hidden");
    ceTitle.textContent = `Shortest Counterexample Trace (${ce.trace.length} steps)`;
    const regTxt = formatSnapshot(ce.regs);
    const memTxt = formatSnapshot(ce.mem);
    const abortedTxt = ce.aborted
      .map((ab, t) => (ab ? `T${t}:ABORT` : `T${t}:PASS`))
      .join(" ");
    ceFinal.textContent = `${abortedTxt} · Regs: ${regTxt} · Mem: ${memTxt}`;

    ce.trace.forEach((ev, idx) => {
      const tr = el("tr", "ce-row");
      tr.append(
        el("td", "mono", String(ev.step)),
        el("td", "mono", `T${ev.thread}`),
        el("td", "mono muted", `#${ev.op_idx}`),
        el("td", "mono", ev.op_text),
        el("td", "mono small-text", formatSnapshot(ev.mem_snapshot)),
        el("td", ev.aborted_thread ? "mono badge-fail" : "mono muted", ev.aborted_thread ? "ABORT" : "ok"),
      );
      tr.addEventListener("click", () => {
        ceStepIdx = idx;
        renderCounterexampleStep();
      });
      ceTbody.append(tr);
      ceRows.push(tr);
    });

    ceStepIdx = 0;
    renderCounterexampleStep();
  }

  function renderCheckResult(res: LevelCheckResult): void {
    reportMeta.textContent = `${res.level} · ${res.model} · Cost ${res.cost} / PAR ${res.par}`;
    statEls.cost.textContent = `${res.cost} / ${res.par}`;
    statEls.states.textContent = res.states_explored.toLocaleString();
    statEls.outcomes.textContent = String(res.outcomes);
    statEls.canpass.textContent = res.each_thread_can_pass ? "YES" : "NO";

    verdictBanner.classList.remove("hidden", "banner-ok", "banner-error", "banner-info");
    if (res.truncated) {
      verdictBanner.classList.add("banner-info");
      verdictBanner.textContent = `TRUNCATED — Stopped at ${res.states_explored.toLocaleString()} states (limit ${maxStates.toLocaleString()}).`;
    } else if (res.violated) {
      verdictBanner.classList.add("banner-error");
      const tlen = res.counterexample ? res.counterexample.trace.length : 0;
      verdictBanner.textContent = `VIOLATED — Forbidden outcome reachable in ${tlen} step(s). Add barriers or LDAR/STLR to forbid it.`;
    } else if (!res.each_thread_can_pass) {
      verdictBanner.classList.add("banner-error");
      verdictBanner.textContent = "INVALID — Not every thread can pass its REQ guards.";
    } else if (res.cost <= res.par) {
      verdictBanner.classList.add("banner-ok");
      verdictBanner.textContent = `SAFE — PAR HIT! Cost ${res.cost} <= PAR ${res.par} (${res.states_explored.toLocaleString()} states explored, 0 violations).`;
      progress = recordBarrierClear(progress, res.level, res.model, res.cost, res.par);
      renderLevelCards();
    } else {
      verdictBanner.classList.add("banner-info");
      verdictBanner.textContent = `SAFE — Valid defense at cost ${res.cost} (PAR is ${res.par}). Can you reduce the cost?`;
      progress = recordBarrierClear(progress, res.level, res.model, res.cost, res.par);
      renderLevelCards();
    }

    renderCounterexample(res.counterexample);
  }

  function renderLitmus(items: LitmusResult[]): void {
    while (litmusTbody.firstChild) litmusTbody.removeChild(litmusTbody.firstChild);
    const passedCount = items.filter((r) => r.passed).length;
    litmusSummary.textContent = `${passedCount}/${items.length} OK`;
    litmusSummary.className = passedCount === items.length ? "pill mono pill-ok" : "pill mono pill-fail";

    for (const item of items) {
      const tr = el("tr");
      tr.append(el("td", "mono", item.name));
      for (let i = 0; i < 3; i += 1) {
        const ch = item.got[i] ?? "?";
        const cls = ch === "A" ? "litmus-pill litmus-a" : "litmus-pill litmus-f";
        const td = el("td");
        td.append(el("span", cls, ch));
        tr.append(td);
      }
      tr.append(
        el("td", "mono muted", item.expected),
        el("td", "mono small-text muted", `${item.states_sc}/${item.states_tso}/${item.states_weak}`),
        el("td", item.passed ? "badge-ok mono" : "badge-fail mono", item.passed ? "OK" : "FAIL"),
      );
      litmusTbody.append(tr);
    }
  }

  async function runCheck(): Promise<void> {
    const spec = currentSpec();
    if (!spec) return;
    const myToken = checkToken + 1;
    checkToken = myToken;
    running = true;
    cancelBtn.disabled = false;
    reportMeta.textContent = `Exploring ${spec.id} (${activeModel})...`;

    const resp = await client.call<
      {
        level: BarrierLevelId;
        model: MemoryModel;
        annotations: ThreadAnnotations[];
        max_states: number;
      },
      LevelCheckResult
    >("barrier", "check", {
      level: spec.id,
      model: activeModel,
      annotations: buildPayloadAnnotations(spec),
      max_states: maxStates,
    });

    if (myToken !== checkToken) return;
    running = false;
    cancelBtn.disabled = true;

    if (!resp.ok || !resp.data) {
      verdictBanner.classList.remove("hidden", "banner-ok", "banner-info");
      verdictBanner.classList.add("banner-error");
      verdictBanner.textContent = `ERROR — ${errorToText(resp.error)}`;
      renderCounterexample(null);
      reportMeta.textContent = "Error";
      return;
    }

    renderCheckResult(resp.data);
  }

  async function loadLitmus(): Promise<void> {
    litmusSummary.textContent = "Running...";
    const resp = await client.call<Record<string, never>, LitmusResult[]>(
      "barrier",
      "litmus",
      {},
    );
    if (!resp.ok || !resp.data) {
      litmusSummary.textContent = "Error";
      return;
    }
    renderLitmus(resp.data);
  }

  // ---- Wire Events ----
  resetProgressBtn.addEventListener("click", () => {
    progress = resetBarrierProgress();
    renderLevelCards();
  });

  checkBtn.addEventListener("click", () => {
    void runCheck();
  });

  cancelBtn.addEventListener("click", () => {
    if (!running) return;
    checkToken += 1;
    running = false;
    client.cancelAll();
    cancelBtn.disabled = true;
    reportMeta.textContent = "Cancelled — worker terminated and respawned.";
  });

  clearAnnBtn.addEventListener("click", () => {
    const spec = currentSpec();
    if (!spec) return;
    annStore.set(
      spec.id,
      spec.threads.map(() => ({
        fences: new Map<number, FenceKind>(),
        acqRel: new Set<number>(),
      })),
    );
    renderThreads();
    renderScoreStrip();
    void runCheck();
  });

  ceFirstBtn.addEventListener("click", () => {
    ceStepIdx = 0;
    renderCounterexampleStep();
  });
  cePrevBtn.addEventListener("click", () => {
    ceStepIdx -= 1;
    renderCounterexampleStep();
  });
  ceNextBtn.addEventListener("click", () => {
    ceStepIdx += 1;
    renderCounterexampleStep();
  });
  ceLastBtn.addEventListener("click", () => {
    if (currentCe) {
      ceStepIdx = currentCe.trace.length - 1;
      renderCounterexampleStep();
    }
  });
  ceControls.addEventListener("keydown", (event: KeyboardEvent) => {
    if (!currentCe || currentCe.trace.length === 0) return;
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      ceStepIdx -= 1;
      renderCounterexampleStep();
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      ceStepIdx += 1;
      renderCounterexampleStep();
    } else if (event.key === "Home") {
      event.preventDefault();
      ceStepIdx = 0;
      renderCounterexampleStep();
    } else if (event.key === "End") {
      event.preventDefault();
      ceStepIdx = currentCe.trace.length - 1;
      renderCounterexampleStep();
    }
  });

  litmusRunBtn.addEventListener("click", () => {
    void loadLitmus();
  });

  // ---- Initial Load ----
  syncModelButtons();
  void (async () => {
    const resp = await client.call<Record<string, never>, BarrierLevelsData>(
      "barrier",
      "levels",
      {},
    );
    if (!resp.ok || !resp.data) {
      goalText.textContent = `Init error: ${errorToText(resp.error)}`;
      return;
    }
    levels = resp.data.levels;
    costs = resp.data.costs;
    maxStates = resp.data.max_states;
    renderLevelCards();
    renderScoreStrip();
    renderThreads();
    await runCheck();
    await loadLitmus();
  })();

  return container;
}
