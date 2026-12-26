import {
  buildRegisterSnapshots,
  formatFault,
  formatHex32,
  regAbiName,
} from "./state";
import type { AssembledInsn, Fault, Outcome, TraceResult } from "./types";

export interface TraceViewInput {
  insns: AssembledInsn[];
  result: TraceResult;
  vectorLabel: string;
  fault: Fault | null;
  jumpToFault?: boolean;
  redBanner?: { won: boolean; text: string } | null;
}

export interface TraceViewController {
  element: HTMLElement;
  update(input: TraceViewInput): void;
  clear(message: string): void;
}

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

function outcomeClass(outcome: Outcome): string {
  switch (outcome) {
    case "BOOT":
      return "outcome-pill outcome-boot";
    case "REJECT":
      return "outcome-pill outcome-reject";
    case "CRASH":
      return "outcome-pill outcome-crash";
    case "HANG":
      return "outcome-pill outcome-hang";
  }
}

export function createTraceView(options: {
  heading: string;
  showRedBanner?: boolean;
}): TraceViewController {
  const element = el("section", "trace-panel");
  const head = el("div", "trace-head");
  const titleEl = el("h3", "subpanel-title", options.heading);
  const summaryMeta = el("div", "trace-summary-meta");
  const outcomePill = el("span", "outcome-pill", "IDLE");
  const metaSteps = el("span", "mono muted small-text", "0 steps");
  const metaVec = el("span", "mono muted small-text", "Vec -");
  const metaFault = el("span", "mono muted small-text", "Fault: None");
  summaryMeta.append(outcomePill, metaSteps, metaVec, metaFault);
  head.append(titleEl, summaryMeta);

  const redBanner = el("div", "banner hidden");
  redBanner.setAttribute("role", "status");
  if (!options.showRedBanner) {
    redBanner.classList.add("hidden");
  }

  const controls = el("div", "trace-controls");
  controls.setAttribute("role", "toolbar");
  controls.setAttribute("aria-label", `${options.heading} playback controls`);

  const btnGroup = el("div", "btn-group");
  const firstBtn = el("button", "btn btn-sm", "|<< First");
  firstBtn.type = "button";
  const prevBtn = el("button", "btn btn-sm", "< Prev");
  prevBtn.type = "button";
  const nextBtn = el("button", "btn btn-sm", "Next >");
  nextBtn.type = "button";
  const lastBtn = el("button", "btn btn-sm", ">>| Last");
  lastBtn.type = "button";
  const faultBtn = el("button", "btn btn-sm btn-accent", "Jump to Fault");
  faultBtn.type = "button";
  btnGroup.append(firstBtn, prevBtn, nextBtn, lastBtn, faultBtn);

  const scrubWrap = el("div", "scrub-wrap");
  const scrubId = `trace-scrub-${Math.random().toString(36).slice(2, 8)}`;
  const scrubLabel = el("label", "mono small-text muted", "Step 0 / 0");
  scrubLabel.setAttribute("for", scrubId);
  const scrubber = document.createElement("input");
  scrubber.type = "range";
  scrubber.id = scrubId;
  scrubber.className = "scrubber";
  scrubber.min = "0";
  scrubber.max = "0";
  scrubber.value = "0";
  scrubber.disabled = true;
  scrubWrap.append(scrubLabel, scrubber);
  controls.append(btnGroup, scrubWrap);

  const emptyState = el("p", "muted small-text trace-empty", "Run a trace to inspect execution steps and registers.");

  const body = el("div", "trace-split hidden");

  // Left: Assembled listing
  const asmCol = el("div", "trace-col");
  const asmHead = el("div", "col-head", "Assembled Instructions");
  const asmList = el("div", "asm-list");
  asmList.setAttribute("role", "list");
  asmCol.append(asmHead, asmList);

  // Right: Step detail + Flip bit inspector + 32-register grid
  const stateCol = el("div", "trace-col");
  const stepDetail = el("div", "step-detail");
  const stepLine = el("div", "mono step-detail-main", "-");
  const stepFault = el("div", "step-detail-fault hidden");
  const stepDelta = el("div", "mono small-text muted", "No register changes on this step.");
  stepDetail.append(stepLine, stepFault, stepDelta);

  const flipBox = el("div", "flip-inspector hidden");
  const flipTitle = el("div", "flip-title", "32-Bit Flip Inspector");
  const flipMeta = el("div", "mono small-text flip-meta", "");
  const bitStrip = el("div", "bit-strip");
  flipBox.append(flipTitle, flipMeta, bitStrip);

  const regsHead = el("div", "col-head", "Registers (x0–x31, post-step)");
  const regGrid = el("div", "reg-grid");
  const regCells: Array<{
    card: HTMLElement;
    val: HTMLElement;
    badge: HTMLElement;
  }> = [];

  for (let i = 0; i < 32; i += 1) {
    const card = el("div", "reg-cell");
    const top = el("div", "reg-top");
    const name = el("span", "reg-name", `x${i} ${regAbiName(i)}`);
    const badge = el("span", "reg-badge hidden", "");
    top.append(name, badge);
    const val = el("div", "mono reg-val", "0x00000000");
    card.append(top, val);
    regGrid.append(card);
    regCells.push({ card, val, badge });
  }

  stateCol.append(stepDetail, flipBox, regsHead, regGrid);
  body.append(asmCol, stateCol);
  element.append(head, redBanner, controls, emptyState, body);

  let currentInput: TraceViewInput | null = null;
  let snapshots: Uint32Array[] = [];
  let stepIdx = 0;
  let asmRows: Array<{ pc: number; row: HTMLButtonElement; marker: HTMLElement; tag: HTMLElement }> = [];
  let firstStepForPc = new Map<number, number>();
  let faultStepIdx = -1;

  function renderAsm(insns: AssembledInsn[]): void {
    while (asmList.firstChild) asmList.removeChild(asmList.firstChild);
    asmRows = [];

    for (const insn of insns) {
      const row = el("button", "asm-row");
      row.type = "button";
      row.setAttribute("role", "listitem");

      const marker = el("span", "asm-marker", " ");
      const pc = el("span", "asm-pc mono", `0x${insn.pc.toString(16).toUpperCase().padStart(2, "0")}`);
      const line = el("span", "asm-line mono muted", `L${insn.line}`);
      const text = el("span", "asm-text mono", insn.text);
      const tag = el("span", "asm-tag hidden", "");
      row.append(marker, pc, line, text, tag);

      row.addEventListener("click", () => {
        const targetIdx = firstStepForPc.get(insn.pc);
        if (targetIdx !== undefined) {
          setStep(targetIdx);
        }
      });

      asmList.append(row);
      asmRows.push({ pc: insn.pc, row, marker, tag });
    }
  }

  function renderFlipInspector(step: TraceViewInput["result"]["trace"][number]): void {
    const fault = currentInput?.fault ?? null;
    if (!fault || fault.kind !== "flip") {
      flipBox.classList.add("hidden");
      return;
    }

    flipBox.classList.remove("hidden");
    const preSnap = snapshots[stepIdx];
    const postSnap = snapshots[stepIdx + 1];
    if (!preSnap || !postSnap) return;

    const reg = fault.reg;
    const bit = fault.bit;
    const isFaultStep = step.t === fault.t;
    const preVal = preSnap[reg] >>> 0;
    const postVal = postSnap[reg] >>> 0;
    const flippedVal = (preVal ^ (1 << bit)) >>> 0;
    const displayVal = isFaultStep ? flippedVal : postVal;
    const preBit = (preVal >>> bit) & 1;
    const afterBit = (flippedVal >>> bit) & 1;

    if (isFaultStep) {
      const extraNote =
        postVal !== flippedVal
          ? ` | instruction also modified reg -> ${formatHex32(postVal)}`
          : "";
      flipMeta.textContent =
        `FAULT STEP t=${fault.t} · ${regAbiName(reg)} (x${reg}) · bit ${bit}: ${preBit} -> ${afterBit} ` +
        `(${formatHex32(preVal)} -> ${formatHex32(flippedVal)})${extraNote}`;
    } else {
      flipMeta.textContent =
        `Target: ${regAbiName(reg)} (x${reg}) bit ${bit} @ t=${fault.t} · ` +
        `Current value at t=${step.t}: ${formatHex32(displayVal)}`;
    }

    while (bitStrip.firstChild) bitStrip.removeChild(bitStrip.firstChild);
    for (let b = 31; b >= 0; b -= 1) {
      const bitVal = (displayVal >>> b) & 1;
      const isTarget = b === bit;
      const cell = el("div", "bit-cell");
      if (bitVal === 1) cell.classList.add("bit-one");
      if (isTarget) cell.classList.add("bit-target");
      if (isTarget && isFaultStep) cell.classList.add("bit-flipped");

      const idxEl = el("span", "bit-idx", String(b));
      const valEl = el("span", "bit-val mono", String(bitVal));
      cell.append(idxEl, valEl);
      if (isTarget && isFaultStep) {
        cell.append(el("span", "bit-flag", "FLIP"));
        cell.setAttribute("aria-label", `Bit ${b} flipped from ${preBit} to ${afterBit}`);
      } else {
        cell.setAttribute("aria-label", `Bit ${b}: ${bitVal}`);
      }
      bitStrip.append(cell);
    }
  }

  function renderCurrentStep(): void {
    if (!currentInput || currentInput.result.trace.length === 0) return;
    const trace = currentInput.result.trace;
    const total = trace.length;
    stepIdx = Math.max(0, Math.min(total - 1, stepIdx));
    const step = trace[stepIdx];
    const postSnap = snapshots[stepIdx + 1];

    scrubLabel.textContent = `Step ${stepIdx + 1} / ${total} (t=${step.t})`;
    scrubber.value = String(stepIdx);
    firstBtn.disabled = stepIdx <= 0;
    prevBtn.disabled = stepIdx <= 0;
    nextBtn.disabled = stepIdx >= total - 1;
    lastBtn.disabled = stepIdx >= total - 1;
    faultBtn.disabled = faultStepIdx < 0;

    const pcHex = `0x${step.pc.toString(16).toUpperCase().padStart(2, "0")}`;
    stepLine.textContent = `t=${step.t} · PC=${pcHex} · ${step.text}`;

    if (step.fault_applied) {
      stepFault.classList.remove("hidden");
      stepFault.textContent = `FAULT APPLIED: ${step.fault_applied}`;
    } else {
      stepFault.classList.add("hidden");
      stepFault.textContent = "";
    }

    if (step.changed_regs.length === 0) {
      stepDelta.textContent = "No register changes on this step.";
    } else {
      stepDelta.textContent =
        "Changed: " +
        step.changed_regs
          .map((c) => `${c.name}(x${c.reg}): ${formatHex32(c.before)} -> ${formatHex32(c.after)}`)
          .join(" · ");
    }

    const fault = currentInput.fault;
    const faultPc = faultStepIdx >= 0 ? trace[faultStepIdx]?.pc : -1;

    for (const item of asmRows) {
      const isCurrent = item.pc === step.pc;
      const isFaultPc = item.pc === faultPc && step.t === fault?.t;
      item.row.classList.toggle("insn-active", isCurrent);
      item.row.classList.toggle("insn-fault", item.pc === faultPc);
      item.marker.textContent = isCurrent ? "▶" : " ";
      if (isCurrent) {
        item.row.setAttribute("aria-current", "step");
      } else {
        item.row.removeAttribute("aria-current");
      }
      if (isFaultPc && fault) {
        item.tag.textContent = fault.kind === "skip" ? "SKIP" : "FLIP";
        item.tag.classList.remove("hidden");
      } else if (item.pc === faultPc && fault) {
        item.tag.textContent = `${fault.kind.toUpperCase()} @t=${fault.t}`;
        item.tag.classList.remove("hidden");
      } else {
        item.tag.textContent = "";
        item.tag.classList.add("hidden");
      }
    }

    const changedMap = new Map<number, { before: number; after: number }>();
    for (const c of step.changed_regs) {
      changedMap.set(c.reg, { before: c.before, after: c.after });
    }

    const isFlipNow = fault?.kind === "flip" && step.t === fault.t;
    for (let i = 0; i < 32; i += 1) {
      const cell = regCells[i];
      const val = postSnap ? postSnap[i] : 0;
      const ch = changedMap.get(i);
      const isFaultReg = isFlipNow && fault?.reg === i;

      cell.val.textContent = formatHex32(val);
      cell.card.classList.toggle("reg-changed", Boolean(ch));
      cell.card.classList.toggle("reg-fault", isFaultReg);

      if (isFaultReg) {
        cell.badge.textContent = "FLIP";
        cell.badge.classList.remove("hidden");
        cell.card.title = `${regAbiName(i)} (x${i}) bit ${fault.bit} flipped @ t=${fault.t}`;
      } else if (ch) {
        cell.badge.textContent = "Δ";
        cell.badge.classList.remove("hidden");
        cell.card.title = `${regAbiName(i)} (x${i}): ${formatHex32(ch.before)} -> ${formatHex32(ch.after)}`;
      } else {
        cell.badge.textContent = "";
        cell.badge.classList.add("hidden");
        cell.card.title = `${regAbiName(i)} (x${i}) = ${formatHex32(val)}`;
      }
    }

    renderFlipInspector(step);
  }

  function setStep(next: number): void {
    stepIdx = next;
    renderCurrentStep();
  }

  firstBtn.addEventListener("click", () => setStep(0));
  prevBtn.addEventListener("click", () => setStep(stepIdx - 1));
  nextBtn.addEventListener("click", () => setStep(stepIdx + 1));
  lastBtn.addEventListener("click", () => {
    if (currentInput) setStep(currentInput.result.trace.length - 1);
  });
  faultBtn.addEventListener("click", () => {
    if (faultStepIdx >= 0) setStep(faultStepIdx);
  });
  scrubber.addEventListener("input", () => {
    setStep(Number.parseInt(scrubber.value, 10) || 0);
  });

  controls.addEventListener("keydown", (event: KeyboardEvent) => {
    if (!currentInput || currentInput.result.trace.length === 0) return;
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      setStep(stepIdx - 1);
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      setStep(stepIdx + 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      setStep(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setStep(currentInput.result.trace.length - 1);
    }
  });

  return {
    element,
    update(input: TraceViewInput): void {
      currentInput = input;
      snapshots = buildRegisterSnapshots(input.result.trace);
      firstStepForPc = new Map<number, number>();
      faultStepIdx = -1;

      input.result.trace.forEach((step, idx) => {
        if (!firstStepForPc.has(step.pc)) {
          firstStepForPc.set(step.pc, idx);
        }
        if (input.fault && step.t === input.fault.t) {
          faultStepIdx = idx;
        }
      });

      outcomePill.className = outcomeClass(input.result.outcome);
      outcomePill.textContent = `[${input.result.outcome}]`;
      metaSteps.textContent = `${input.result.steps} steps`;
      metaVec.textContent = `Vec ${input.vectorLabel}`;
      metaFault.textContent = `Fault: ${formatFault(input.fault)}`;

      if (options.showRedBanner && input.redBanner) {
        redBanner.classList.remove("hidden", "banner-ok", "banner-info", "banner-error");
        redBanner.classList.add(input.redBanner.won ? "banner-ok" : "banner-info");
        redBanner.textContent = input.redBanner.text;
      } else {
        redBanner.classList.add("hidden");
      }

      const traceLen = input.result.trace.length;
      if (traceLen === 0) {
        emptyState.classList.remove("hidden");
        emptyState.textContent = "Trace contains 0 steps.";
        body.classList.add("hidden");
        scrubber.disabled = true;
        scrubber.max = "0";
        scrubber.value = "0";
        firstBtn.disabled = true;
        prevBtn.disabled = true;
        nextBtn.disabled = true;
        lastBtn.disabled = true;
        faultBtn.disabled = true;
        return;
      }

      emptyState.classList.add("hidden");
      body.classList.remove("hidden");
      scrubber.disabled = false;
      scrubber.max = String(traceLen - 1);
      renderAsm(input.insns);

      if (input.jumpToFault && faultStepIdx >= 0) {
        stepIdx = faultStepIdx;
      } else {
        stepIdx = 0;
      }
      renderCurrentStep();
    },
    clear(message: string): void {
      currentInput = null;
      snapshots = [];
      faultStepIdx = -1;
      outcomePill.className = "outcome-pill";
      outcomePill.textContent = "IDLE";
      metaSteps.textContent = "0 steps";
      metaVec.textContent = "Vec -";
      metaFault.textContent = "Fault: None";
      redBanner.classList.add("hidden");
      emptyState.classList.remove("hidden");
      emptyState.textContent = message;
      body.classList.add("hidden");
      scrubber.disabled = true;
      scrubber.max = "0";
      scrubber.value = "0";
      scrubLabel.textContent = "Step 0 / 0";
      firstBtn.disabled = true;
      prevBtn.disabled = true;
      nextBtn.disabled = true;
      lastBtn.disabled = true;
      faultBtn.disabled = true;
    },
  };
}
