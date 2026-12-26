import { LabWorkerClient } from "./worker/protocol";

interface VulnData {
  source: string;
  boot_magic: number;
  reject_magic: number;
}

interface CheckResult {
  level: number;
  static_size: number;
  dynamic_steps_valid_e: number;
  passed_functional: boolean;
  runs: number;
  counts: { boot: number; reject: number; crash: number; hang: number };
  skip_bypasses: number;
  flip_bypasses: number;
  bypasses: Array<{ vector: string; fault: { kind: string; t: number }; steps: number }>;
  passed_level: boolean;
}

interface RunResult {
  outcome: string;
  steps: number;
}

interface VerifyRow {
  label: string;
  expected: string;
  actual: string;
  ok: boolean;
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

function createLabCard(title: string, desc: string, badge: string): HTMLElement {
  const card = el("article", "card");
  const top = el("div", "card-top");
  top.append(el("h2", "card-title", title), el("span", "pill", badge));
  card.append(top, el("p", "card-desc", desc));
  return card;
}

const root = document.getElementById("app");
if (root) {
  const header = el("header", "header");
  header.append(
    el("h1", "title", "uarch-labs"),
    el(
      "p",
      "subtitle",
      "Zero-backend Rust/WASM security workbench: fault injection, weak memory ordering, and eBPF JIT verification.",
    ),
  );

  const grid = el("section", "grid");
  grid.append(
    createLabCard(
      "Glitch Arena",
      "Fault injection (SKIP + single-bit FLIP) on a 32-bit RISC-V subset boot verifier.",
      "Stage 2 WASM",
    ),
    createLabCard(
      "Barrier Golf",
      "Weak memory ordering (SC / TSO / WEAK), 16 litmus verdicts, and minimal barriers.",
      "Pending",
    ),
    createLabCard(
      "JIT Liar",
      "Differential eBPF-to-T86 JIT bug hunting and static rule verification.",
      "Pending",
    ),
  );

  const panel = el("section", "panel");
  const panelHead = el("div", "panel-head");
  panelHead.append(el("h2", "panel-title", "Glitch Arena — Stage 2 WASM + Web Worker Verification"));

  const actions = el("div", "actions");
  const rerunBtn = el("button", "btn primary", "Re-run Verification");
  rerunBtn.type = "button";
  const cancelBtn = el("button", "btn", "Cancel (terminate)");
  cancelBtn.type = "button";
  actions.append(rerunBtn, cancelBtn);
  panelHead.append(actions);

  const statusLine = el("p", "status", "Initializing WASM worker...");
  const progressBar = document.createElement("progress");
  progressBar.className = "progress";
  progressBar.max = 100;
  progressBar.value = 0;

  const tableWrap = el("div", "table-wrap");
  const table = el("table", "verify-table");
  const thead = el("thead");
  const headRow = el("tr");
  for (const col of ["Check", "Expected", "Actual", "Status"]) {
    headRow.appendChild(el("th", undefined, col));
  }
  thead.appendChild(headRow);
  const tbody = el("tbody");
  table.append(thead, tbody);
  tableWrap.appendChild(table);

  panel.append(panelHead, statusLine, progressBar, tableWrap);
  root.append(header, grid, panel);

  const client = new LabWorkerClient(
    () => new Worker(new URL("./worker/lab.worker.ts", import.meta.url), { type: "module" }),
  );

  let runToken = 0;

  function renderRows(rows: VerifyRow[]): void {
    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
    for (const row of rows) {
      const tr = el("tr", row.ok ? "row-ok" : "row-fail");
      tr.append(
        el("td", "mono", row.label),
        el("td", "mono muted", row.expected),
        el("td", "mono", row.actual),
        el("td", row.ok ? "badge-ok" : "badge-fail", row.ok ? "OK" : "FAIL"),
      );
      tbody.appendChild(tr);
    }
  }

  async function runVerification(): Promise<void> {
    const myToken = runToken + 1;
    runToken = myToken;
    const t0 = performance.now();
    let progressEvents = 0;
    const rows: VerifyRow[] = [];
    progressBar.value = 0;
    statusLine.textContent = "Running WASM oracle checks in Web Worker...";
    renderRows(rows);

    const vulnResp = await client.call<Record<string, never>, VulnData>("glitch", "vuln", {});
    if (myToken !== runToken) return;
    if (!vulnResp.ok || !vulnResp.data) {
      statusLine.textContent = `Worker error: ${JSON.stringify(vulnResp.error)}`;
      return;
    }
    const vulnSrc = vulnResp.data.source;

    const l1 = await client.call<{ source: string; level: number }, CheckResult>(
      "glitch",
      "check",
      { source: vulnSrc, level: 1 },
      (done, total) => {
        if (myToken !== runToken) return;
        progressEvents += 1;
        progressBar.value = total > 0 ? Math.round((done / total) * 20) : 0;
      },
    );
    if (myToken !== runToken) return;
    if (!l1.ok || !l1.data) {
      statusLine.textContent = `Level 1 error: ${JSON.stringify(l1.error)}`;
      return;
    }
    rows.push({
      label: "VULN Level 1 (SKIP on A)",
      expected: "size=21 runs=42 skip=2 flip=0",
      actual: `size=${l1.data.static_size} runs=${l1.data.runs} skip=${l1.data.skip_bypasses} flip=${l1.data.flip_bypasses}`,
      ok:
        l1.data.static_size === 21 &&
        l1.data.runs === 42 &&
        l1.data.skip_bypasses === 2 &&
        l1.data.flip_bypasses === 0,
    });
    renderRows(rows);

    const l2 = await client.call<{ source: string; level: number }, CheckResult>(
      "glitch",
      "check",
      { source: vulnSrc, level: 2 },
      (done, total) => {
        if (myToken !== runToken) return;
        progressEvents += 1;
        progressBar.value = total > 0 ? 20 + Math.round((done / total) * 35) : 20;
      },
    );
    if (myToken !== runToken) return;
    if (!l2.ok || !l2.data) {
      statusLine.textContent = `Level 2 error: ${JSON.stringify(l2.error)}`;
      return;
    }
    rows.push({
      label: "VULN Level 2 (A full sweep)",
      expected: "runs=41706 skip=2 flip=11 BOOT=13 REJ=39412 CR=1389 HG=892",
      actual: `runs=${l2.data.runs} skip=${l2.data.skip_bypasses} flip=${l2.data.flip_bypasses} BOOT=${l2.data.counts.boot} REJ=${l2.data.counts.reject} CR=${l2.data.counts.crash} HG=${l2.data.counts.hang}`,
      ok:
        l2.data.runs === 41706 &&
        l2.data.skip_bypasses === 2 &&
        l2.data.flip_bypasses === 11 &&
        l2.data.counts.boot === 13 &&
        l2.data.counts.reject === 39412 &&
        l2.data.counts.crash === 1389 &&
        l2.data.counts.hang === 892,
    });
    renderRows(rows);

    const l3 = await client.call<{ source: string; level: number }, CheckResult>(
      "glitch",
      "check",
      { source: vulnSrc, level: 3 },
      (done, total) => {
        if (myToken !== runToken) return;
        progressEvents += 1;
        progressBar.value = total > 0 ? 55 + Math.round((done / total) * 40) : 55;
      },
    );
    if (myToken !== runToken) return;
    if (!l3.ok || !l3.data) {
      statusLine.textContent = `Level 3 error: ${JSON.stringify(l3.error)}`;
      return;
    }
    rows.push({
      label: "VULN Level 3 (A+B full sweep)",
      expected: "runs=83412 skip=9 flip=644 BOOT=653 REJ=78197 CR=2778 HG=1784",
      actual: `runs=${l3.data.runs} skip=${l3.data.skip_bypasses} flip=${l3.data.flip_bypasses} BOOT=${l3.data.counts.boot} REJ=${l3.data.counts.reject} CR=${l3.data.counts.crash} HG=${l3.data.counts.hang}`,
      ok:
        l3.data.runs === 83412 &&
        l3.data.skip_bypasses === 9 &&
        l3.data.flip_bypasses === 644 &&
        l3.data.counts.boot === 653 &&
        l3.data.counts.reject === 78197 &&
        l3.data.counts.crash === 2778 &&
        l3.data.counts.hang === 1784,
    });
    renderRows(rows);

    for (const step of [2, 38]) {
      const r = await client.call<
        { source: string; vector: string; fault: { kind: "skip"; t: number } },
        RunResult
      >("glitch", "run", { source: vulnSrc, vector: "A", fault: { kind: "skip", t: step } });
      if (myToken !== runToken) return;
      rows.push({
        label: `VULN SKIP @ t=${step} (A)`,
        expected: "BOOT",
        actual: r.ok && r.data ? `${r.data.outcome} (${r.data.steps} steps)` : "ERROR",
        ok: Boolean(r.ok && r.data && r.data.outcome === "BOOT"),
      });
    }

    const badAsm = await client.call<{ source: string }, unknown>("glitch", "assemble", {
      source: "nop\nbadop x1",
    });
    if (myToken !== runToken) return;
    const errObj =
      !badAsm.ok && badAsm.error && typeof badAsm.error === "object"
        ? badAsm.error
        : null;
    rows.push({
      label: "Bad input error shape",
      expected: "{line: 2, message: ...}",
      actual: errObj ? `{line: ${errObj.line}, message: "${errObj.message}"}` : String(badAsm.error),
      ok: Boolean(errObj && errObj.line === 2 && errObj.message.length > 0),
    });

    progressBar.value = 100;
    renderRows(rows);
    const allOk = rows.every((row) => row.ok);
    const elapsedMs = Math.round(performance.now() - t0);
    statusLine.textContent = allOk
      ? `PASS: ${rows.length}/${rows.length} WASM checks matched in ${elapsedMs} ms (${progressEvents} worker progress events).`
      : `FAIL: ${rows.filter((r) => !r.ok).length} check(s) failed in ${elapsedMs} ms.`;
  }

  rerunBtn.addEventListener("click", () => {
    void runVerification();
  });

  cancelBtn.addEventListener("click", () => {
    runToken += 1;
    client.cancelAll();
    progressBar.value = 0;
    statusLine.textContent = "Worker terminated & respawned cleanly (cancelled).";
  });

  void runVerification();
}
