import { LabWorkerClient } from "./worker/protocol";

const LABS: ReadonlyArray<{ title: string; desc: string }> = [
  {
    title: "Glitch Arena",
    desc: "Fault injection (SKIP + single-bit FLIP) on a 32-bit RISC-V subset loader. Stage 1 pending.",
  },
  {
    title: "Barrier Golf",
    desc: "Weak memory ordering (SC / TSO / WEAK), 16 litmus verdicts, and minimal barriers. Stage 1 pending.",
  },
  {
    title: "JIT Liar",
    desc: "Differential eBPF-to-T86 JIT bug hunting and static rule verification. Stage 1 pending.",
  },
];

function createCard(title: string, desc: string): HTMLElement {
  const card = document.createElement("article");
  card.className = "card";
  const h = document.createElement("h2");
  h.className = "card-title";
  h.textContent = title;
  const p = document.createElement("p");
  p.className = "card-desc";
  p.textContent = desc;
  card.append(h, p);
  return card;
}

const root = document.getElementById("app");
if (root) {
  const header = document.createElement("header");
  header.className = "header";
  const h1 = document.createElement("h1");
  h1.className = "title";
  h1.textContent = "uarch-labs";
  const sub = document.createElement("p");
  sub.className = "subtitle";
  sub.textContent =
    "Three zero-backend Rust/WASM labs: fault injection, weak memory ordering, and eBPF JIT verification.";
  header.append(h1, sub);

  const grid = document.createElement("section");
  grid.className = "grid";
  for (const lab of LABS) {
    grid.appendChild(createCard(lab.title, lab.desc));
  }

  const status = document.createElement("p");
  status.className = "status";
  status.textContent = "Worker: initializing...";

  root.append(header, grid, status);

  const client = new LabWorkerClient(
    () => new Worker(new URL("./worker/lab.worker.ts", import.meta.url), { type: "module" }),
  );
  void client
    .call<Record<string, never>, { labs: string[]; stage: number }>("system", "ping", {})
    .then((resp) => {
      if (resp.ok && resp.data) {
        status.textContent = `Worker ready (stage ${resp.data.stage}): ${resp.data.labs.join(", ")}`;
      } else {
        status.textContent = `Worker error: ${String(resp.error ?? "unknown")}`;
      }
    });
}
