import { createGlitchArena } from "./glitch/view";
import { LabWorkerClient } from "./worker/protocol";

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

const root = document.getElementById("app");
if (root) {
  const header = el("header", "header");
  const brandRow = el("div", "brand-row");
  const brandLeft = el("div");
  brandLeft.append(
    el("h1", "title", "uarch-labs"),
    el(
      "p",
      "subtitle",
      "Zero-backend Rust/WASM security workbench — deterministic fault injection, memory ordering, and JIT differential verification.",
    ),
  );

  const nav = el("nav", "lab-nav");
  nav.setAttribute("aria-label", "Labs");

  const glitchNav = el("button", "nav-pill active", "Glitch Arena");
  glitchNav.type = "button";
  glitchNav.setAttribute("aria-current", "page");

  const barrierNav = el("button", "nav-pill", "Barrier Golf (soon)");
  barrierNav.type = "button";
  barrierNav.disabled = true;

  const jitNav = el("button", "nav-pill", "JIT Liar (soon)");
  jitNav.type = "button";
  jitNav.disabled = true;

  nav.append(glitchNav, barrierNav, jitNav);
  brandRow.append(brandLeft, nav);
  header.append(brandRow);

  const client = new LabWorkerClient(
    () => new Worker(new URL("./worker/lab.worker.ts", import.meta.url), { type: "module" }),
  );

  const workspace = createGlitchArena(client);

  const footer = el(
    "footer",
    "footer mono small-text muted",
    "Client-side WASM only · No backend · Strict CSP · Local progress key: lab.glitch.v1",
  );

  root.append(header, workspace, footer);
}
