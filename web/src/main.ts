import { createBarrierGolf } from "./barrier/view";
import { createGlitchArena } from "./glitch/view";
import { LabWorkerClient } from "./worker/protocol";

type ActiveLab = "glitch" | "barrier";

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

  const barrierNav = el("button", "nav-pill", "Barrier Golf");
  barrierNav.type = "button";

  const jitNav = el("button", "nav-pill", "JIT Liar (soon)");
  jitNav.type = "button";
  jitNav.disabled = true;

  nav.append(glitchNav, barrierNav, jitNav);
  brandRow.append(brandLeft, nav);
  header.append(brandRow);

  const client = new LabWorkerClient(
    () => new Worker(new URL("./worker/lab.worker.ts", import.meta.url), { type: "module" }),
  );

  const glitchView = createGlitchArena(client);
  const barrierView = createBarrierGolf(client);

  function setLab(next: ActiveLab, updateHash: boolean): void {
    const isGlitch = next === "glitch";
    glitchView.classList.toggle("hidden", !isGlitch);
    barrierView.classList.toggle("hidden", isGlitch);

    glitchNav.classList.toggle("active", isGlitch);
    barrierNav.classList.toggle("active", !isGlitch);

    if (isGlitch) {
      glitchNav.setAttribute("aria-current", "page");
      barrierNav.removeAttribute("aria-current");
    } else {
      barrierNav.setAttribute("aria-current", "page");
      glitchNav.removeAttribute("aria-current");
    }

    if (updateHash) {
      window.location.hash = isGlitch ? "#glitch" : "#barrier";
    }
  }

  glitchNav.addEventListener("click", () => setLab("glitch", true));
  barrierNav.addEventListener("click", () => setLab("barrier", true));
  window.addEventListener("hashchange", () => {
    const h = window.location.hash.toLowerCase();
    setLab(h === "#barrier" ? "barrier" : "glitch", false);
  });

  const initial: ActiveLab =
    window.location.hash.toLowerCase() === "#barrier" ? "barrier" : "glitch";
  setLab(initial, false);

  const footer = el(
    "footer",
    "footer mono small-text muted",
    "Client-side WASM only · No backend · Strict CSP · Local keys: lab.glitch.v1, lab.barrier.v1",
  );

  root.append(header, glitchView, barrierView, footer);
}
