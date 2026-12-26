import { createBarrierGolf } from "./barrier/view";
import { createGlitchArena } from "./glitch/view";
import { createJitLiar } from "./jit/view";
import { LabWorkerClient } from "./worker/protocol";

type ActiveLab = "glitch" | "barrier" | "jit";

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

function labFromHash(hash: string): ActiveLab {
  const h = hash.toLowerCase();
  if (h === "#barrier") return "barrier";
  if (h === "#jit") return "jit";
  return "glitch";
}

function createSuiteBar(): HTMLElement {
  const bar = el("div", "suite-bar");

  const brand = el("a", "suite-brand");
  brand.href = "/";
  brand.title = "Return to Home";
  brand.append(
    el("span", "suite-brand-name", "LOW-LEVEL-LABS.ORG"),
    el("span", "suite-hex", "6D 65 6C 74 69 6E 67 5F 72 65 61 6C 69 74 79"),
  );

  const nav = el("nav", "suite-links");
  nav.setAttribute("aria-label", "Low-Level Labs Suite");

  const items: Array<{ label: string; href?: string; active?: boolean }> = [
    { label: "Audit Engine", href: "/" },
    { label: "ASLR Lab", href: "/labs/aslr/" },
    { label: "KASLR Lab", href: "/labs/kaslr/" },
    { label: "eBPF & XDP Lab", href: "/labs/ebpf/" },
    { label: "Firmware Lab", href: "/labs/fwlab/" },
    { label: "• uArch & JIT", active: true },
    { label: "Research", href: "/research/" },
    { label: "Writeup", href: "/writeups/tls-serverhello/" },
  ];

  for (const item of items) {
    if (item.active) {
      const span = el("span", "suite-link active", item.label);
      span.setAttribute("aria-current", "page");
      nav.append(span);
    } else {
      const link = el("a", "suite-link", item.label);
      link.href = item.href ?? "/";
      nav.append(link);
    }
  }

  const author = el("a", "suite-author");
  author.href = "/#contact";
  author.title = "Contact & Author Profile";
  author.append(document.createTextNode("by "), el("strong", undefined, "the 0utspoken"));

  bar.append(brand, nav, author);
  return bar;
}

const root = document.getElementById("app");
if (root) {
  if (window.location.pathname.startsWith("/labs/uarch")) {
    root.append(createSuiteBar());
  }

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

  const jitNav = el("button", "nav-pill", "JIT Liar");
  jitNav.type = "button";

  nav.append(glitchNav, barrierNav, jitNav);
  brandRow.append(brandLeft, nav);
  header.append(brandRow);

  const client = new LabWorkerClient(
    () => new Worker(new URL("./worker/lab.worker.ts", import.meta.url), { type: "module" }),
  );

  const views: Record<ActiveLab, HTMLElement> = {
    glitch: createGlitchArena(client),
    barrier: createBarrierGolf(client),
    jit: createJitLiar(client),
  };

  const navBtns: Record<ActiveLab, HTMLButtonElement> = {
    glitch: glitchNav,
    barrier: barrierNav,
    jit: jitNav,
  };

  function setLab(next: ActiveLab, updateHash: boolean): void {
    for (const id of ["glitch", "barrier", "jit"] as const) {
      const active = id === next;
      views[id].classList.toggle("hidden", !active);
      navBtns[id].classList.toggle("active", active);
      if (active) {
        navBtns[id].setAttribute("aria-current", "page");
      } else {
        navBtns[id].removeAttribute("aria-current");
      }
    }
    if (updateHash) {
      window.location.hash = `#${next}`;
    }
  }

  glitchNav.addEventListener("click", () => setLab("glitch", true));
  barrierNav.addEventListener("click", () => setLab("barrier", true));
  jitNav.addEventListener("click", () => setLab("jit", true));
  window.addEventListener("hashchange", () => setLab(labFromHash(window.location.hash), false));

  setLab(labFromHash(window.location.hash), false);

  const footer = el(
    "footer",
    "footer mono small-text muted",
    "Client-side WASM only · No backend · Strict CSP · Local keys: lab.glitch.v1, lab.barrier.v1, lab.jit.v1",
  );

  root.append(header, views.glitch, views.barrier, views.jit, footer);
}
