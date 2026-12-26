import { defineConfig } from "vite";

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "worker-src 'self'",
  "connect-src 'self'",
  "img-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

export default defineConfig({
  base: "./",
  build: {
    assetsInlineLimit: 0,
    target: "es2022",
  },
  worker: {
    format: "es",
  },
  server: {
    headers: {
      "Content-Security-Policy": CSP_HEADER,
    },
  },
  preview: {
    headers: {
      "Content-Security-Policy": CSP_HEADER,
    },
  },
});
