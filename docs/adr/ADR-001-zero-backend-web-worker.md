# ADR-001: Zero-Backend Architecture & Shared Pure Core (Web Worker + Node CLI)

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Developers evaluating supply chain security and EU CRA / BSI TR-03183-2 readiness are rightly reluctant to upload proprietary `package-lock.json`, `pnpm-lock.yaml`, or `Cargo.lock` manifests to third-party servers. At the same time:

1. Large lockfiles (thousands of packages and edges) can freeze the browser main thread if parsed, traversed, and audited synchronously during React rendering.
2. Security and compliance tooling must run identically both interactively in the browser (hosted as a static site on GitHub Pages under `base: './'`) and non-interactively in CI pipelines via Node.js 22+.

## Decision

1. **Zero Backend Server:** LockPrism executes 100% client-side in the browser (or locally in Node.js for the CLI) with no server component, no telemetry, and a strict Content Security Policy in `index.html` (`connect-src 'self' https://api.osv.dev https://api.deps.dev https://raw.githubusercontent.com`).
2. **Pure TypeScript Core (`src/core/`):** All parsers, graph metrics, CVSS v3.1 calculations, OSV client logic, BSI auditing, and CycloneDX 1.6 exporters live in `src/core/` with **zero DOM, `window`, `document`, or Node-specific imports**. Pure TypeScript helpers (e.g., `base64ToHex` in `cyclonedxExporter.ts` instead of Node `Buffer` or browser `atob` assumptions) ensure identical behavior across runtimes.
3. **Browser Web Worker Offloading (`src/workers/`):** Lockfile parsing, BFS/DFS graph analysis, and BSI compliance auditing execute off the main UI thread in `src/workers/analysis.worker.ts`, instantiated via Vite-compatible module URL syntax in `src/workers/useAnalysisWorker.ts`:
   ```ts
   new Worker(new URL('./analysis.worker.ts', import.meta.url), { type: 'module' })
   ```
   This guarantees clean bundling under `vite.config.ts` (`base: './'`, `worker: { format: 'es' }`).
4. **Thin Node 22+ CLI Wrapper (`src/cli/index.ts`):** The CLI uses only Node built-in modules (`node:fs`, `node:path`, `node:util`, `node:url`) to read lockfiles from disk and write reports/artifacts, delegating all domain logic directly to `src/core/`.

## Consequences

- **Positive:** Raw lockfiles never leave the user's machine; UI responsiveness stays smooth on multi-thousand-node graphs; browser UI and CI gate cannot drift in parsing, scoring, or SBOM export behavior.
- **Positive:** Hosting requires only static file serving (GitHub Pages via `.github/workflows/deploy.yml`).
- **Trade-offs:** Any future addition to `src/core/` (such as hash decoding or YAML/TOML parsing) must remain browser- and Web Worker-compatible without Node-only built-ins (`node:crypto`, `node:buffer`, `node:fs`).

## References

- Core contracts: [`src/core/types.ts`](../../src/core/types.ts)
- Web Worker & hook: [`src/workers/analysis.worker.ts`](../../src/workers/analysis.worker.ts), [`src/workers/useAnalysisWorker.ts`](../../src/workers/useAnalysisWorker.ts), [`src/workers/workerTypes.ts`](../../src/workers/workerTypes.ts)
- CLI wrapper: [`src/cli/index.ts`](../../src/cli/index.ts)
- CSP & static build config: [`index.html`](../../index.html), [`vite.config.ts`](../../vite.config.ts)
- Verification tests: [`tests/smoke.test.ts`](../../tests/smoke.test.ts), [`tests/parsers.test.ts`](../../tests/parsers.test.ts), [`tests/graph.test.ts`](../../tests/graph.test.ts)
