# LockPrism — Workspace Rules (`AGENTS.md`)

These binding rules apply to all contributors and coding agents (Antigravity, Claude Code, and swarm workers) working in this repository.

## Architecture & Runtime Boundaries

1. **100% Client-Side Browser App + Shared Pure Core**:
   - Browser application built with **React 19**, **TypeScript (`strict: true`)**, **Vite**, and **Tailwind CSS v4** (`@tailwindcss/vite`).
   - Shared pure TypeScript core in `src/core/` MUST have **zero DOM, `window`, `document`, or browser-only imports** so every parser, graph analyzer, CVSS calculator, OSV/deps.dev client, diff engine, BSI auditor, and CycloneDX exporter runs identically in both the browser Web Worker and the **Node 22+ CLI** (`src/cli/`).
2. **Zero Backend Server & Local-First Privacy**:
   - There is **zero backend server**, with one exception: the stateless Cloudflare Worker in `auth-worker/` that only exchanges a GitHub App OAuth code (+ PKCE verifier) for a user access token. It stores nothing, logs no tokens/codes, accepts requests only from the configured LockPrism origin(s) and never sees lockfile contents.
   - **Never** upload raw lockfile contents to any third-party service.
   - Only optional, explicit user-triggered CORS network calls are allowed:
     1. `https://api.osv.dev/v1/querybatch` (strictly chunked to `<= 1000` PURLs per request) and `https://api.osv.dev/v1/vulns/{id}` (concurrency cap `<= 6`).
     2. `https://api.deps.dev/v3/...` (optional opt-in SPDX license & repository URL enrichment, concurrency cap `<= 6`).
     3. `https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file}` (read-only public lockfile fetch; **never** use `github.com/.../raw/...` redirects).
     4. `https://api.github.com/...` (read-only, only after the user explicitly pastes their own GitHub token: list/search the user's repositories and fetch lockfiles via the contents API). The token is kept in `sessionStorage` only, is sent exclusively to `api.github.com` as `Authorization: Bearer`, is never logged, never written to `localStorage`, URLs or exports, and is cleared on sign-out. Lockfile contents are only downloaded, never uploaded. The connected user's avatar may be loaded from `https://avatars.githubusercontent.com` (CSP img-src).
3. **Vite Web Worker Instantiation**:
   - Instantiate the analysis Web Worker inline via:
     ```ts
     new Worker(new URL('./analysis.worker.ts', import.meta.url), { type: 'module' })
     ```
     (or relative path to `analysis.worker.ts` matching `import.meta.url` so Vite bundles it cleanly under `base: './'`).

## Security, Vulnerability & Compliance Invariants

4. **BSI TR-03183-2 v2.1.0 Section 8.1.14 (Strict SBOM / VEX Separation)**:
   - Exported **CycloneDX 1.6 SBOM JSON MUST NOT contain a `vulnerabilities` field** (not even an empty array `[]` or `undefined` key serialized).
   - Export vulnerabilities strictly as a **separate CycloneDX 1.6 VEX JSON** document linked to SBOM components by `bom-ref`.
5. **Honest Compliance Reporting (No Fabricated Data)**:
   - **Never fabricate** missing BSI fields (such as component creator, missing SHA-512 checksums on `Cargo.lock` or older lockfiles, or missing SPDX licenses).
   - Report missing fields honestly as compliance gaps (`gap` / `partial`) with clear explanations of lockfile format limitations.
   - Never use hardcoded mock/stub data in production modules (`src/core/`, `src/components/`, `src/workers/`, `src/cli/`). Compact fixture lockfiles live exclusively in `src/fixtures/`.
6. **OSV.dev Advisory Deduplication & Fixed-Version Extraction**:
   - Deduplicate OSV advisories via their `aliases` field using **Union-Find** before counting or reporting.
   - Extract `fixed` versions **strictly** from `affected[]` entries matching the exact queried package name (and ecosystem when present), avoiding cross-package fixed-version leakage.
   - Always include advisory **source attribution** (e.g., GHSA, CVE, RUSTSEC, OSV) and source URL.
7. **Deterministic FIRST CVSS v3.1 Base Score**:
   - Implement FIRST CVSS v3.1 Base Score equations (Scope Unchanged and Scope Changed) using **integer-scaled Roundup**: multiply by `100_000` (with `Math.round` / integer scaling) before checking `mod 10_000` to avoid IEEE-754 floating-point errors.
   - Return `undefined` score cleanly for CVSS v4.0 vectors so callers fall back to advisory severity labels without crashing.

## Contract Freeze, Ownership & Verification Gates

8. **Frozen Core Contracts (`src/core/types.ts`)**:
   - `src/core/types.ts` is the frozen shared contract layer. Workers MUST NOT edit `src/core/types.ts` without explicit Coordinator approval on the swarm board.
   - Workers MUST strictly respect their assigned file ownership boundaries.
9. **Mandatory Verification Gates**:
   - Before every commit and phase transition, ALL three commands MUST pass cleanly:
     - `npm run typecheck` (`tsc --noEmit`)
     - `npm test` (`vitest run`)
     - `npm run build` (with `base: './'` in `vite.config.ts`)
