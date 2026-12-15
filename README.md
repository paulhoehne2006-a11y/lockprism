# LockPrism

**100% client-side software supply chain attack-path visualizer, OSV.dev vulnerability scanner, and EU CRA / BSI TR-03183-2 v2.1.0 SBOM & VEX compliance auditor.**

> **Live Demo:** [https://paulhoehne2006-a11y.github.io/lockprism/](https://paulhoehne2006-a11y.github.io/lockprism/) (auto-deployed from `main` via GitHub Pages)

---

## Why LockPrism?

Modern JavaScript and Rust applications routinely ship hundreds of transitive dependencies, yet most lockfile tools leave three questions unanswered without uploading your project manifest to a hosted SaaS:

1. **Blast Radius & Attack Paths:** How does a vulnerable transitive dependency actually enter your build—through which direct dependency, at what hop depth, and how many upstream packages depend on it?
2. **Honest EU CRA / BSI TR-03183-2 v2.1.0 Readiness:** Which mandatory SBOM fields (SHA-512 digests, distribution filenames, dependency relationships, SBOM creator, strict SBOM/VEX separation) are actually present in your lockfile vs. missing?
3. **Deterministic CI & Local Auditing:** Can the exact same pure analysis engine run off-thread in a browser Web Worker and headlessly in a Node 22+ CI gate?

LockPrism parses `package-lock.json` (lockfileVersion 2 & 3), `pnpm-lock.yaml` (v9), and `Cargo.lock` locally—computing shortest BFS attack paths, transitive fan-in chokepoints, multi-version duplicates, elementary dependency cycles, deterministic CVSS v3.1 scores, and BSI-compliant CycloneDX 1.6 SBOM/VEX exports.

---

## Privacy & Network Trust Model

LockPrism operates with **zero backend server**, with one optional exception: the stateless Cloudflare Worker in [`auth-worker/`](auth-worker/) that solely exchanges a GitHub App OAuth code (plus PKCE verifier) for a user-to-server access token. It stores nothing, logs no codes/tokens/secrets, drops `refresh_token`, accepts requests only from configured origins, and never sees lockfiles.

- **Raw lockfiles never leave your machine or browser.** All lockfile parsing, graph traversal, BSI auditing, CVSS v3.1 scoring, and CycloneDX serialization run locally in your browser Web Worker (or locally in Node 22+ via the CLI).
- **Strict Content Security Policy ([`index.html`](index.html)):** production builds drop `'unsafe-inline'` from `script-src` via a `transformIndexHtml` plugin in [`vite.config.ts`](vite.config.ts); `style-src` keeps it for React Flow inline styles.
  - `object-src 'none'`, `base-uri 'self'`, `worker-src 'self' blob:`
  - `connect-src 'self' https://api.osv.dev https://api.deps.dev https://raw.githubusercontent.com https://api.github.com` plus the optional bare origin configured via `VITE_AUTH_WORKER_ORIGIN` (validated and injected at build/dev time, stripped cleanly when unset). `api.github.com` is contacted only after you sign in with GitHub or connect a read-only token; avatars load from `avatars.githubusercontent.com`.
- **Explicit opt-in network calls only:** Loading a lockfile triggers **zero** network requests. External calls occur only when explicitly requested by the user or CLI flags:
  - `https://api.osv.dev/v1/querybatch` (chunked `<= 1000` PURLs) & `https://api.osv.dev/v1/vulns/{id}` (concurrency `<= 6`) — triggered only by clicking **Scan OSV.dev** or passing `--osv`.
  - `https://api.deps.dev/v3/...` — permitted by CSP for optional license/repository enrichment (never queried automatically).
  - `https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file}` — read-only fetch of public repository lockfiles when explicitly requested via the GitHub loader (never uses `github.com/.../raw/...` redirects).

---

## Local Quickstart

Requirements: **Node.js 22+** and **npm**.

```bash
npm install
npm run dev
```

Build the static production bundle (configured with `base: './'` in `vite.config.ts` for GitHub Pages and subpath hosting):

```bash
npm run build
```

---

## CLI Gate Usage (CI & Local)

LockPrism includes a dependency-light Node 22+ CLI (`src/cli/index.ts`) built exclusively on Node built-ins (`node:fs`, `node:path`, `node:util` `parseArgs`, `node:url`) and the shared pure `src/core/` engine.

```bash
npm run --silent cli -- audit <lockfile> [options]
```

### Flags

| Flag | Description |
| --- | --- |
| `--osv` | Opt-in live vulnerability scan against `https://api.osv.dev`. **Zero network calls** are made when omitted. |
| `--fail-on <critical\|high\|medium\|low>` | Fail CI gate (exit code `1`) if any finding has severity `>=` threshold (`CRITICAL > HIGH > MEDIUM > LOW > NONE/UNKNOWN`). |
| `--creator <email-or-url>` | SBOM creator email or URI for BSI TR-03183-2 Section 5.2.1 (`metadata.authors`). |
| `--out-sbom <path>` | Write formatted CycloneDX 1.6 SBOM JSON to disk (creating parent directories as needed). Strictly omits `vulnerabilities` per BSI Section 8.1.14. |
| `--out-vex <path>` | Write separate CycloneDX 1.6 VEX JSON to disk linked to SBOM components via `bom-ref`. |
| `--json` | Emit a single structured JSON report to `stdout` instead of the terminal summary. |
| `-h`, `--help` | Display usage help and exit `0`. |

> **Use `npm run --silent cli --`** (or `node --import tsx src/cli/index.ts`) whenever you redirect or pipe `--json` output (`| jq`, `> report.json`). Without `--silent`, npm prints a `> lockprism@… cli` banner to stdout that corrupts the JSON. OSV warnings go to `stderr` (and `osvWarnings` in the JSON report). `--fail-on` requires `--osv`: without a scan the gate cannot be evaluated, so the CLI exits `2` instead of reporting a green gate.

### Exit Codes & CI Artifact Guarantee

- **`0`**: Audit succeeded and any `--fail-on` threshold was not exceeded.
- **`1`**: One or more findings met or exceeded `--fail-on`. **Note:** LockPrism still prints the full report to `stdout` and writes any requested `--out-sbom` / `--out-vex` files before exiting with `1`, ensuring CI artifacts are always preserved for triage.
- **`2`**: Invalid CLI usage, missing/unreadable file, lockfile parse error, or OSV request error.

### Examples

Offline BSI audit and CycloneDX 1.6 SBOM/VEX artifact generation:

```bash
npm run --silent cli -- audit package-lock.json \
  --creator "security@example.org" \
  --out-sbom artifacts/app.sbom.json \
  --out-vex artifacts/app.vex.json
```

Live OSV CI gate failing on `high` or `critical` vulnerabilities while emitting JSON:

```bash
npm run --silent cli -- audit package-lock.json \
  --osv \
  --fail-on high \
  --creator "ci@example.org" \
  --out-sbom artifacts/app.sbom.json \
  --out-vex artifacts/app.vex.json \
  --json
```

---

## GitHub

- **GitHub Action:** Run the CLI directly in GitHub Actions with job summaries and separate CycloneDX 1.6 SBOM/VEX artifact uploads via `paulhoehne2006-a11y/lockprism@main`. See [docs/github-action.md](docs/github-action.md) (EN/DE) for setup, inputs, and exit codes.
- **Browser GitHub Integration:** Alongside public read-only lockfile fetches via `raw.githubusercontent.com`, the browser UI supports one-click **Sign in with GitHub** via a read-only GitHub App (`Contents: read`, `Metadata: read`) backed by the stateless Cloudflare Worker in [`auth-worker/`](auth-worker/), with a secondary collapsible **Advanced: use a personal token** fallback. Tokens stay in tab-scoped `sessionStorage` only, are sent exclusively to `api.github.com`, and are cleared on sign-out.
  - **Setup & build variables:** When deploying with GitHub App sign-in enabled, follow [`auth-worker/README.md`](auth-worker/README.md) (EN/DE) and set the four public `VITE_*` build variables (`VITE_GITHUB_APP_CLIENT_ID`, `VITE_GITHUB_APP_SLUG`, `VITE_AUTH_WORKER_URL`, and `VITE_AUTH_WORKER_ORIGIN` — a bare `https://` origin injected into CSP `connect-src`). When unset, the sign-in button stays hidden and only the personal-token option is shown.

---

## Architecture Overview

```text
src/
├── core/                         # Pure TypeScript domain core (zero DOM/window imports)
│   ├── types.ts                  # Frozen shared contracts (DependencyGraph, GraphMetrics, BsiAuditReport, ...)
│   ├── parsers/                  # npm v2/v3, pnpm v9, Cargo.lock, and GitHub raw loader
│   ├── graph/graphMetrics.ts     # BFS attack paths, 3-color DFS cycles, fan-in chokepoints, duplicates
│   ├── security/
│   │   ├── osvClient.ts          # Two-phase OSV lookup + Union-Find alias dedup + strict fixed-version filter
│   │   └── cvss31.ts             # FIRST CVSS v3.1 Base Score with integer-scaled Roundup
│   └── compliance/
│       ├── bsiAuditor.ts         # Honest BSI TR-03183-2 v2.1.0 readiness checks
│       └── cyclonedxExporter.ts  # Separate CycloneDX 1.6 SBOM (no vulnerabilities) & VEX exporters
├── workers/                      # Browser Web Worker offloading parsing, metrics & BSI audit
├── cli/index.ts                  # Node 22+ CLI gate reusing src/core/ directly
└── components/                   # React 19 UI + @xyflow/react + @dagrejs/dagre + Tailwind CSS v4
```

- **Browser UI:** React 19 + TypeScript (`strict: true`) + Vite + Tailwind CSS v4 (`@tailwindcss/vite`), rendering interactive supply chain graphs with `@xyflow/react` and `@dagrejs/dagre` while offloading parsing and graph analytics to `src/workers/analysis.worker.ts`.
- **Shared Core:** `src/core/` has zero browser or Node-only dependencies so browser Web Workers and the Node 22+ CLI produce bit-for-bit identical graph metrics, CVSS scores, BSI audits, and CycloneDX outputs.

---

## Verification

Run the three mandatory verification gates before committing:

```bash
npm run typecheck   # tsc --noEmit
npm test            # vitest run
npm run build       # vite build (base: './')
```

---

## Architecture Decision Records (ADRs)

- [ADR-001: Zero-Backend Architecture & Shared Pure Core (Web Worker + Node CLI)](docs/adr/ADR-001-zero-backend-web-worker.md)
- [ADR-002: Strict SBOM / VEX Separation & Honest BSI TR-03183-2 v2.1.0 Auditing](docs/adr/ADR-002-sbom-vex-separation-bsi.md)
- [ADR-003: Two-Phase OSV.dev Protocol, Union-Find Alias Deduplication & Strict Fixed-Version Extraction](docs/adr/ADR-003-osv-two-phase-and-alias-dedup.md)
- [ADR-004: Deterministic FIRST CVSS v3.1 Base Score with Integer-Scaled Roundup](docs/adr/ADR-004-deterministic-cvss31-roundup.md)

---

## Honest Limitations

LockPrism reports compliance and format gaps candidly rather than fabricating metadata:

- **Missing Component Creator / Supplier (BSI Section 5.2.3):** Standard `package-lock.json`, `pnpm-lock.yaml`, and `Cargo.lock` files do not record upstream package authors or suppliers. LockPrism leaves `supplier` omitted and reports this honestly as a compliance gap unless populated externally.
- **`bsi:component:executable` / `bsi:component:structured`:** Lockfiles cannot tell whether a package is executable or structured, so these properties are **not emitted** (never guessed) and the audit reports a `partial`/`gap`. `bsi:component:archive` and `bsi:component:filename` are emitted only when a distribution URL is known.
- **Licenses:** License strings that are not valid SPDX expression syntax (e.g. `SEE LICENSE IN LICENSE.md`) are exported as `license.name`, not as an SPDX `expression`, and do not count as SPDX coverage. When deps.dev returns several identifiers, each is exported as a separate `license.id` (no invented `AND`/`OR`).
- **OSV scope:** local workspace/path packages and git / non-crates.io sources are never sent to OSV.dev and are reported as unchecked in the scan warnings. Requests are retried (HTTP 429/5xx, honouring `Retry-After`) and `next_page_token` pages are followed up to a cap.
- **`Cargo.lock` SHA-256 vs. BSI SHA-512 (BSI Section 5.2.2):** `Cargo.lock` provides SHA-256 crate checksums (and some legacy npm tarballs provide SHA-1), whereas BSI TR-03183-2 Section 5.2.2 requires SHA-512. LockPrism exports `Cargo.lock` digests accurately as `SHA-256` in CycloneDX `hashes[]`, never promotes them to `SHA-512`, and reports the SHA-512 check as `gap`.
- **CycloneDX VEX vs. CSAF-VEX (BSI Section 8.1.14):** BSI TR-03183-2 Section 8.1.14 mandates separating vulnerabilities from the SBOM and recommends **CSAF-VEX** alongside separate VEX documents. LockPrism strictly omits `vulnerabilities` from the CycloneDX 1.6 SBOM and exports a separate CycloneDX 1.6 VEX JSON linked by `bom-ref`, noting the CSAF-VEX recommendation in audit notes.
- **pnpm v13 Experimental Lockfiles & npm v1:** LockPrism supports `package-lock.json` v2/v3, `pnpm-lock.yaml` v9 (`lockfileVersion: '9.0'`), and `Cargo.lock`. Experimental pnpm v13 lockfiles and legacy npm v1 lockfiles (which lack the `packages` map) are intentionally rejected with clear error messages guiding users to supported formats.

---

## License

[MIT](LICENSE) © 2026 Paul Höhne / LockPrism Contributors.
