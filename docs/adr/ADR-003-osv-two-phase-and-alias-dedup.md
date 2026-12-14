# ADR-003: Two-Phase OSV.dev Protocol, Union-Find Alias Deduplication & Strict Fixed-Version Extraction

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

LockPrism queries `https://api.osv.dev` directly from the user's browser or CLI on an explicit opt-in basis. Querying OSV directly introduces three engineering challenges:

1. **API & Browser Limits:** `POST /v1/querybatch` accepts at most `1,000` queries per request and returns only compact `{ id, modified }` stubs—not summaries, CVSS vectors, aliases, or fixed versions. Fetching full details via `GET /v1/vulns/{id}` without concurrency limits can overwhelm browser connection pools or trigger rate limiting.
2. **Duplicate Advisory Counting:** A single underlying flaw is frequently returned simultaneously under multiple ecosystem databases (e.g., `RUSTSEC-2024-0001`, `GHSA-1111-1111-1111`, and `CVE-2024-10001`), linked via transitive `aliases` chains. Naive counting inflates vulnerability totals.
3. **Cross-Package `fixed` Version Leakage:** Multi-package OSV advisories contain multiple `affected[]` entries (for example, both `lodash` and `lodash-es` or unrelated packages). Extracting every `events[].fixed` across the entire advisory suggests invalid upgrade versions from sibling packages.

## Decision

1. **Strictly Opt-In Execution:** `scanOsvVulnerabilities` in `src/core/security/osvClient.ts` is invoked only on explicit user action in the UI or when `--osv` is passed to the CLI. Loading a lockfile never triggers automatic OSV requests.
2. **Two-Phase Bounded Lookup:**
   - **Phase 1 (`POST /v1/querybatch`):** Unique package PURLs are chunked strictly to `<= 1000` per request (`clampInt(..., 1, 1000)`).
   - **Phase 2 (`GET /v1/vulns/{id}`):** Unique vulnerability IDs across all packages are deduplicated into a global set and fetched once each via a bounded worker pool capped strictly to `<= 6` concurrent requests (`clampInt(..., 1, 6)`), with `AbortSignal` cancellation and progress callbacks.
3. **Union-Find Alias Equivalence Classes:** For each affected package, fetched records are merged into equivalence classes using path-compressed **Union-Find** over `[rec.id, ...rec.aliases]`. Each cluster produces one `VulnerabilityFinding` whose canonical ID is chosen deterministically (`CVE-` > `GHSA-` > `RUSTSEC-` > `PYSEC-` > other, then lexicographical), preserving all merged `aliases[]`, source attribution, and source URL.
4. **Strict `affected[]` Filtering:** `extractFixedVersions` inspects only `affected[]` entries where `matchesAffectedPackage(affected, node)` confirms matching ecosystem (`npm` or `crates.io`/`Cargo`), exact `package.name`, and matching versionless PURL (when present).

## Consequences

- **Positive:** Scales cleanly past 1,000+ dependencies without exceeding OSV batch limits or browser socket limits; eliminates inflated duplicate counts from multi-database advisory mirrors; prevents misleading remediation versions from sibling packages.
- **Trade-offs:** `next_page_token` pages are followed up to a cap (default 10 pages per package) and a warning is emitted if the cap is hit; HTTP 429/5xx/network errors are retried with bounded backoff (honouring `Retry-After`), and the first unrecoverable detail failure aborts the remaining workers; malformed or short `querybatch` responses add a "NOT checked" warning instead of silently reporting zero findings; local and git/non-registry packages are never sent to OSV; two-phase fetching requires `1 + U` HTTP requests (1 batch request per 1,000 PURLs plus 1 GET per unique vulnerability ID).

## References

- OSV client implementation: [`src/core/security/osvClient.ts`](../../src/core/security/osvClient.ts) (`scanOsvVulnerabilities`, `UnionFind`, `matchesAffectedPackage`, `extractFixedVersions`)
- Verification tests: [`tests/osv.test.ts`](../../tests/osv.test.ts) (2,050-PURL chunking `[1000, 1000, 50]`, `<= 6` concurrency cap, 10-to-5 Union-Find alias deduplication, strict `affected[]` package matching, `AbortSignal` cancellation)
