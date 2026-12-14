# ADR-004: Deterministic FIRST CVSS v3.1 Base Score with Integer-Scaled Roundup

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

OSV vulnerability records supply raw CVSS vector strings in `severity[]` (such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` or `CVSS:4.0/...`) rather than pre-computed numeric scores. To rank findings accurately, compute VEX `ratings[].score`, and enforce deterministic `--fail-on` CI gates, LockPrism needs a zero-dependency CVSS v3.1 evaluator.

However, the FIRST CVSS v3.1 specification defines `Roundup(x)` as rounding up to the nearest tenth (`0.1`) whenever any digit past the first decimal place is non-zero. In IEEE-754 binary64 floating point, naive arithmetic like `Math.ceil(x * 10) / 10` mis-rounds binary representation artifacts—for instance, `0.1 + 0.2 = 0.30000000000000004` rounds up to `0.4` instead of `0.3`, and `4.000004` rounds up to `4.1` instead of `4.0`.

In addition, newer advisories increasingly include `CVSS:4.0/...` vectors without a v3.1 vector.

## Decision

1. **FIRST Appendix A Integer-Scaled Roundup (`roundUpCvss31`):**
   - Multiply the input by `100_000` and round to the nearest integer (`const intInput = Math.round(value * 100_000)`).
   - If `intInput % 10_000 === 0`, return `intInput / 100_000` unchanged.
   - Otherwise return `(Math.floor(intInput / 10_000) + 1) / 10`.
   This directly implements the FIRST CVSS v3.1 Appendix A `Roundup` specification and eliminates sub-`1e-5` IEEE-754 drift.
2. **Exact Base Score Equations:** `calculateCvss31BaseScore` parses all 8 mandatory base metrics (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`), validates optional temporal/environmental keys, applies distinct `PR` weights for Scope Unchanged (`S:U`) vs. Scope Changed (`S:C`), and computes `ISS`, `Impact`, `Exploitability`, and `BaseScore`.
3. **Graceful Non-v3.1 Fallback:** Vectors beginning with `CVSS:4.0/`, `CVSS:3.0/`, or malformed strings return `undefined` without throwing. Callers (`osvClient.ts`) fall back cleanly to advisory `database_specific.severity` / `affected[].database_specific.severity` labels (`MODERATE` normalized to `MEDIUM`).

## Consequences

- **Positive:** 100% deterministic CVSS v3.1 scores across browser engines and Node.js with zero external CVSS library dependencies; `CVSS:4.0` advisories never crash scans or produce bogus v3.1 numbers.
- **Trade-offs:** Numeric CVSS scores are currently computed only for `CVSS:3.1` vectors (`cvss31Score` is `undefined` for CVSS v4.0-only advisories, which rely on normalized severity labels until a dedicated CVSS v4.0 evaluator is added).

## References

- CVSS v3.1 implementation: [`src/core/security/cvss31.ts`](../../src/core/security/cvss31.ts) (`roundUpCvss31`, `scoreToSeverity`, `calculateCvss31BaseScore`)
- OSV integration & fallback: [`src/core/security/osvClient.ts`](../../src/core/security/osvClient.ts) (`buildFindingFromCluster`)
- Verification tests: [`tests/cvss31.test.ts`](../../tests/cvss31.test.ts), [`tests/osv.test.ts`](../../tests/osv.test.ts)
