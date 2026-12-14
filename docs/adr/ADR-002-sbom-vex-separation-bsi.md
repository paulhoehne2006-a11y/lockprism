# ADR-002: Strict SBOM / VEX Separation & Honest BSI TR-03183-2 v2.1.0 Auditing

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Under the EU Cyber Resilience Act (CRA) and Germany's **BSI TR-03183-2 v2.1.0** technical guideline:

- **Section 8.1.14** prohibits embedding vulnerability data inside an SBOM, because component inventories change slowly at build/release time whereas vulnerability status evolves continuously. Vulnerabilities must instead be distributed in a separate VEX document (BSI recommends CSAF-VEX or a separate VEX artifact linked to SBOM components).
- **Sections 5.2.1–5.2.4** define mandatory and additional SBOM/component attributes, notably an SBOM creator (email or URI), UTC timestamp, component name/version/filename, dependency relationships, **SHA-512** cryptographic hashes, SPDX licenses, component creators, and `bsi:component:*` properties.

Many SBOM tools either embed `vulnerabilities: []` inside CycloneDX SBOMs or silently downgrade/fabricate missing metadata (e.g., passing off SHA-256 as sufficient or inventing supplier strings) to inflate compliance scores.

## Decision

1. **Strict SBOM / VEX Separation (`cyclonedxExporter.ts`):**
   - `exportCycloneDxSbom` produces a CycloneDX 1.6 JSON object (`bomFormat: 'CycloneDX'`, `specVersion: '1.6'`) that **never includes a `vulnerabilities` key**—not even an empty array or `undefined` property.
   - `exportCycloneDxVex` produces a separate CycloneDX 1.6 VEX JSON object whose `vulnerabilities[].affects[].ref` entries reference the exact deterministic component `bom-ref` (`pkg:...` PURL) emitted in the SBOM.
   - `bsi:component:archive` and `bsi:component:filename` are emitted only when derivable from the lockfile (distribution URL / local package). `bsi:component:executable` and `bsi:component:structured` cannot be determined from lockfile data and are **never emitted or guessed**; the auditor reports them as a `partial`/`gap`.
   - `vulnerabilities[].affects[].ref` uses a CycloneDX BOM-Link (`urn:cdx:<sbom-serial>/<version>#<bom-ref>`) when the SBOM serial is known.
   - License strings that are not valid SPDX syntax are exported as `license.name`; several deps.dev identifiers become separate `license.id` entries.
2. **Honest Compliance Evaluation (`bsiAuditor.ts`):**
   - `auditBsiCompliance` evaluates each BSI section strictly from observed lockfile data and explicit user options (`creator`), never fabricating missing creator/supplier fields, licenses, or hashes.
   - Non-SHA-512 checksums—specifically `Cargo.lock` SHA-256 digests and legacy npm SHA-1 digests—are stored in `PackageNode.checksumOther`, serialized as `SHA-256` or `SHA-1` in CycloneDX `hashes[]`, and **never counted toward the BSI Section 5.2.2 SHA-512 check**.
   - Missing fields are reported candidly as `gap` or `partial` alongside explicit `complianceNotes` explaining lockfile format limitations and CSAF-VEX guidance.

## Consequences

- **Positive:** Exported SBOMs satisfy BSI TR-03183-2 Section 8.1.14 out of the box and remain static/cacheable independently of VEX updates.
- **Positive:** Compliance scores accurately reflect real lockfile gaps (e.g., 0% SHA-512 on `Cargo.lock`, missing component creators across npm/pnpm/Cargo lockfiles) rather than giving false assurance.
- **Trade-offs:** Downstream consumers expecting a single combined SBOM+vulnerabilities JSON file receive two files (`--out-sbom` and `--out-vex`), and LockPrism currently outputs CycloneDX 1.6 VEX rather than CSAF 2.0 VEX JSON (explicitly disclosed in `complianceNotes` and `README.md`).

## References

- Exporter implementation: [`src/core/compliance/cyclonedxExporter.ts`](../../src/core/compliance/cyclonedxExporter.ts) (`exportCycloneDxSbom`, `exportCycloneDxVex`, `base64ToHex`, `parseHashes`)
- Auditor implementation: [`src/core/compliance/bsiAuditor.ts`](../../src/core/compliance/bsiAuditor.ts) (`auditBsiCompliance`)
- Verification tests: [`tests/bsi-cyclonedx.test.ts`](../../tests/bsi-cyclonedx.test.ts) (verifying `'vulnerabilities' in sbom === false`, `Cargo.lock` SHA-256 honesty, `bom-ref` VEX linkage, and gap reporting)
