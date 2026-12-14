/**
 * LockPrism Frozen Core Contracts
 *
 * Pure TypeScript domain types shared across browser Web Workers, React UI,
 * and the Node 22+ CLI. Zero DOM, window, or browser-specific imports allowed.
 *
 * Graph conventions:
 * - `DependencyGraph.nodes` contains dependency packages only (the root project
 *   itself is described by `rootName` / `rootVersion`, not as an entry in `nodes`).
 * - Direct dependencies are marked with `node.isDirect === true` and `node.depth === 1`.
 * - `DependencyGraph.edges` contains directed package-to-package edges (`from` -> `to`)
 *   where both endpoints are canonical package PURLs (`PackageNode.id`).
 * - `GraphMetrics.attackPathsByNode[purl]` holds the shortest ordered array of
 *   `PackageNode.id` PURLs starting from a direct dependency (`depth = 1`) and ending
 *   at `purl`.
 */

export type Ecosystem = 'npm' | 'Cargo';

export type LockfileFormat = 'npm-v2' | 'npm-v3' | 'pnpm-v9' | 'cargo-lock';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE' | 'UNKNOWN';

export interface PackageNode {
  /** Canonical Package URL (purl), e.g. `pkg:npm/lodash@4.17.15` or `pkg:cargo/serde@1.0.210`. */
  id: string;
  /** Package or crate name (including scope for scoped npm packages, e.g. `@types/node`). */
  name: string;
  /** Resolved exact version string from the lockfile. */
  version: string;
  /** Package ecosystem identifier. */
  ecosystem: Ecosystem;
  /** True if directly referenced by the root project / workspace importer. */
  isDirect: boolean;
  /** True if only reachable as a development dependency. */
  isDev: boolean;
  /** SHA-512 integrity digest when present in the lockfile (SRI `sha512-...` or hex). Never fabricated. */
  integritySha512?: string;
  /** Non-SHA-512 checksum when present (e.g. SHA-256 in Cargo.lock or legacy SHA-1 in npm). */
  checksumOther?: string;
  /** SPDX license expression when present in the lockfile or opt-in deps.dev enrichment. Never fabricated. */
  license?: string;
  /** Package registry tarball or source download URL when present in the lockfile. */
  resolvedUrl?: string;
  /** Source repository URL populated only via opt-in deps.dev enrichment. */
  repositoryUrl?: string;
  /** Distribution archive filename (e.g. `lodash-4.17.15.tgz`) when determinable from lockfile data. */
  filename?: string;
  /** Component creator/supplier if explicitly present. Never fabricated. */
  creator?: string;
  /** Shortest hop distance from root (`1` = direct, `2+` = transitive, `-1` = unreachable). */
  depth: number;
  /** True if the package is a local workspace, symlink (`link: true`), or path dependency. */
  isLocal?: boolean;
}

export interface DependencyEdge {
  /** Parent package PURL (`PackageNode.id`). */
  from: string;
  /** Child dependency package PURL (`PackageNode.id`). */
  to: string;
  /** True when the edge is a development-only dependency relationship. */
  isDev: boolean;
}

export interface DependencyGraph {
  /** Root project name parsed from the lockfile (or fallback filename/identifier). */
  rootName: string;
  /** Root project version parsed from the lockfile (or `'0.0.0'` if absent). */
  rootVersion: string;
  /** Detected lockfile format. */
  format: LockfileFormat;
  /** Dependency package nodes (excluding the root application itself). */
  nodes: PackageNode[];
  /** Directed package-to-package dependency edges (`from` depends on `to`). */
  edges: DependencyEdge[];
  /** Non-fatal parser warnings (e.g. missing checksums, skipped links, fallback heuristics). */
  parseWarnings: string[];
  /** Detected dependency cycles; each cycle is an ordered array of package PURLs. */
  cyclesDetected: string[][];
}

export interface ChokepointMetric {
  /** Package PURL (`PackageNode.id`). */
  packageId: string;
  name: string;
  version: string;
  /** Count of distinct packages in the graph that directly or transitively depend on this package. */
  transitiveDependents: number;
  /** Count of direct parent packages depending on this package. */
  directDependents: number;
  /** Shortest hop distance from root. */
  depth: number;
}

export interface DuplicatePackageGroup {
  name: string;
  ecosystem: Ecosystem;
  /** Sorted distinct resolved versions present in the lockfile. */
  versions: string[];
  /** Corresponding `PackageNode.id` PURLs. */
  nodeIds: string[];
}

export interface GraphMetrics {
  /**
   * Shortest root-to-package attack path per reachable node, keyed by `PackageNode.id`.
   * Each path is an ordered list of `PackageNode.id` PURLs starting at a direct dependency
   * (`depth = 1`) and ending at the target package.
   */
  attackPathsByNode: Record<string, string[]>;
  /** Packages ranked descending by transitive dependents (blast radius). */
  chokepoints: ChokepointMetric[];
  /** Package names resolved to 2 or more distinct versions within the same lockfile. */
  duplicatePackages: DuplicatePackageGroup[];
  /** Maximum shortest-path depth among reachable dependency nodes (`0` if empty). */
  maxDepth: number;
  /** Detected dependency cycles discovered during traversal. */
  cyclesDetected: string[][];
  /** Computed shortest depth per package PURL (`-1` if unreachable from direct dependencies). */
  depthsByNode: Record<string, number>;
}

export interface VulnerabilityFinding {
  /** Canonical advisory ID after Union-Find alias deduplication (e.g. CVE-..., GHSA-..., RUSTSEC-...). */
  canonicalId: string;
  /** Deduplicated alias identifiers merged into this advisory (sorted, excluding `canonicalId`). */
  aliases: string[];
  /** Affected package PURL (`PackageNode.id`). */
  packagePurl: string;
  /** Concise human-readable vulnerability summary. */
  summary: string;
  /** Raw CVSS v3.1 vector string when available. */
  cvss31Vector?: string;
  /** Deterministic FIRST CVSS v3.1 Base Score (0.0–10.0), or `undefined` when unavailable (e.g. CVSS v4.0 only). */
  cvss31Score?: number;
  /** Normalized severity rating derived from CVSS 3.1 score or advisory fallback label. */
  severity: SeverityLevel;
  /** Fixed versions extracted strictly from `affected[]` entries matching this exact package name. */
  fixedVersions: string[];
  /** Source attribution label (e.g. `GitHub Security Advisory (GHSA)`, `RustSec`, `NVD / CVE`, `OSV`). */
  sourceAttribution: string;
  /** Reference URL to the primary advisory record. */
  sourceUrl: string;
  /** Optional ISO 8601 publication timestamp. */
  published?: string;
  /** Optional ISO 8601 last-modified timestamp. */
  modified?: string;
}

export type BsiCheckStatus = 'pass' | 'partial' | 'gap';

export interface BsiCheckItem {
  /** Stable identifier for the check (e.g. `bsi-sbom-creator`, `bsi-sha512`). */
  id: string;
  /** BSI TR-03183-2 v2.1.0 section reference (e.g. `5.2.1`, `5.2.2`, `8.1.14`). */
  bsiSection: string;
  /** Human-readable requirement title. */
  label: string;
  /** Logical requirement grouping. */
  category: 'sbom-metadata' | 'component-required' | 'component-additional' | 'architecture';
  /** Honest compliance evaluation result. */
  status: BsiCheckStatus;
  /** Number of evaluated items meeting the requirement. */
  coveredCount: number;
  /** Total number of evaluated items. */
  totalCount: number;
  /** Coverage percentage (0–100). */
  coveragePercent: number;
  /** Clear, honest explanation of compliance status and lockfile limitations. */
  details: string;
}

export interface BsiAuditReport {
  standardVersion: 'BSI TR-03183-2 v2.1.0';
  /** Overall readiness percentage (0–100). */
  overallScore: number;
  passedChecks: number;
  partialChecks: number;
  gapChecks: number;
  totalChecks: number;
  sbomCreatorConfigured: boolean;
  sbomCreatorValue?: string;
  /** ISO 8601 UTC timestamp when the audit was evaluated. */
  generatedAtUtc: string;
  checks: BsiCheckItem[];
  /** Explicit honesty notices (lockfile limitations, CSAF-VEX recommendation, etc.). */
  complianceNotes: string[];
}

export type VersionChangeDirection = 'upgraded' | 'downgraded' | 'changed';

export interface PackageVersionChange {
  name: string;
  ecosystem: Ecosystem;
  fromVersion: string;
  toVersion: string;
  fromPurl: string;
  toPurl: string;
  direction: VersionChangeDirection;
  fromDepth: number;
  toDepth: number;
  depthDelta: number;
  isDirect: boolean;
  isDev: boolean;
}

export interface LockfileDiffSummary {
  baseTotal: number;
  headTotal: number;
  addedCount: number;
  removedCount: number;
  changedCount: number;
  upgradedCount: number;
  downgradedCount: number;
  /** Package names that became multi-version duplicates in `head` (not duplicated in `base`). */
  newDuplicatePackages: string[];
  /** Package names that were duplicated in `base` and are no longer duplicated in `head`. */
  resolvedDuplicatePackages: string[];
  maxDepthBase: number;
  maxDepthHead: number;
  maxDepthDelta: number;
  sha512CoverageBasePercent: number;
  sha512CoverageHeadPercent: number;
  sha512CoverageDeltaPercent: number;
  licenseCoverageBasePercent: number;
  licenseCoverageHeadPercent: number;
  licenseCoverageDeltaPercent: number;
}

export interface LockfileDiffResult {
  baseName: string;
  headName: string;
  added: PackageNode[];
  removed: PackageNode[];
  changed: PackageVersionChange[];
  summary: LockfileDiffSummary;
}

export interface OsvScanProgress {
  phase: 'querybatch' | 'vulns' | 'done';
  completed: number;
  total: number;
}

export interface OsvScanResult {
  findings: VulnerabilityFinding[];
  queriedPurls: number;
  rawRecordCount: number;
  deduplicatedCount: number;
  warnings: string[];
}

export interface DepsDevEnrichmentResult {
  /** Map from `PackageNode.id` (purl) to discovered SPDX license string. */
  enrichedLicenses: Record<string, string>;
  /** Map from `PackageNode.id` (purl) to discovered source repository URL. */
  enrichedRepoUrls: Record<string, string>;
  queriedCount: number;
  enrichedCount: number;
  warnings: string[];
}

export interface CycloneDxExportOptions {
  /** SBOM creator email or URI (e.g. `security@example.org`). Left absent if not provided. */
  creator?: string;
  /** Optional ISO 8601 UTC timestamp override for deterministic output. */
  timestampUtc?: string;
  /** Optional deterministic `urn:uuid:...` serialNumber override. */
  serialNumber?: string;
}
