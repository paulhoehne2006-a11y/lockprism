import type {
  BsiAuditReport,
  BsiCheckItem,
  BsiCheckStatus,
  DependencyGraph,
} from '../types';
import { bsiArchiveValue } from './cyclonedxExporter';
import { hasValidSha512 } from './hashes';
import { isSpdxLicenseValue } from './spdx';

export interface BsiAuditOptions {
  creator?: string;
  timestampUtc?: string;
}

const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const URI_RE = /^(https?:\/\/[^\s]+|urn:[^\s]+)$/i;

function isEmailOrUri(value: string): boolean {
  return EMAIL_RE.test(value) || URI_RE.test(value);
}

function deriveStatus(covered: number, total: number): BsiCheckStatus {
  if (total === 0) return 'gap';
  if (covered >= total) return 'pass';
  if (covered > 0) return 'partial';
  return 'gap';
}

function computeCoveragePercent(covered: number, total: number): number {
  if (total === 0) return 0;
  return Math.round((covered / total) * 100);
}

/**
 * Evaluates a parsed DependencyGraph honestly against BSI TR-03183-2 v2.1.0 SBOM requirements.
 * Never fabricates missing creator, SHA-512, or license fields, and never counts SHA-256/SHA-1 as SHA-512.
 */
export function auditBsiCompliance(
  graph: DependencyGraph,
  options?: BsiAuditOptions
): BsiAuditReport {
  const creatorValue = options?.creator?.trim();
  const sbomCreatorConfigured = Boolean(creatorValue && creatorValue.length > 0);
  const sbomCreatorWellFormed = Boolean(creatorValue && isEmailOrUri(creatorValue));
  const generatedAtUtc = options?.timestampUtc?.trim() || new Date().toISOString();

  const nodes = graph.nodes;
  const totalNodes = nodes.length;
  const checks: BsiCheckItem[] = [];

  // 1. SBOM Metadata (Section 5.2.1)
  checks.push({
    id: 'bsi-sbom-creator',
    bsiSection: '5.2.1',
    label: 'SBOM Creator (Email or URI)',
    category: 'sbom-metadata',
    status: sbomCreatorWellFormed ? 'pass' : sbomCreatorConfigured ? 'partial' : 'gap',
    coveredCount: sbomCreatorWellFormed ? 1 : 0,
    totalCount: 1,
    coveragePercent: sbomCreatorWellFormed ? 100 : sbomCreatorConfigured ? 50 : 0,
    details: sbomCreatorWellFormed
      ? `SBOM creator configured as "${creatorValue}".`
      : sbomCreatorConfigured
        ? `SBOM creator "${creatorValue}" is set but is neither an email address nor a URI as BSI TR-03183-2 Section 5.2.1 requires.`
        : 'BSI TR-03183-2 Section 5.2.1 requires an SBOM creator (email or URI). Lockfiles do not identify the SBOM author; configure this field before export.',
  });

  checks.push({
    id: 'bsi-sbom-timestamp',
    bsiSection: '5.2.1',
    label: 'SBOM Creation Timestamp (UTC)',
    category: 'sbom-metadata',
    status: 'pass',
    coveredCount: 1,
    totalCount: 1,
    coveragePercent: 100,
    details: `UTC ISO 8601 timestamp (${generatedAtUtc}) is automatically recorded at audit/export time.`,
  });

  // 2. Architecture: SBOM / VEX Separation (Section 8.1.14)
  checks.push({
    id: 'bsi-vex-separation',
    bsiSection: '8.1.14',
    label: 'SBOM / VEX Strict Separation',
    category: 'architecture',
    status: 'pass',
    coveredCount: 1,
    totalCount: 1,
    coveragePercent: 100,
    details:
      'LockPrism strictly separates SBOM and VEX artifacts: exported CycloneDX 1.6 SBOM JSON omits all vulnerability entries, while vulnerabilities export to a separate VEX JSON linked by bom-ref.',
  });

  // 3. Component Required Fields (Section 5.2.2)
  const nameCovered = nodes.filter((n) => n.name.trim().length > 0).length;
  checks.push({
    id: 'bsi-component-name',
    bsiSection: '5.2.2',
    label: 'Component Name',
    category: 'component-required',
    status: deriveStatus(nameCovered, totalNodes),
    coveredCount: nameCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(nameCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : `${nameCovered} of ${totalNodes} components have a resolved package name.`,
  });

  const versionCovered = nodes.filter((n) => n.version.trim().length > 0).length;
  checks.push({
    id: 'bsi-component-version',
    bsiSection: '5.2.2',
    label: 'Component Version',
    category: 'component-required',
    status: deriveStatus(versionCovered, totalNodes),
    coveredCount: versionCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(versionCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : `${versionCovered} of ${totalNodes} components have an exact resolved version.`,
  });

  const filenameCovered = nodes.filter((n) => Boolean(n.filename?.trim())).length;
  const localCount = nodes.filter((n) => n.isLocal).length;
  checks.push({
    id: 'bsi-component-filename',
    bsiSection: '5.2.2',
    label: 'Distribution Filename (bsi:component:filename)',
    category: 'component-required',
    status: deriveStatus(filenameCovered, totalNodes),
    coveredCount: filenameCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(filenameCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : filenameCovered === totalNodes
          ? `All ${totalNodes} components include a determinable distribution archive filename.`
          : `${filenameCovered} of ${totalNodes} components include a distribution filename (${localCount} local workspace/path package(s) or lockfile entries lack archive filenames).`,
  });

  const edgeNodes = new Set<string>();
  for (const edge of graph.edges) {
    edgeNodes.add(edge.from);
    edgeNodes.add(edge.to);
  }
  const relationshipCovered = nodes.filter((n) => n.isDirect || edgeNodes.has(n.id)).length;
  checks.push({
    id: 'bsi-dependencies-relationship',
    bsiSection: '5.2.2',
    label: 'Dependency Relationships',
    category: 'component-required',
    status: deriveStatus(relationshipCovered, totalNodes),
    coveredCount: relationshipCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(relationshipCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : `${relationshipCovered} of ${totalNodes} components have mapped direct or transitive dependency relationships (${graph.edges.length} package-to-package edges).`,
  });

  const sha512Covered = nodes.filter(hasValidSha512).length;
  const otherChecksumCount = nodes.filter(
    (n) => !hasValidSha512(n) && Boolean(n.checksumOther?.trim())
  ).length;
  checks.push({
    id: 'bsi-sha512',
    bsiSection: '5.2.2',
    label: 'Cryptographic Hash (SHA-512)',
    category: 'component-required',
    status: deriveStatus(sha512Covered, totalNodes),
    coveredCount: sha512Covered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(sha512Covered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : sha512Covered === totalNodes
          ? `All ${totalNodes} components include verified SHA-512 integrity digests.`
          : `${sha512Covered} of ${totalNodes} components carry SHA-512 integrity digests` +
            (otherChecksumCount > 0
              ? ` (${otherChecksumCount} carry non-SHA-512 checksums such as Cargo.lock SHA-256 or legacy npm SHA-1, which do not satisfy BSI SHA-512).`
              : ' (missing SHA-512 digests are reported honestly and never fabricated).'),
  });

  // 4. Component Additional / Recommended Fields (Sections 5.2.3 & 5.2.4)
  const licenseCovered = nodes.filter((n) => isSpdxLicenseValue(n.license ?? '')).length;
  const licenseNonSpdx = nodes.filter(
    (n) => Boolean(n.license?.trim()) && !isSpdxLicenseValue(n.license ?? ''),
  ).length;
  checks.push({
    id: 'bsi-component-license',
    bsiSection: '5.2.3',
    label: 'SPDX License Expression',
    category: 'component-additional',
    status: deriveStatus(licenseCovered, totalNodes),
    coveredCount: licenseCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(licenseCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : licenseCovered === totalNodes
          ? `All ${totalNodes} components specify a license expression.`
          : `${licenseCovered} of ${totalNodes} components have a valid SPDX license expression${licenseNonSpdx > 0 ? ` (${licenseNonSpdx} carry non-SPDX free-text license strings that are exported as license names, not SPDX expressions)` : ''}. Lockfiles (${graph.format}) frequently omit SPDX licenses unless enriched via opt-in deps.dev lookup.`,
  });

  const creatorCovered = nodes.filter((n) => Boolean(n.creator?.trim())).length;
  checks.push({
    id: 'bsi-component-creator',
    bsiSection: '5.2.3',
    label: 'Component Creator / Supplier',
    category: 'component-additional',
    status: deriveStatus(creatorCovered, totalNodes),
    coveredCount: creatorCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(creatorCovered, totalNodes),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : creatorCovered === totalNodes
          ? `All ${totalNodes} components include creator/supplier metadata.`
          : `${creatorCovered} of ${totalNodes} components include creator/supplier metadata. Standard lockfiles (${graph.format}) do not record upstream package creators or suppliers.`,
  });

  const archiveCovered = nodes.filter((n) => bsiArchiveValue(n) !== undefined).length;
  checks.push({
    id: 'bsi-component-properties',
    bsiSection: '5.2.4',
    label: 'BSI Component Properties (bsi:component:*)',
    category: 'component-additional',
    status: totalNodes > 0 && archiveCovered > 0 ? 'partial' : 'gap',
    coveredCount: archiveCovered,
    totalCount: totalNodes,
    coveragePercent: computeCoveragePercent(archiveCovered, totalNodes * 3),
    details:
      totalNodes === 0
        ? 'No dependency components parsed.'
        : `bsi:component:archive and bsi:component:filename are derived for ${archiveCovered} of ${totalNodes} components. bsi:component:executable and bsi:component:structured cannot be determined from lockfile data and are intentionally not emitted rather than guessed.`,
  });

  const passedChecks = checks.filter((c) => c.status === 'pass').length;
  const partialChecks = checks.filter((c) => c.status === 'partial').length;
  const gapChecks = checks.filter((c) => c.status === 'gap').length;
  const totalChecks = checks.length;

  // Self-attested architecture/timestamp checks always pass by construction; they are listed but
  // excluded from the score so they cannot inflate compliance of the actual lockfile data.
  const SELF_ATTESTED = new Set(['bsi-sbom-timestamp', 'bsi-vex-separation']);
  const scored = checks.filter((c) => !SELF_ATTESTED.has(c.id));
  const overallScore =
    scored.length === 0
      ? 0
      : Math.round(scored.reduce((sum, c) => sum + c.coveragePercent, 0) / scored.length);

  const complianceNotes: string[] = [];

  if (!sbomCreatorConfigured) {
    complianceNotes.push(
      'SBOM Creator (BSI TR-03183-2 Section 5.2.1) is unconfigured. Provide a creator email or URI before distributing the CycloneDX SBOM.'
    );
  }

  if (graph.format === 'cargo-lock' || otherChecksumCount > 0) {
    complianceNotes.push(
      'Lockfile Hash Limitation: Cargo.lock provides SHA-256 checksums (and some legacy npm tarballs use SHA-1), whereas BSI TR-03183-2 Section 5.2.2 requires SHA-512. Non-SHA-512 digests are preserved as SHA-256/SHA-1 in CycloneDX and never promoted to SHA-512.'
    );
  } else if (sha512Covered < totalNodes) {
    complianceNotes.push(
      `Only ${sha512Covered} of ${totalNodes} components provide SHA-512 integrity hashes in the parsed lockfile; missing digests are flagged honestly.`
    );
  }

  if (creatorCovered < totalNodes) {
    complianceNotes.push(
      'Component Creator Limitation: package-lock.json, pnpm-lock.yaml, and Cargo.lock do not store upstream supplier/creator metadata, resulting in an expected Section 5.2.3 gap unless supplied externally.'
    );
  }

  if (totalNodes > 0) {
    complianceNotes.push(
      'BSI component properties: bsi:component:executable and bsi:component:structured are not derivable from lockfiles and are omitted from the SBOM; supply them from build metadata before distribution.'
    );
  }

  if (licenseCovered < totalNodes) {
    complianceNotes.push(
      `SPDX License Coverage: ${licenseCovered} of ${totalNodes} components include a valid SPDX license expression.`
    );
  }

  complianceNotes.push(
    'BSI TR-03183-2 Section 8.1.14: Vulnerability advisories must be distributed separately via CSAF-VEX or a separate CycloneDX VEX document linked by bom-ref, never embedded inside the SBOM.'
  );

  return {
    standardVersion: 'BSI TR-03183-2 v2.1.0',
    overallScore,
    passedChecks,
    partialChecks,
    gapChecks,
    totalChecks,
    sbomCreatorConfigured,
    ...(sbomCreatorConfigured ? { sbomCreatorValue: creatorValue } : {}),
    generatedAtUtc,
    checks,
    complianceNotes,
  };
}
