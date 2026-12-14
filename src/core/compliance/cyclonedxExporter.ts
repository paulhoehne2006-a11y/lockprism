import type {
  CycloneDxExportOptions,
  DependencyGraph,
  PackageNode,
  VulnerabilityFinding,
} from '../types';
import { attributionForId } from '../security/osvClient';
import { parseHashes } from './hashes';
import { isSpdxExpressionSyntax, splitSpdxIdList } from './spdx';

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function generateUrnUuid(): string {
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === 'function') {
    return `urn:uuid:${cryptoObj.randomUUID()}`;
  }
  const bytes = new Uint8Array(16);
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    cryptoObj.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function buildRootBomRef(graph: DependencyGraph): string {
  return `pkg:generic/${encodeURIComponent(graph.rootName)}@${encodeURIComponent(graph.rootVersion)}`;
}

function buildMetadata(
  graph: DependencyGraph,
  options?: CycloneDxExportOptions
): Record<string, unknown> {
  const timestamp = options?.timestampUtc?.trim() || new Date().toISOString();
  const creator = options?.creator?.trim();

  const metadata: Record<string, unknown> = {
    timestamp,
    tools: {
      components: [
        {
          type: 'application',
          name: 'LockPrism',
          version: '0.1.0',
        },
      ],
    },
    component: {
      'bom-ref': buildRootBomRef(graph),
      type: 'application',
      name: graph.rootName,
      version: graph.rootVersion,
    },
  };

  if (creator) {
    const looksLikeEmail = creator.includes('@') && !creator.includes('://') && !/\s/.test(creator);
    metadata['authors'] = [looksLikeEmail ? { email: creator } : { name: creator }];
  }

  return metadata;
}

/** `archive` when a distribution archive URL is known, `no archive` for local packages, else undeterminable. */
export function bsiArchiveValue(node: PackageNode): 'archive' | 'no archive' | undefined {
  if (node.isLocal) return 'no archive';
  if (node.resolvedUrl?.trim() || node.filename?.trim()) return 'archive';
  return undefined;
}

/**
 * Maps a lockfile / deps.dev license string to CycloneDX `licenses[]`:
 * SPDX expression -> `{ expression }`; comma list of SPDX ids -> one `{ license: { id } }` each;
 * anything else (e.g. `SEE LICENSE IN ...`) -> `{ license: { name } }` instead of a fake SPDX expression.
 */
export function buildLicenses(raw: string | undefined): Array<Record<string, unknown>> | undefined {
  const value = raw?.trim();
  if (!value) return undefined;
  if (isSpdxExpressionSyntax(value)) {
    return [{ expression: value }];
  }
  const ids = splitSpdxIdList(value);
  if (ids) {
    return ids.map((id) => ({ license: { id } }));
  }
  return [{ license: { name: value } }];
}

/**
 * Builds the deterministic CycloneDX `bom-ref` for a `PackageNode`.
 */
export function buildComponentBomRef(node: PackageNode): string {
  return node.id;
}

/**
 * Exports a BSI TR-03183-2 aligned CycloneDX 1.6 SBOM JSON object.
 *
 * INVARIANT (BSI TR-03183-2 Section 8.1.14):
 * The returned SBOM object MUST NEVER contain a `vulnerabilities` key.
 */
export function exportCycloneDxSbom(
  graph: DependencyGraph,
  options?: CycloneDxExportOptions
): Record<string, unknown> {
  const serialNumber = options?.serialNumber?.trim() || generateUrnUuid();
  const sortedNodes = [...graph.nodes].sort((a, b) => compareStrings(a.id, b.id));

  const components = sortedNodes.map((node) => {
    const component: Record<string, unknown> = {
      'bom-ref': buildComponentBomRef(node),
      type: 'library',
      name: node.name,
      version: node.version,
      purl: node.id,
    };

    if (node.creator?.trim()) {
      component['supplier'] = { name: node.creator.trim() };
    }

    const hashes = parseHashes(node);
    if (hashes.length > 0) {
      component['hashes'] = hashes;
    }

    const licenses = buildLicenses(node.license);
    if (licenses) {
      component['licenses'] = licenses;
    }

    const externalReferences: Array<{ type: string; url: string }> = [];
    if (node.resolvedUrl?.trim()) {
      externalReferences.push({ type: 'distribution', url: node.resolvedUrl.trim() });
    }
    if (node.repositoryUrl?.trim()) {
      externalReferences.push({ type: 'vcs', url: node.repositoryUrl.trim() });
    }
    if (externalReferences.length > 0) {
      component['externalReferences'] = externalReferences;
    }

    // Only properties derivable from the lockfile are emitted. `bsi:component:executable` and
    // `bsi:component:structured` cannot be determined from lockfile data and are never fabricated;
    // the BSI auditor reports them as a gap.
    const properties: Array<{ name: string; value: string }> = [];
    const archiveValue = bsiArchiveValue(node);
    if (archiveValue) {
      properties.push({ name: 'bsi:component:archive', value: archiveValue });
    }
    if (node.filename?.trim()) {
      properties.push({ name: 'bsi:component:filename', value: node.filename.trim() });
    }
    if (properties.length > 0) {
      component['properties'] = properties;
    }

    return component;
  });

  const outgoing = new Map<string, Set<string>>();
  const nodeIds = new Set(sortedNodes.map((n) => n.id));
  for (const id of nodeIds) {
    outgoing.set(id, new Set<string>());
  }
  for (const edge of graph.edges) {
    if (nodeIds.has(edge.from) && nodeIds.has(edge.to)) {
      outgoing.get(edge.from)!.add(edge.to);
    }
  }

  const rootBomRef = buildRootBomRef(graph);
  const directRefs = sortedNodes
    .filter((n) => n.isDirect)
    .map((n) => buildComponentBomRef(n));

  const dependencies: Array<{ ref: string; dependsOn: string[] }> = [
    {
      ref: rootBomRef,
      dependsOn: directRefs,
    },
    ...sortedNodes.map((node) => ({
      ref: buildComponentBomRef(node),
      dependsOn: Array.from(outgoing.get(node.id) ?? []).sort(compareStrings),
    })),
  ];

  // Strictly omit `vulnerabilities` per BSI TR-03183-2 Section 8.1.14
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: buildMetadata(graph, options),
    components,
    dependencies,
  };
}

/**
 * Exports a separate CycloneDX 1.6 VEX JSON document linked to SBOM components by `bom-ref`.
 */
export function exportCycloneDxVex(
  graph: DependencyGraph,
  findings: VulnerabilityFinding[],
  options?: CycloneDxExportOptions & {
    /** serialNumber of the SBOM the VEX refers to; enables resolvable BOM-Link `affects[].ref` values. */
    sbomSerialNumber?: string;
    /** version of that SBOM (defaults to 1). */
    sbomVersion?: number;
  }
): Record<string, unknown> {
  const serialNumber = options?.serialNumber?.trim() || generateUrnUuid();

  const sbomSerial = options?.sbomSerialNumber?.trim();
  const sbomVersion = options?.sbomVersion ?? 1;
  const toAffectsRef = (bomRef: string): string =>
    sbomSerial
      ? `urn:cdx:${sbomSerial.replace(/^urn:uuid:/i, '')}/${sbomVersion}#${encodeURIComponent(bomRef)}`
      : bomRef;

  const vulnerabilities = findings.map((finding) => {
    const rating: Record<string, unknown> = {
      source: {
        name: finding.sourceAttribution,
      },
      severity: finding.severity.toLowerCase(),
    };

    if (finding.cvss31Score !== undefined && finding.cvss31Vector) {
      rating['score'] = finding.cvss31Score;
      rating['method'] = 'CVSSv31';
      rating['vector'] = finding.cvss31Vector;
    }

    const entry: Record<string, unknown> = {
      id: finding.canonicalId,
      source: {
        name: finding.sourceAttribution,
        url: finding.sourceUrl,
      },
      ratings: [rating],
      description: finding.summary,
      analysis: {
        state: 'in_triage',
      },
      affects: [
        {
          ref: toAffectsRef(finding.packagePurl),
        },
      ],
    };

    if (finding.aliases.length > 0) {
      entry['references'] = finding.aliases.map((alias) => ({
        id: alias,
        source: {
          name: attributionForId(alias),
        },
      }));
    }

    if (finding.fixedVersions.length > 0) {
      entry['recommendation'] = `Upgrade to fixed version(s): ${finding.fixedVersions.join(', ')}`;
    }

    if (finding.published) {
      entry['published'] = finding.published;
    }

    if (finding.modified) {
      entry['updated'] = finding.modified;
    }

    return entry;
  });

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: buildMetadata(graph, options),
    vulnerabilities,
  };
}
