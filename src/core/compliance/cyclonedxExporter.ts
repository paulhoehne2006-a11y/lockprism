import type {
  CycloneDxExportOptions,
  DependencyGraph,
  PackageNode,
  VulnerabilityFinding,
} from '../types';

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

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

/**
 * Pure TypeScript Base64-to-lowercase-hex decoder (works identically in Browser Web Workers & Node CLI).
 * Returns `undefined` if the input is not valid Base64 or does not match `expectedBytes` (if specified).
 */
function base64ToHex(input: string, expectedBytes?: number): string | undefined {
  const clean = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length === 0 || clean.length % 4 === 1) {
    return undefined;
  }

  let padLen = 0;
  if (clean.endsWith('==')) padLen = 2;
  else if (clean.endsWith('=')) padLen = 1;

  const padded =
    clean.length % 4 === 0 ? clean : clean + '='.repeat(4 - (clean.length % 4));
  const effectivePad =
    padded.endsWith('==') ? 2 : padded.endsWith('=') ? 1 : padLen;
  const byteLength = (padded.length / 4) * 3 - effectivePad;

  if (expectedBytes !== undefined && byteLength !== expectedBytes) {
    return undefined;
  }

  const out: string[] = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = padded.charCodeAt(i);
    const c1 = padded.charCodeAt(i + 1);
    const c2 = padded.charCodeAt(i + 2);
    const c3 = padded.charCodeAt(i + 3);

    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) return undefined;
    const v0 = BASE64_LOOKUP[c0]!;
    const v1 = BASE64_LOOKUP[c1]!;
    const v2 = padded[i + 2] === '=' ? 0 : BASE64_LOOKUP[c2]!;
    const v3 = padded[i + 3] === '=' ? 0 : BASE64_LOOKUP[c3]!;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return undefined;
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out.push(((triple >> 16) & 0xff).toString(16).padStart(2, '0'));
    if (padded[i + 2] !== '=') {
      out.push(((triple >> 8) & 0xff).toString(16).padStart(2, '0'));
    }
    if (padded[i + 3] !== '=') {
      out.push((triple & 0xff).toString(16).padStart(2, '0'));
    }
  }

  const hex = out.join('');
  if (expectedBytes !== undefined && hex.length !== expectedBytes * 2) {
    return undefined;
  }
  return hex;
}

interface CycloneDxHash {
  alg: 'SHA-512' | 'SHA-256' | 'SHA-1';
  content: string;
}

function parseHashes(node: PackageNode): CycloneDxHash[] {
  const hashes: CycloneDxHash[] = [];

  if (node.integritySha512) {
    const raw = node.integritySha512.trim();
    if (raw.startsWith('sha512-')) {
      const hex = base64ToHex(raw.slice('sha512-'.length), 64);
      if (hex) {
        hashes.push({ alg: 'SHA-512', content: hex });
      }
    } else if (/^[a-fA-F0-9]{128}$/.test(raw)) {
      hashes.push({ alg: 'SHA-512', content: raw.toLowerCase() });
    }
  }

  if (node.checksumOther) {
    const raw = node.checksumOther.trim();
    if (raw.startsWith('sha256-')) {
      const hex = base64ToHex(raw.slice('sha256-'.length), 32);
      if (hex) {
        hashes.push({ alg: 'SHA-256', content: hex });
      }
    } else if (/^sha256:[a-fA-F0-9]{64}$/i.test(raw)) {
      hashes.push({ alg: 'SHA-256', content: raw.slice('sha256:'.length).toLowerCase() });
    } else if (/^[a-fA-F0-9]{64}$/.test(raw)) {
      hashes.push({ alg: 'SHA-256', content: raw.toLowerCase() });
    } else if (raw.startsWith('sha1-')) {
      const hex = base64ToHex(raw.slice('sha1-'.length), 20);
      if (hex) {
        hashes.push({ alg: 'SHA-1', content: hex });
      }
    } else if (/^sha1:[a-fA-F0-9]{40}$/i.test(raw)) {
      hashes.push({ alg: 'SHA-1', content: raw.slice('sha1:'.length).toLowerCase() });
    } else if (/^[a-fA-F0-9]{40}$/.test(raw)) {
      hashes.push({ alg: 'SHA-1', content: raw.toLowerCase() });
    }
  }

  return hashes;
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

    if (node.license?.trim()) {
      component['licenses'] = [{ expression: node.license.trim() }];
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

    const properties: Array<{ name: string; value: string }> = [
      { name: 'bsi:component:executable', value: 'no' },
      { name: 'bsi:component:archive', value: node.isLocal ? 'no' : 'yes' },
      { name: 'bsi:component:structured', value: 'yes' },
    ];
    if (node.filename?.trim()) {
      properties.push({ name: 'bsi:component:filename', value: node.filename.trim() });
    }
    component['properties'] = properties;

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
  options?: CycloneDxExportOptions
): Record<string, unknown> {
  const serialNumber = options?.serialNumber?.trim() || generateUrnUuid();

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
          ref: finding.packagePurl,
        },
      ],
    };

    if (finding.aliases.length > 0) {
      entry['references'] = finding.aliases.map((alias) => ({
        id: alias,
        source: {
          name: finding.sourceAttribution,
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
