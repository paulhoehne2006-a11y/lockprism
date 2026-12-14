import type {
  OsvScanProgress,
  OsvScanResult,
  PackageNode,
  SeverityLevel,
  VulnerabilityFinding,
} from '../types';
import { calculateCvss31BaseScore } from './cvss31';

export interface OsvScanOptions {
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  onProgress?: (progress: OsvScanProgress) => void;
  batchSize?: number;
  maxConcurrency?: number;
}

interface OsvQueryBatchResponse {
  results?: Array<{
    vulns?: Array<{ id?: string; modified?: string }>;
    next_page_token?: string;
  }>;
}

interface OsvSeverityEntry {
  type?: string;
  score?: string;
}

interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

interface OsvAffectedEntry {
  package?: {
    ecosystem?: string;
    name?: string;
    purl?: string;
  };
  ranges?: Array<{
    type?: string;
    events?: OsvRangeEvent[];
  }>;
  database_specific?: Record<string, unknown>;
  ecosystem_specific?: Record<string, unknown>;
}

interface OsvReferenceEntry {
  type?: string;
  url?: string;
}

interface OsvVulnerabilityRecord {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  published?: string;
  modified?: string;
  severity?: OsvSeverityEntry[];
  affected?: OsvAffectedEntry[];
  references?: OsvReferenceEntry[];
  database_specific?: Record<string, unknown>;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  NONE: 1,
  UNKNOWN: 0,
};

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function createAbortError(): Error {
  const err = new Error('OSV vulnerability scan was aborted.');
  err.name = 'AbortError';
  return err;
}

function assertNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

function idPriority(id: string): number {
  if (id.startsWith('CVE-')) return 0;
  if (id.startsWith('GHSA-')) return 1;
  if (id.startsWith('RUSTSEC-')) return 2;
  if (id.startsWith('PYSEC-')) return 3;
  return 4;
}

function pickCanonicalId(ids: Iterable<string>): string {
  const sorted = Array.from(new Set(ids)).sort((a, b) => {
    const prioDiff = idPriority(a) - idPriority(b);
    if (prioDiff !== 0) return prioDiff;
    return compareStrings(a, b);
  });
  return sorted[0] ?? '';
}

function attributionForId(id: string): string {
  if (id.startsWith('GHSA-')) return 'GitHub Security Advisory (GHSA)';
  if (id.startsWith('RUSTSEC-')) return 'RustSec Advisory Database';
  if (id.startsWith('CVE-')) return 'NVD / CVE';
  if (id.startsWith('PYSEC-')) return 'Python Packaging Advisory (PYSEC)';
  return 'OSV.dev';
}

function mapAdvisorySeverityLabel(raw: unknown): SeverityLevel {
  if (typeof raw !== 'string') return 'UNKNOWN';
  const upper = raw.trim().toUpperCase();
  switch (upper) {
    case 'CRITICAL':
      return 'CRITICAL';
    case 'HIGH':
      return 'HIGH';
    case 'MODERATE':
    case 'MEDIUM':
      return 'MEDIUM';
    case 'LOW':
      return 'LOW';
    case 'NONE':
      return 'NONE';
    default:
      return 'UNKNOWN';
  }
}

function stripPurlVersion(purl: string): string {
  const queryIdx = purl.indexOf('?');
  const base = queryIdx >= 0 ? purl.slice(0, queryIdx) : purl;
  const slashIdx = base.lastIndexOf('/');
  const atIdx = base.lastIndexOf('@');
  if (atIdx > slashIdx) {
    return base.slice(0, atIdx);
  }
  return base;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function matchesEcosystem(osvEco: string | undefined, nodeEco: PackageNode['ecosystem']): boolean {
  if (!osvEco) return true;
  const lower = osvEco.trim().toLowerCase();
  if (nodeEco === 'npm') {
    return lower === 'npm';
  }
  if (nodeEco === 'Cargo') {
    return lower === 'crates.io' || lower === 'cargo';
  }
  return false;
}

function matchesAffectedPackage(entry: OsvAffectedEntry, node: PackageNode): boolean {
  const pkg = entry.package;
  if (!pkg) return false;

  if (!matchesEcosystem(pkg.ecosystem, node.ecosystem)) {
    return false;
  }

  const hasName = typeof pkg.name === 'string' && pkg.name.length > 0;
  const hasPurl = typeof pkg.purl === 'string' && pkg.purl.length > 0;

  if (!hasName && !hasPurl) {
    return false;
  }

  if (hasName && pkg.name !== node.name) {
    return false;
  }

  if (hasPurl) {
    const entryBasePurl = stripPurlVersion(pkg.purl!);
    const nodeBasePurl = stripPurlVersion(node.id);
    if (
      entryBasePurl !== nodeBasePurl &&
      safeDecode(entryBasePurl) !== safeDecode(nodeBasePurl)
    ) {
      return false;
    }
  }

  return true;
}

function extractFixedVersions(records: OsvVulnerabilityRecord[], node: PackageNode): string[] {
  const fixedSet = new Set<string>();

  for (const record of records) {
    for (const affected of record.affected ?? []) {
      if (!matchesAffectedPackage(affected, node)) {
        continue;
      }
      for (const range of affected.ranges ?? []) {
        for (const event of range.events ?? []) {
          if (typeof event.fixed === 'string') {
            const trimmed = event.fixed.trim();
            if (trimmed.length > 0) {
              fixedSet.add(trimmed);
            }
          }
        }
      }
    }
  }

  return Array.from(fixedSet).sort(compareStrings);
}

function extractSourceUrl(records: OsvVulnerabilityRecord[], canonicalId: string): string {
  const allRefs: OsvReferenceEntry[] = [];
  for (const rec of records) {
    for (const ref of rec.references ?? []) {
      if (typeof ref.url === 'string' && /^https?:\/\//i.test(ref.url)) {
        allRefs.push(ref);
      }
    }
  }

  const advisoryRef = allRefs.find((r) => r.type?.toUpperCase() === 'ADVISORY');
  if (advisoryRef?.url) return advisoryRef.url;

  const webRef = allRefs.find((r) => r.type?.toUpperCase() === 'WEB');
  if (webRef?.url) return webRef.url;

  if (allRefs[0]?.url) return allRefs[0].url;

  return `https://osv.dev/vulnerability/${encodeURIComponent(canonicalId)}`;
}

function extractSummary(records: OsvVulnerabilityRecord[], canonicalId: string, node: PackageNode): string {
  for (const rec of records) {
    if (typeof rec.summary === 'string' && rec.summary.trim().length > 0) {
      return rec.summary.trim();
    }
  }
  for (const rec of records) {
    if (typeof rec.details === 'string' && rec.details.trim().length > 0) {
      const cleaned = rec.details.trim().replace(/\s+/g, ' ');
      return cleaned.length > 240 ? `${cleaned.slice(0, 237)}...` : cleaned;
    }
  }
  return `Vulnerability ${canonicalId} affecting ${node.name}@${node.version}`;
}

class UnionFind {
  private readonly parent: number[];

  constructor(size: number) {
    this.parent = Array.from({ length: size }, (_, i) => i);
  }

  find(x: number): number {
    let root = x;
    while (this.parent[root] !== root) {
      root = this.parent[root]!;
    }
    let curr = x;
    while (curr !== root) {
      const next = this.parent[curr]!;
      this.parent[curr] = root;
      curr = next;
    }
    return root;
  }

  union(a: number, b: number): void {
    const rootA = this.find(a);
    const rootB = this.find(b);
    if (rootA !== rootB) {
      this.parent[rootB] = rootA;
    }
  }
}

function buildFindingFromCluster(
  cluster: OsvVulnerabilityRecord[],
  node: PackageNode
): VulnerabilityFinding {
  const allIds = new Set<string>();
  for (const rec of cluster) {
    allIds.add(rec.id);
    for (const alias of rec.aliases ?? []) {
      if (typeof alias === 'string' && alias.trim().length > 0) {
        allIds.add(alias.trim());
      }
    }
  }

  const canonicalId = pickCanonicalId(allIds);
  const aliases = Array.from(allIds)
    .filter((id) => id !== canonicalId)
    .sort(compareStrings);

  // Order cluster deterministically so canonical record's metadata is checked first
  const orderedCluster = [...cluster].sort((a, b) => {
    if (a.id === canonicalId) return -1;
    if (b.id === canonicalId) return 1;
    const prioDiff = idPriority(a.id) - idPriority(b.id);
    if (prioDiff !== 0) return prioDiff;
    return compareStrings(a.id, b.id);
  });

  // Evaluate CVSS v3.1 across merged records
  let bestCvssVector: string | undefined;
  let bestCvssScore: number | undefined;
  let bestCvssSeverity: SeverityLevel | undefined;

  for (const rec of orderedCluster) {
    for (const sev of rec.severity ?? []) {
      if (sev.type === 'CVSS_V3' && typeof sev.score === 'string') {
        const evaluated = calculateCvss31BaseScore(sev.score);
        if (evaluated) {
          if (bestCvssScore === undefined || evaluated.baseScore > bestCvssScore) {
            bestCvssScore = evaluated.baseScore;
            bestCvssVector = evaluated.vector;
            bestCvssSeverity = evaluated.severity;
          }
        }
      }
    }
  }

  let finalSeverity: SeverityLevel;
  if (bestCvssScore !== undefined && bestCvssSeverity !== undefined) {
    finalSeverity = bestCvssSeverity;
  } else {
    let fallbackSeverity: SeverityLevel = 'UNKNOWN';
    for (const rec of orderedCluster) {
      const dbSeverity = mapAdvisorySeverityLabel(rec.database_specific?.['severity']);
      if (SEVERITY_RANK[dbSeverity] > SEVERITY_RANK[fallbackSeverity]) {
        fallbackSeverity = dbSeverity;
      }
      for (const affected of rec.affected ?? []) {
        if (!matchesAffectedPackage(affected, node)) continue;
        const affDbSev = mapAdvisorySeverityLabel(affected.database_specific?.['severity']);
        if (SEVERITY_RANK[affDbSev] > SEVERITY_RANK[fallbackSeverity]) {
          fallbackSeverity = affDbSev;
        }
        const affEcoSev = mapAdvisorySeverityLabel(affected.ecosystem_specific?.['severity']);
        if (SEVERITY_RANK[affEcoSev] > SEVERITY_RANK[fallbackSeverity]) {
          fallbackSeverity = affEcoSev;
        }
      }
    }
    finalSeverity = fallbackSeverity;
  }

  const primaryFetchedId = orderedCluster[0]?.id ?? canonicalId;
  const sourceAttribution = attributionForId(
    orderedCluster.some((r) => r.id === canonicalId) ? canonicalId : primaryFetchedId
  );

  const publishedDates = orderedCluster
    .map((r) => r.published)
    .filter((d): d is string => typeof d === 'string' && d.length > 0)
    .sort(compareStrings);

  const modifiedDates = orderedCluster
    .map((r) => r.modified)
    .filter((d): d is string => typeof d === 'string' && d.length > 0)
    .sort(compareStrings);

  const finding: VulnerabilityFinding = {
    canonicalId,
    aliases,
    packagePurl: node.id,
    summary: extractSummary(orderedCluster, canonicalId, node),
    severity: finalSeverity,
    fixedVersions: extractFixedVersions(orderedCluster, node),
    sourceAttribution,
    sourceUrl: extractSourceUrl(orderedCluster, canonicalId),
  };

  if (bestCvssVector !== undefined && bestCvssScore !== undefined) {
    finding.cvss31Vector = bestCvssVector;
    finding.cvss31Score = bestCvssScore;
  }
  if (publishedDates[0] !== undefined) {
    finding.published = publishedDates[0];
  }
  if (modifiedDates.length > 0) {
    finding.modified = modifiedDates[modifiedDates.length - 1];
  }

  return finding;
}

/**
 * Queries OSV.dev using two-phase lookup (chunked `/v1/querybatch` <= 1000 PURLs,
 * followed by concurrency-capped `/v1/vulns/{id}` <= 6), deduplicates alias clusters
 * per affected package via Union-Find, scores CVSS v3.1 deterministically, and extracts
 * package-specific fixed versions.
 */
export async function scanOsvVulnerabilities(
  nodes: PackageNode[],
  options?: OsvScanOptions
): Promise<OsvScanResult> {
  assertNotAborted(options?.signal);

  const uniqueNodeMap = new Map<string, PackageNode>();
  for (const node of nodes) {
    if (!uniqueNodeMap.has(node.id)) {
      uniqueNodeMap.set(node.id, node);
    }
  }
  const uniqueNodes = Array.from(uniqueNodeMap.values());

  if (uniqueNodes.length === 0) {
    options?.onProgress?.({ phase: 'done', completed: 0, total: 0 });
    return {
      findings: [],
      queriedPurls: 0,
      rawRecordCount: 0,
      deduplicatedCount: 0,
      warnings: [],
    };
  }

  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('No fetch implementation available for OSV.dev scan.');
  }

  const batchSize = clampInt(options?.batchSize ?? 1000, 1, 1000);
  const maxConcurrency = clampInt(options?.maxConcurrency ?? 6, 1, 6);
  const warnings: string[] = [];

  // Phase 1: Chunked POST /v1/querybatch
  const chunks: PackageNode[][] = [];
  for (let i = 0; i < uniqueNodes.length; i += batchSize) {
    chunks.push(uniqueNodes.slice(i, i + batchSize));
  }

  options?.onProgress?.({ phase: 'querybatch', completed: 0, total: chunks.length });

  const vulnIdsByNode = new Map<string, string[]>();
  const uniqueVulnIds = new Set<string>();
  let rawRecordCount = 0;

  for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx++) {
    assertNotAborted(options?.signal);
    const chunk = chunks[chunkIdx]!;

    const response = await fetchFn('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: chunk.map((node) => ({ package: { purl: node.id } })),
      }),
      signal: options?.signal,
    });

    if (!response.ok) {
      throw new Error(
        `OSV querybatch request failed with HTTP ${response.status} ${response.statusText}`
      );
    }

    const data = (await response.json()) as OsvQueryBatchResponse | null | undefined;
    const results = Array.isArray(data?.results) ? data.results : [];

    for (let i = 0; i < chunk.length; i++) {
      const node = chunk[i]!;
      const resultEntry = results[i];
      if (resultEntry?.next_page_token) {
        warnings.push(
          `OSV querybatch returned paginated results for ${node.id}; only the first page was retrieved.`
        );
      }
      const rawVulns = Array.isArray(resultEntry?.vulns) ? resultEntry.vulns : [];
      const seenForNode = new Set<string>();
      const nodeVulnIds: string[] = [];

      for (const v of rawVulns) {
        if (typeof v?.id === 'string' && v.id.trim().length > 0) {
          const cleanId = v.id.trim();
          if (!seenForNode.has(cleanId)) {
            seenForNode.add(cleanId);
            nodeVulnIds.push(cleanId);
            uniqueVulnIds.add(cleanId);
            rawRecordCount++;
          }
        }
      }

      if (nodeVulnIds.length > 0) {
        vulnIdsByNode.set(node.id, nodeVulnIds);
      }
    }

    options?.onProgress?.({ phase: 'querybatch', completed: chunkIdx + 1, total: chunks.length });
  }

  // Phase 2: Concurrency-capped GET /v1/vulns/{id}
  const vulnIdsToFetch = Array.from(uniqueVulnIds).sort(compareStrings);
  const fetchedVulns = new Map<string, OsvVulnerabilityRecord>();

  options?.onProgress?.({ phase: 'vulns', completed: 0, total: vulnIdsToFetch.length });

  if (vulnIdsToFetch.length > 0) {
    let nextIndex = 0;
    let completedCount = 0;
    const workerCount = Math.min(maxConcurrency, vulnIdsToFetch.length);

    const runWorker = async (): Promise<void> => {
      while (true) {
        assertNotAborted(options?.signal);
        const idx = nextIndex++;
        if (idx >= vulnIdsToFetch.length) {
          return;
        }
        const vulnId = vulnIdsToFetch[idx]!;
        const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`;

        const res = await fetchFn(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: options?.signal,
        });

        if (res.ok) {
          const record = (await res.json()) as OsvVulnerabilityRecord;
          fetchedVulns.set(vulnId, {
            ...record,
            id: typeof record?.id === 'string' && record.id.length > 0 ? record.id : vulnId,
          });
        } else if (res.status === 404) {
          warnings.push(`OSV vulnerability record ${vulnId} returned HTTP 404 and was skipped.`);
        } else {
          throw new Error(
            `OSV vulnerability detail request for ${vulnId} failed with HTTP ${res.status} ${res.statusText}`
          );
        }

        completedCount++;
        options?.onProgress?.({
          phase: 'vulns',
          completed: completedCount,
          total: vulnIdsToFetch.length,
        });
      }
    };

    await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  }

  // Phase 3: Union-Find alias deduplication per affected package
  const findings: VulnerabilityFinding[] = [];

  for (const node of uniqueNodes) {
    const rawIds = vulnIdsByNode.get(node.id);
    if (!rawIds || rawIds.length === 0) {
      continue;
    }

    const records: OsvVulnerabilityRecord[] = [];
    for (const id of rawIds) {
      const rec = fetchedVulns.get(id);
      if (rec) {
        records.push(rec);
      }
    }

    if (records.length === 0) {
      continue;
    }

    const uf = new UnionFind(records.length);
    const identToIndex = new Map<string, number>();

    for (let i = 0; i < records.length; i++) {
      const rec = records[i]!;
      const idents = [rec.id, ...(rec.aliases ?? [])];
      for (const rawIdent of idents) {
        if (typeof rawIdent !== 'string') continue;
        const ident = rawIdent.trim();
        if (ident.length === 0) continue;

        const existingIdx = identToIndex.get(ident);
        if (existingIdx !== undefined) {
          uf.union(i, existingIdx);
        } else {
          identToIndex.set(ident, i);
        }
      }
    }

    const clusters = new Map<number, OsvVulnerabilityRecord[]>();
    for (let i = 0; i < records.length; i++) {
      const root = uf.find(i);
      let list = clusters.get(root);
      if (!list) {
        list = [];
        clusters.set(root, list);
      }
      list.push(records[i]!);
    }

    for (const cluster of clusters.values()) {
      findings.push(buildFindingFromCluster(cluster, node));
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;

    const scoreA = a.cvss31Score ?? -1;
    const scoreB = b.cvss31Score ?? -1;
    if (scoreB !== scoreA) return scoreB - scoreA;

    const purlCmp = compareStrings(a.packagePurl, b.packagePurl);
    if (purlCmp !== 0) return purlCmp;

    return compareStrings(a.canonicalId, b.canonicalId);
  });

  options?.onProgress?.({
    phase: 'done',
    completed: vulnIdsToFetch.length,
    total: vulnIdsToFetch.length,
  });

  return {
    findings,
    queriedPurls: uniqueNodes.length,
    rawRecordCount,
    deduplicatedCount: findings.length,
    warnings,
  };
}
