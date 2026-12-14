import type {
  OsvScanProgress,
  OsvScanResult,
  PackageNode,
  SeverityLevel,
  VulnerabilityFinding,
} from '../types';
import { compareSemver } from '../graph/semver';
import { calculateCvss31BaseScore } from './cvss31';

export interface OsvScanOptions {
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  onProgress?: (progress: OsvScanProgress) => void;
  batchSize?: number;
  maxConcurrency?: number;
  /** Max retries for HTTP 429/5xx/network errors (default 3). */
  maxRetries?: number;
  /** Base for exponential backoff when no Retry-After header is sent (default 500 ms). */
  retryBaseDelayMs?: number;
  /** Upper bound for any single retry wait, including Retry-After (default 30 000 ms). */
  maxRetryDelayMs?: number;
  /** Max `next_page_token` pages followed per package (default 10). */
  maxPages?: number;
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

export function attributionForId(id: string): string {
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
        // GIT ranges carry commit SHAs, not installable versions.
        if (!range.type || !FIXED_RANGE_TYPES.has(range.type.toUpperCase())) {
          continue;
        }
        for (const event of range.events ?? []) {
          if (typeof event.fixed === 'string') {
            const trimmed = event.fixed.trim();
            if (trimmed.length === 0) continue;
            // A fix at or below the installed version is not an upgrade target.
            const vsInstalled = compareSemver(trimmed, node.version);
            if (vsInstalled !== null && vsInstalled <= 0) continue;
            fixedSet.add(trimmed);
          }
        }
      }
    }
  }

  return Array.from(fixedSet).sort((a, b) => compareSemver(a, b) ?? compareStrings(a, b));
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

const RETRYABLE_STATUS = new Set([429, 500, 502, 503, 504]);
const FIXED_RANGE_TYPES = new Set(['SEMVER', 'ECOSYSTEM']);

function isAbortLike(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

function parseRetryAfterMs(header: string | null): number | undefined {
  if (!header) return undefined;
  const secs = Number(header);
  if (Number.isFinite(secs) && secs >= 0) return secs * 1000;
  const date = Date.parse(header);
  if (!Number.isNaN(date)) return Math.max(0, date - Date.now());
  return undefined;
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(createAbortError());
      return;
    }
    if (ms <= 0) {
      resolve();
      return;
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(createAbortError());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

interface RetryContext {
  fetchFn: typeof fetch;
  signal?: AbortSignal;
  maxRetries: number;
  retryBaseDelayMs: number;
  maxRetryDelayMs: number;
}

/** fetch with bounded retry on HTTP 429/5xx and network errors; honours Retry-After and AbortSignal. */
async function fetchWithRetry(url: string, init: RequestInit, ctx: RetryContext): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    assertNotAborted(ctx.signal);
    let res: Response | undefined;
    let networkError: unknown;
    try {
      res = await ctx.fetchFn(url, { ...init, signal: ctx.signal });
    } catch (err) {
      if (ctx.signal?.aborted || isAbortLike(err)) throw createAbortError();
      networkError = err;
    }
    if (res && !RETRYABLE_STATUS.has(res.status)) return res;
    if (attempt >= ctx.maxRetries) {
      if (res) return res;
      throw networkError instanceof Error ? networkError : new Error(String(networkError));
    }
    const retryAfter = res ? parseRetryAfterMs(res.headers.get('retry-after')) : undefined;
    const delay = Math.min(retryAfter ?? ctx.retryBaseDelayMs * 2 ** attempt, ctx.maxRetryDelayMs);
    await abortableSleep(delay, ctx.signal);
  }
}

/** Reason a package must not be sent to OSV (local / non-registry sources), or undefined if queryable. */
function osvSkipReason(node: PackageNode): string | undefined {
  if (node.isLocal === true) return 'local workspace/path package';
  const url = node.resolvedUrl?.trim();
  if (node.ecosystem === 'npm' && url && /^(git\+|git:|ssh:|github:)/i.test(url)) {
    return 'git dependency';
  }
  if (node.ecosystem === 'Cargo' && url && !/crates\.io/i.test(url)) {
    return 'non-crates.io source';
  }
  return undefined;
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
  const allUniqueNodes = Array.from(uniqueNodeMap.values());
  const warnings: string[] = [];

  // Never send local workspace packages or git/non-registry sources to OSV: they leak private
  // names and would be matched against unrelated registry packages.
  const skippedByReason = new Map<string, number>();
  const uniqueNodes: PackageNode[] = [];
  for (const node of allUniqueNodes) {
    const reason = osvSkipReason(node);
    if (reason) {
      skippedByReason.set(reason, (skippedByReason.get(reason) ?? 0) + 1);
    } else {
      uniqueNodes.push(node);
    }
  }
  for (const [reason, count] of skippedByReason) {
    warnings.push(`${count} ${reason}(s) were not sent to OSV.dev and were not checked for vulnerabilities.`);
  }

  if (uniqueNodes.length === 0) {
    options?.onProgress?.({ phase: 'done', completed: 0, total: 0 });
    return {
      findings: [],
      queriedPurls: 0,
      rawRecordCount: 0,
      deduplicatedCount: 0,
      warnings,
    };
  }

  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('No fetch implementation available for OSV.dev scan.');
  }

  const batchSize = clampInt(options?.batchSize ?? 1000, 1, 1000);
  const maxConcurrency = clampInt(options?.maxConcurrency ?? 6, 1, 6);
  const maxPages = clampInt(options?.maxPages ?? 10, 1, 100);
  const retryCtx: RetryContext = {
    fetchFn,
    signal: options?.signal,
    maxRetries: clampInt(options?.maxRetries ?? 3, 0, 10),
    retryBaseDelayMs: clampInt(options?.retryBaseDelayMs ?? 500, 0, 60_000),
    maxRetryDelayMs: clampInt(options?.maxRetryDelayMs ?? 30_000, 0, 120_000),
  };

  // Phase 1: Chunked POST /v1/querybatch (<= 1000 PURLs per request) + next_page_token follow-up
  const chunks: PackageNode[][] = [];
  for (let i = 0; i < uniqueNodes.length; i += batchSize) {
    chunks.push(uniqueNodes.slice(i, i + batchSize));
  }

  options?.onProgress?.({ phase: 'querybatch', completed: 0, total: chunks.length });

  const vulnIdsByNode = new Map<string, string[]>();
  const seenIdsByNode = new Map<string, Set<string>>();
  const uniqueVulnIds = new Set<string>();
  let rawRecordCount = 0;

  interface PendingPage {
    node: PackageNode;
    pageToken?: string;
  }

  const queryBatch = async (batch: PendingPage[]): Promise<PendingPage[]> => {
    assertNotAborted(options?.signal);
    const response = await fetchWithRetry(
      'https://api.osv.dev/v1/querybatch',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: batch.map((q) => ({
            package: { purl: q.node.id },
            ...(q.pageToken ? { page_token: q.pageToken } : {}),
          })),
        }),
      },
      retryCtx,
    );

    if (!response.ok) {
      throw new Error(
        `OSV querybatch request failed with HTTP ${response.status} ${response.statusText}`
      );
    }

    const data = (await response.json()) as OsvQueryBatchResponse | null | undefined;
    const results = Array.isArray(data?.results) ? data.results : undefined;
    if (!results || results.length < batch.length) {
      warnings.push(
        `OSV querybatch returned ${results ? results.length : 'no'} result(s) for ${batch.length} queried package(s); packages without a result were NOT checked for vulnerabilities.`
      );
    }

    const next: PendingPage[] = [];
    for (let i = 0; i < batch.length; i++) {
      const node = batch[i]!.node;
      const resultEntry = results?.[i];
      const rawVulns = Array.isArray(resultEntry?.vulns) ? resultEntry.vulns : [];
      let seenForNode = seenIdsByNode.get(node.id);
      if (!seenForNode) {
        seenForNode = new Set<string>();
        seenIdsByNode.set(node.id, seenForNode);
      }
      for (const v of rawVulns) {
        if (typeof v?.id === 'string' && v.id.trim().length > 0) {
          const cleanId = v.id.trim();
          if (!seenForNode.has(cleanId)) {
            seenForNode.add(cleanId);
            let list = vulnIdsByNode.get(node.id);
            if (!list) {
              list = [];
              vulnIdsByNode.set(node.id, list);
            }
            list.push(cleanId);
            uniqueVulnIds.add(cleanId);
            rawRecordCount++;
          }
        }
      }
      if (typeof resultEntry?.next_page_token === 'string' && resultEntry.next_page_token) {
        next.push({ node, pageToken: resultEntry.next_page_token });
      }
    }
    return next;
  };

  let pending: PendingPage[] = [];
  for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx++) {
    const chunk = chunks[chunkIdx]!;
    pending.push(...(await queryBatch(chunk.map((node) => ({ node })))));
    options?.onProgress?.({ phase: 'querybatch', completed: chunkIdx + 1, total: chunks.length });
  }

  for (let page = 1; pending.length > 0 && page < maxPages; page++) {
    const nextPending: PendingPage[] = [];
    for (let i = 0; i < pending.length; i += batchSize) {
      nextPending.push(...(await queryBatch(pending.slice(i, i + batchSize))));
    }
    pending = nextPending;
  }
  if (pending.length > 0) {
    warnings.push(
      `OSV querybatch pagination was capped at ${maxPages} page(s); results for ${pending.length} package(s) (e.g. ${pending[0]!.node.id}) are incomplete.`
    );
  }

  // Phase 2: Concurrency-capped GET /v1/vulns/{id} with retry; first hard failure aborts the other workers
  const vulnIdsToFetch = Array.from(uniqueVulnIds).sort(compareStrings);
  const fetchedVulns = new Map<string, OsvVulnerabilityRecord>();

  options?.onProgress?.({ phase: 'vulns', completed: 0, total: vulnIdsToFetch.length });

  if (vulnIdsToFetch.length > 0) {
    let nextIndex = 0;
    let completedCount = 0;
    const workerCount = Math.min(maxConcurrency, vulnIdsToFetch.length);

    const workersAbort = new AbortController();
    const onOuterAbort = (): void => workersAbort.abort();
    options?.signal?.addEventListener('abort', onOuterAbort, { once: true });
    const workerCtx: RetryContext = { ...retryCtx, signal: workersAbort.signal };
    let firstError: unknown;

    const runWorker = async (): Promise<void> => {
      try {
        while (true) {
          assertNotAborted(workersAbort.signal);
          const idx = nextIndex++;
          if (idx >= vulnIdsToFetch.length) {
            return;
          }
          const vulnId = vulnIdsToFetch[idx]!;
          const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`;

          const res = await fetchWithRetry(
            url,
            { method: 'GET', headers: { Accept: 'application/json' } },
            workerCtx,
          );

          if (res.ok) {
            const record = (await res.json()) as OsvVulnerabilityRecord | null;
            if (record && typeof record === 'object' && typeof record.id === 'string' && record.id.length > 0) {
              fetchedVulns.set(vulnId, record);
            } else {
              warnings.push(
                `OSV vulnerability record ${vulnId} returned an empty or invalid body and was skipped.`
              );
            }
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
      } catch (err) {
        if (firstError === undefined && !workersAbort.signal.aborted) {
          firstError = err;
        }
        workersAbort.abort();
      }
    };

    try {
      await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
    } finally {
      options?.signal?.removeEventListener('abort', onOuterAbort);
    }
    if (options?.signal?.aborted) {
      throw createAbortError();
    }
    if (firstError !== undefined) {
      throw firstError instanceof Error ? firstError : new Error(String(firstError));
    }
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
