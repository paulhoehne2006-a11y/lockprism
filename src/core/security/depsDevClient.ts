import type {
  DependencyGraph,
  DepsDevEnrichmentResult,
  Ecosystem,
  PackageNode,
} from '../types';

export interface DepsDevEnrichProgress {
  completed: number;
  total: number;
}

export interface DepsDevEnrichOptions {
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  maxConcurrency?: number;
  onProgress?: (progress: DepsDevEnrichProgress) => void;
}

interface DepsDevLink {
  label?: unknown;
  url?: unknown;
}

interface DepsDevVersionResponse {
  licenses?: unknown;
  links?: unknown;
}

interface TargetPackage {
  node: PackageNode;
  needsLicense: boolean;
  needsRepoUrl: boolean;
}

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function createAbortError(): Error {
  const err = new Error('deps.dev enrichment was aborted.');
  err.name = 'AbortError';
  return err;
}

function assertNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === 'AbortError' || err.message === 'deps.dev enrichment was aborted.')
  );
}

function mapEcosystemToDepsDevSystem(ecosystem: Ecosystem): 'npm' | 'cargo' | null {
  if (ecosystem === 'npm') return 'npm';
  if (ecosystem === 'Cargo') return 'cargo';
  return null;
}

function extractSpdxLicense(rawLicenses: unknown): string | undefined {
  if (!Array.isArray(rawLicenses)) return undefined;

  const valid: string[] = [];
  const seen = new Set<string>();

  for (const item of rawLicenses) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.toLowerCase() === 'non-standard') continue;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      valid.push(trimmed);
    }
  }

  if (valid.length === 0) return undefined;
  if (valid.length === 1) return valid[0];
  // Comma list, NOT an SPDX operator: deps.dev lists identifiers without saying whether they are
  // alternatives (OR) or cumulative (AND). The CycloneDX exporter emits them as separate license entries.
  return valid.join(', ');
}

function extractRepositoryUrl(rawLinks: unknown): string | undefined {
  if (!Array.isArray(rawLinks)) return undefined;

  let homepageFallback: string | undefined;

  for (const entry of rawLinks) {
    if (!entry || typeof entry !== 'object') continue;
    const link = entry as DepsDevLink;
    if (typeof link.url !== 'string') continue;
    const url = link.url.trim();
    if (!/^https?:\/\//i.test(url)) continue;

    const label = typeof link.label === 'string' ? link.label.trim().toUpperCase() : '';
    if (label === 'SOURCE_REPO') {
      return url;
    }
    if (label === 'HOMEPAGE' && !homepageFallback) {
      homepageFallback = url;
    }
  }

  return homepageFallback;
}

/**
 * Queries `https://api.deps.dev/v3/` for missing SPDX licenses and source
 * repository URLs using strict concurrency capping (`<= 6`) and graceful
 * per-package error/404 handling. Never queries local workspace/path packages.
 */
export async function enrichWithDepsDev(
  nodes: PackageNode[],
  options?: DepsDevEnrichOptions,
): Promise<DepsDevEnrichmentResult> {
  assertNotAborted(options?.signal);

  const targetsById = new Map<string, TargetPackage>();
  for (const node of nodes) {
    if (node.isLocal === true) continue;
    if (!node.name.trim() || !node.version.trim()) continue;
    if (!mapEcosystemToDepsDevSystem(node.ecosystem)) continue;

    const needsLicense = !node.license?.trim();
    const needsRepoUrl = !node.repositoryUrl?.trim();
    if (!needsLicense && !needsRepoUrl) continue;

    const existing = targetsById.get(node.id);
    if (!existing) {
      targetsById.set(node.id, {
        node,
        needsLicense,
        needsRepoUrl,
      });
    } else {
      existing.needsLicense = existing.needsLicense || needsLicense;
      existing.needsRepoUrl = existing.needsRepoUrl || needsRepoUrl;
    }
  }

  const targets = Array.from(targetsById.values());
  const enrichedLicenses: Record<string, string> = {};
  const enrichedRepoUrls: Record<string, string> = {};
  const warnings: string[] = [];

  if (targets.length === 0) {
    options?.onProgress?.({ completed: 0, total: 0 });
    return {
      enrichedLicenses,
      enrichedRepoUrls,
      queriedCount: 0,
      enrichedCount: 0,
      warnings,
    };
  }

  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('No fetch implementation available for deps.dev enrichment.');
  }

  const maxConcurrency = clampInt(options?.maxConcurrency ?? 6, 1, 6);
  const workerCount = Math.min(maxConcurrency, targets.length);

  options?.onProgress?.({ completed: 0, total: targets.length });

  let nextIndex = 0;
  let completedCount = 0;
  let enrichedCount = 0;

  const runWorker = async (): Promise<void> => {
    while (true) {
      assertNotAborted(options?.signal);
      const idx = nextIndex++;
      if (idx >= targets.length) {
        return;
      }

      const target = targets[idx]!;
      const { node, needsLicense, needsRepoUrl } = target;
      const system = mapEcosystemToDepsDevSystem(node.ecosystem);
      if (!system) {
        completedCount++;
        options?.onProgress?.({ completed: completedCount, total: targets.length });
        continue;
      }

      const url = `https://api.deps.dev/v3/systems/${system}/packages/${encodeURIComponent(
        node.name,
      )}/versions/${encodeURIComponent(node.version)}`;

      try {
        const res = await fetchFn(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: options?.signal,
        });

        assertNotAborted(options?.signal);

        if (res.ok) {
          const payload = (await res.json()) as DepsDevVersionResponse | null | undefined;
          let gotSomething = false;

          if (needsLicense) {
            const spdx = extractSpdxLicense(payload?.licenses);
            if (spdx) {
              enrichedLicenses[node.id] = spdx;
              gotSomething = true;
            }
          }

          if (needsRepoUrl) {
            const repoUrl = extractRepositoryUrl(payload?.links);
            if (repoUrl) {
              enrichedRepoUrls[node.id] = repoUrl;
              gotSomething = true;
            }
          }

          if (gotSomething) {
            enrichedCount++;
          }
        } else if (res.status === 404) {
          warnings.push(
            `deps.dev returned HTTP 404 (package/version not indexed) for ${node.name}@${node.version}.`,
          );
        } else if (res.status === 429) {
          warnings.push(
            `deps.dev rate-limited (HTTP 429) while querying ${node.name}@${node.version}.`,
          );
        } else {
          warnings.push(
            `deps.dev returned HTTP ${res.status}${res.statusText ? ` ${res.statusText}` : ''} for ${node.name}@${node.version}.`,
          );
        }
      } catch (err) {
        if (options?.signal?.aborted || isAbortError(err)) {
          throw isAbortError(err) ? err : createAbortError();
        }
        const msg = err instanceof Error ? err.message : String(err);
        warnings.push(
          `deps.dev request failed for ${node.name}@${node.version}: ${msg}`,
        );
      }

      completedCount++;
      if (!options?.signal?.aborted) {
        options?.onProgress?.({ completed: completedCount, total: targets.length });
      }
    }
  };

  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));

  return {
    enrichedLicenses,
    enrichedRepoUrls,
    queriedCount: targets.length,
    enrichedCount,
    warnings,
  };
}

/**
 * Pure, non-mutating helper returning a new `DependencyGraph` with discovered
 * SPDX licenses and repository URLs applied without overwriting existing
 * lockfile license or repository URL values.
 */
export function applyDepsDevEnrichment(
  graph: DependencyGraph,
  enrichment: DepsDevEnrichmentResult,
): DependencyGraph {
  const nextNodes = graph.nodes.map((node) => {
    const hasExistingLicense = Boolean(node.license?.trim());
    const hasExistingRepo = Boolean(node.repositoryUrl?.trim());

    const discoveredLicense = !hasExistingLicense
      ? enrichment.enrichedLicenses[node.id]?.trim()
      : undefined;
    const discoveredRepo = !hasExistingRepo
      ? enrichment.enrichedRepoUrls[node.id]?.trim()
      : undefined;

    if (!discoveredLicense && !discoveredRepo) {
      return { ...node };
    }

    return {
      ...node,
      ...(discoveredLicense ? { license: discoveredLicense } : {}),
      ...(discoveredRepo ? { repositoryUrl: discoveredRepo } : {}),
    };
  });

  return {
    ...graph,
    nodes: nextNodes,
    edges: graph.edges.map((edge) => ({ ...edge })),
    parseWarnings: [...graph.parseWarnings],
    cyclesDetected: graph.cyclesDetected.map((cycle) => [...cycle]),
  };
}
