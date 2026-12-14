import { parseLockfile } from '../parsers/detectAndParse';
import type {
  DependencyGraph,
  LockfileDiffResult,
  LockfileDiffSummary,
  PackageNode,
  PackageVersionChange,
  VersionChangeDirection,
} from '../types';
import { enrichGraphWithMetrics } from './graphMetrics';

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

const SEMVER_RE =
  /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseSemver(raw: string): ParsedSemver | null {
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;

  const major = Number.parseInt(match[1] ?? '0', 10);
  const minor = Number.parseInt(match[2] ?? '0', 10);
  const patch = Number.parseInt(match[3] ?? '0', 10);

  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }

  const preRaw = match[4];
  const prerelease = preRaw ? preRaw.split('.') : [];
  return { major, minor, patch, prerelease };
}

function comparePrereleaseIdentifiers(a: string, b: string): number {
  const aIsNum = /^\d+$/.test(a);
  const bIsNum = /^\d+$/.test(b);

  if (aIsNum && bIsNum) {
    const numA = Number.parseInt(a, 10);
    const numB = Number.parseInt(b, 10);
    return numA - numB;
  }
  // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric
  if (aIsNum && !bIsNum) return -1;
  if (!aIsNum && bIsNum) return 1;
  return compareStrings(a, b);
}

/**
 * Compares two version strings using SemVer 2.0.0 precedence.
 * Returns `null` when either version cannot be parsed as SemVer.
 */
function compareSemver(a: string, b: string): number | null {
  const parsedA = parseSemver(a);
  const parsedB = parseSemver(b);
  if (!parsedA || !parsedB) return null;

  if (parsedA.major !== parsedB.major) return parsedA.major - parsedB.major;
  if (parsedA.minor !== parsedB.minor) return parsedA.minor - parsedB.minor;
  if (parsedA.patch !== parsedB.patch) return parsedA.patch - parsedB.patch;

  const preA = parsedA.prerelease;
  const preB = parsedB.prerelease;

  if (preA.length === 0 && preB.length === 0) return 0;
  // Normal version has higher precedence than a pre-release version
  if (preA.length === 0) return 1;
  if (preB.length === 0) return -1;

  const minLen = Math.min(preA.length, preB.length);
  for (let i = 0; i < minLen; i++) {
    const cmp = comparePrereleaseIdentifiers(preA[i]!, preB[i]!);
    if (cmp !== 0) return cmp;
  }
  return preA.length - preB.length;
}

function classifyVersionDirection(
  fromVersion: string,
  toVersion: string,
): VersionChangeDirection {
  const cmp = compareSemver(fromVersion, toVersion);
  if (cmp === null || cmp === 0) return 'changed';
  return cmp < 0 ? 'upgraded' : 'downgraded';
}

function sortNodesForPairing(nodes: PackageNode[]): PackageNode[] {
  return [...nodes].sort((a, b) => {
    const semCmp = compareSemver(a.version, b.version);
    if (semCmp !== null && semCmp !== 0) return semCmp;
    const verCmp = compareStrings(a.version, b.version);
    if (verCmp !== 0) return verCmp;
    return compareStrings(a.id, b.id);
  });
}

function needsDepthEnrichment(graph: DependencyGraph): boolean {
  if (graph.nodes.length === 0) return false;

  for (const node of graph.nodes) {
    if (
      typeof node.depth !== 'number' ||
      !Number.isFinite(node.depth) ||
      node.depth === 0
    ) {
      return true;
    }
    if (node.isDirect && node.depth !== 1) {
      return true;
    }
  }

  if (graph.edges.length > 0 && graph.nodes.every((n) => n.depth <= 0)) {
    return true;
  }

  const depthMap = new Map(graph.nodes.map((n) => [n.id, n.depth]));
  for (const edge of graph.edges) {
    const fromD = depthMap.get(edge.from) ?? -1;
    const toD = depthMap.get(edge.to) ?? -1;
    if (fromD > 0 && toD === -1) {
      return true;
    }
  }

  return false;
}

function ensureDepthsPopulated(graph: DependencyGraph): DependencyGraph {
  if (needsDepthEnrichment(graph)) {
    return enrichGraphWithMetrics(graph).graph;
  }
  return graph;
}

function deduplicateNodesById(nodes: PackageNode[]): PackageNode[] {
  const byId = new Map<string, PackageNode>();
  for (const node of nodes) {
    const existing = byId.get(node.id);
    if (!existing) {
      byId.set(node.id, node);
    } else if (node.isDirect && !existing.isDirect) {
      byId.set(node.id, { ...existing, isDirect: true });
    }
  }
  return Array.from(byId.values());
}

function computeMaxDepth(nodes: PackageNode[]): number {
  let max = 0;
  for (const node of nodes) {
    if (node.depth > max) {
      max = node.depth;
    }
  }
  return max;
}

function hasValidSha512(node: PackageNode): boolean {
  const val = node.integritySha512?.trim();
  if (!val) return false;
  if (val.startsWith('sha512-') && val.length > 'sha512-'.length) {
    return true;
  }
  return /^[a-fA-F0-9]{128}$/.test(val);
}

function computeCoveragePercent(covered: number, total: number): number {
  if (total === 0) return 0;
  return Math.round((covered / total) * 100);
}

function buildVersionMapByPackage(
  nodes: PackageNode[],
): Map<string, { name: string; versions: Set<string> }> {
  const map = new Map<string, { name: string; versions: Set<string> }>();
  for (const node of nodes) {
    const key = `${node.ecosystem}\0${node.name}`;
    let entry = map.get(key);
    if (!entry) {
      entry = { name: node.name, versions: new Set<string>() };
      map.set(key, entry);
    }
    entry.versions.add(node.version);
  }
  return map;
}

/**
 * Compares two `DependencyGraph` snapshots (`base` -> `head`) and produces
 * package-level additions, removals, version changes, depth deltas, duplicate
 * package transitions, and SHA-512 / SPDX license coverage deltas.
 */
export function diffLockfileGraphs(
  base: DependencyGraph,
  head: DependencyGraph,
): LockfileDiffResult {
  const enrichedBase = ensureDepthsPopulated(base);
  const enrichedHead = ensureDepthsPopulated(head);

  const baseNodes = deduplicateNodesById(enrichedBase.nodes);
  const headNodes = deduplicateNodesById(enrichedHead.nodes);

  const baseById = new Map(baseNodes.map((n) => [n.id, n]));
  const headById = new Map(headNodes.map((n) => [n.id, n]));

  const baseOnlyByPkg = new Map<string, PackageNode[]>();
  const headOnlyByPkg = new Map<string, PackageNode[]>();

  for (const node of baseNodes) {
    if (headById.has(node.id)) continue;
    const key = `${node.ecosystem}\0${node.name}`;
    const list = baseOnlyByPkg.get(key) ?? [];
    list.push(node);
    baseOnlyByPkg.set(key, list);
  }

  for (const node of headNodes) {
    if (baseById.has(node.id)) continue;
    const key = `${node.ecosystem}\0${node.name}`;
    const list = headOnlyByPkg.get(key) ?? [];
    list.push(node);
    headOnlyByPkg.set(key, list);
  }

  const allPkgKeys = new Set<string>([
    ...baseOnlyByPkg.keys(),
    ...headOnlyByPkg.keys(),
  ]);

  const changed: PackageVersionChange[] = [];
  const added: PackageNode[] = [];
  const removed: PackageNode[] = [];

  for (const key of Array.from(allPkgKeys).sort(compareStrings)) {
    const baseList = sortNodesForPairing(baseOnlyByPkg.get(key) ?? []);
    const headList = sortNodesForPairing(headOnlyByPkg.get(key) ?? []);

    const pairCount = Math.min(baseList.length, headList.length);
    for (let i = 0; i < pairCount; i++) {
      const fromNode = baseList[i]!;
      const toNode = headList[i]!;
      changed.push({
        name: toNode.name,
        ecosystem: toNode.ecosystem,
        fromVersion: fromNode.version,
        toVersion: toNode.version,
        fromPurl: fromNode.id,
        toPurl: toNode.id,
        direction: classifyVersionDirection(fromNode.version, toNode.version),
        fromDepth: fromNode.depth,
        toDepth: toNode.depth,
        depthDelta: toNode.depth - fromNode.depth,
        isDirect: toNode.isDirect,
        isDev: toNode.isDev,
      });
    }

    for (let i = pairCount; i < baseList.length; i++) {
      removed.push(baseList[i]!);
    }

    for (let i = pairCount; i < headList.length; i++) {
      added.push(headList[i]!);
    }
  }

  changed.sort((a, b) => {
    const ecoCmp = compareStrings(a.ecosystem, b.ecosystem);
    if (ecoCmp !== 0) return ecoCmp;
    const nameCmp = compareStrings(a.name, b.name);
    if (nameCmp !== 0) return nameCmp;
    return compareStrings(a.fromPurl, b.fromPurl);
  });

  added.sort((a, b) => compareStrings(a.id, b.id));
  removed.sort((a, b) => compareStrings(a.id, b.id));

  // Duplicate package transitions
  const baseVersionsByPkg = buildVersionMapByPackage(baseNodes);
  const headVersionsByPkg = buildVersionMapByPackage(headNodes);

  const newDupSet = new Set<string>();
  const resolvedDupSet = new Set<string>();

  const unionPkgKeys = new Set<string>([
    ...baseVersionsByPkg.keys(),
    ...headVersionsByPkg.keys(),
  ]);

  for (const key of unionPkgKeys) {
    const baseEntry = baseVersionsByPkg.get(key);
    const headEntry = headVersionsByPkg.get(key);
    const baseCount = baseEntry?.versions.size ?? 0;
    const headCount = headEntry?.versions.size ?? 0;
    const pkgName = headEntry?.name ?? baseEntry?.name ?? '';

    if (headCount >= 2 && baseCount < 2) {
      newDupSet.add(pkgName);
    } else if (baseCount >= 2 && headCount < 2) {
      resolvedDupSet.add(pkgName);
    }
  }

  const newDuplicatePackages = Array.from(newDupSet).sort(compareStrings);
  const resolvedDuplicatePackages = Array.from(resolvedDupSet).sort(compareStrings);

  // Depth and compliance coverage metrics
  const maxDepthBase = computeMaxDepth(baseNodes);
  const maxDepthHead = computeMaxDepth(headNodes);
  const maxDepthDelta = maxDepthHead - maxDepthBase;

  const sha512BaseCovered = baseNodes.filter(hasValidSha512).length;
  const sha512HeadCovered = headNodes.filter(hasValidSha512).length;
  const sha512CoverageBasePercent = computeCoveragePercent(
    sha512BaseCovered,
    baseNodes.length,
  );
  const sha512CoverageHeadPercent = computeCoveragePercent(
    sha512HeadCovered,
    headNodes.length,
  );
  const sha512CoverageDeltaPercent =
    sha512CoverageHeadPercent - sha512CoverageBasePercent;

  const licenseBaseCovered = baseNodes.filter((n) =>
    Boolean(n.license?.trim()),
  ).length;
  const licenseHeadCovered = headNodes.filter((n) =>
    Boolean(n.license?.trim()),
  ).length;
  const licenseCoverageBasePercent = computeCoveragePercent(
    licenseBaseCovered,
    baseNodes.length,
  );
  const licenseCoverageHeadPercent = computeCoveragePercent(
    licenseHeadCovered,
    headNodes.length,
  );
  const licenseCoverageDeltaPercent =
    licenseCoverageHeadPercent - licenseCoverageBasePercent;

  const upgradedCount = changed.filter((c) => c.direction === 'upgraded').length;
  const downgradedCount = changed.filter(
    (c) => c.direction === 'downgraded',
  ).length;

  const summary: LockfileDiffSummary = {
    baseTotal: baseNodes.length,
    headTotal: headNodes.length,
    addedCount: added.length,
    removedCount: removed.length,
    changedCount: changed.length,
    upgradedCount,
    downgradedCount,
    newDuplicatePackages,
    resolvedDuplicatePackages,
    maxDepthBase,
    maxDepthHead,
    maxDepthDelta,
    sha512CoverageBasePercent,
    sha512CoverageHeadPercent,
    sha512CoverageDeltaPercent,
    licenseCoverageBasePercent,
    licenseCoverageHeadPercent,
    licenseCoverageDeltaPercent,
  };

  return {
    baseName: enrichedBase.rootName || baseFilenameFallback(enrichedBase),
    headName: enrichedHead.rootName || baseFilenameFallback(enrichedHead),
    added,
    removed,
    changed,
    summary,
  };
}

function baseFilenameFallback(graph: DependencyGraph): string {
  return `${graph.format}@${graph.rootVersion || '0.0.0'}`;
}

/**
 * Parses two raw lockfile contents (`baseContent` and `headContent`), computes
 * BFS depths and metrics for both graphs, and returns their `LockfileDiffResult`.
 */
export function diffLockfileContents(
  baseContent: string,
  headContent: string,
  baseFilename?: string,
  headFilename?: string,
): LockfileDiffResult {
  const baseParsed = parseLockfile(baseContent, baseFilename);
  const headParsed = parseLockfile(headContent, headFilename);

  const { graph: baseEnriched } = enrichGraphWithMetrics(baseParsed);
  const { graph: headEnriched } = enrichGraphWithMetrics(headParsed);

  return diffLockfileGraphs(baseEnriched, headEnriched);
}
