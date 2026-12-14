import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from 'react';
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  Search,
  ShieldAlert,
  TriangleAlert,
  X,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  VulnerabilityFinding,
} from '../core/types';
import {
  getHighestSeverity,
  SEVERITY_META,
  SEVERITY_RANK,
} from './uiHelpers';

type TableFilter =
  | 'all'
  | 'direct'
  | 'vulnerable'
  | 'missing-sha512'
  | 'duplicates';
type DepthBucket = '1' | '2' | '3' | '4+';
type SortKey =
  | 'name'
  | 'depth'
  | 'transitiveDependents'
  | 'directDependents'
  | 'vulnCount'
  | 'sha512';
type SortDirection = 'asc' | 'desc';

export interface PackagesTableProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  findings: VulnerabilityFinding[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string) => void;
  onFocusNodeInGraph: (nodeId: string) => void;
}

interface TableRow {
  node: PackageNode;
  transitiveDependents: number;
  directDependents: number;
  findings: VulnerabilityFinding[];
  isDuplicate: boolean;
}

function matchesDepthBucket(depth: number, bucket: DepthBucket): boolean {
  if (bucket === '1') return depth === 1;
  if (bucket === '2') return depth === 2;
  if (bucket === '3') return depth === 3;
  return depth >= 4;
}

function formatChecksumLabel(checksumOther?: string): string {
  if (!checksumOther) return 'Missing';
  const trimmed = checksumOther.trim();
  if (trimmed.startsWith('sha256:') || trimmed.startsWith('sha256-')) {
    return 'SHA-256';
  }
  if (trimmed.startsWith('sha1:') || trimmed.startsWith('sha1-')) {
    return 'SHA-1';
  }
  if (/^[a-fA-F0-9]{64}$/.test(trimmed)) return 'SHA-256';
  if (/^[a-fA-F0-9]{40}$/.test(trimmed)) return 'SHA-1';
  return trimmed.split(':')[0]?.toUpperCase() || 'Other';
}

function hasValidSha512(node: PackageNode): boolean {
  const val = node.integritySha512?.trim();
  if (!val) return false;
  if (val.startsWith('sha512-') && val.length > 'sha512-'.length) {
    return true;
  }
  return /^[a-fA-F0-9]{128}$/.test(val);
}

export function PackagesTable({
  graph,
  metrics,
  findings,
  selectedNodeId,
  onSelectNode,
  onFocusNodeInGraph,
}: PackagesTableProps) {
  const [filter, setFilter] = useState<TableFilter>('all');
  const [depthFilter, setDepthFilter] = useState<DepthBucket | null>(null);
  const [search, setSearch] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('transitiveDependents');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');

  const explorerRef = useRef<HTMLDivElement>(null);
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  const rows: TableRow[] = useMemo(() => {
    const chokepointMap = new Map(
      metrics.chokepoints.map((c) => [c.packageId, c]),
    );
    const findingsMap = new Map<string, VulnerabilityFinding[]>();
    for (const f of findings) {
      const list = findingsMap.get(f.packagePurl);
      if (list) list.push(f);
      else findingsMap.set(f.packagePurl, [f]);
    }
    const duplicateIds = new Set<string>();
    for (const dup of metrics.duplicatePackages) {
      for (const id of dup.nodeIds) duplicateIds.add(id);
    }

    return graph.nodes.map((node) => {
      const cp = chokepointMap.get(node.id);
      return {
        node,
        transitiveDependents: cp?.transitiveDependents ?? 0,
        directDependents: cp?.directDependents ?? 0,
        findings: findingsMap.get(node.id) ?? [],
        isDuplicate: duplicateIds.has(node.id),
      };
    });
  }, [findings, graph.nodes, metrics.chokepoints, metrics.duplicatePackages]);

  const distribution = useMemo(() => {
    let d1 = 0;
    let d2 = 0;
    let d3 = 0;
    let d4Plus = 0;
    let unreachable = 0;
    let direct = 0;
    let sha512 = 0;
    let otherHash = 0;
    let missingHash = 0;
    let licensed = 0;
    let vulnerable = 0;
    let duplicates = 0;
    let maxBlast = 0;

    for (const r of rows) {
      const d = r.node.depth;
      if (d === 1) d1++;
      else if (d === 2) d2++;
      else if (d === 3) d3++;
      else if (d >= 4) d4Plus++;
      else unreachable++;

      if (r.node.isDirect) direct++;
      if (hasValidSha512(r.node)) {
        sha512++;
      } else if (r.node.checksumOther?.trim()) {
        otherHash++;
      } else {
        missingHash++;
      }
      if (r.node.license?.trim()) licensed++;
      if (r.findings.length > 0) vulnerable++;
      if (r.isDuplicate) duplicates++;
      if (r.transitiveDependents > maxBlast) maxBlast = r.transitiveDependents;
    }

    const total = rows.length;
    const buckets: Array<{ key: DepthBucket; label: string; count: number }> = [
      { key: '1', label: 'D1', count: d1 },
      { key: '2', label: 'D2', count: d2 },
      { key: '3', label: 'D3', count: d3 },
      { key: '4+', label: 'D4+', count: d4Plus },
    ];
    const maxBucketCount = Math.max(1, ...buckets.map((b) => b.count));

    return {
      total,
      buckets,
      maxBucketCount,
      unreachable,
      direct,
      transitive: Math.max(0, total - direct),
      sha512,
      otherHash,
      missingHash,
      nonSha512: total - sha512,
      licensed,
      vulnerable,
      duplicates,
      maxBlast: Math.max(1, maxBlast),
      sha512Pct: total > 0 ? Math.round((sha512 / total) * 100) : 0,
      licensePct: total > 0 ? Math.round((licensed / total) * 100) : 0,
      directPct: total > 0 ? Math.round((direct / total) * 100) : 0,
    };
  }, [rows]);

  const filterCounts = useMemo(
    () => ({
      all: rows.length,
      direct: distribution.direct,
      vulnerable: distribution.vulnerable,
      'missing-sha512': distribution.nonSha512,
      duplicates: distribution.duplicates,
    }),
    [distribution, rows.length],
  );

  const filteredAndSorted = useMemo(() => {
    const q = search.trim().toLowerCase();

    const filtered = rows.filter((r) => {
      if (filter === 'direct' && !r.node.isDirect) return false;
      if (filter === 'vulnerable' && r.findings.length === 0) return false;
      if (filter === 'missing-sha512' && hasValidSha512(r.node)) return false;
      if (filter === 'duplicates' && !r.isDuplicate) return false;

      if (depthFilter && !matchesDepthBucket(r.node.depth, depthFilter)) {
        return false;
      }

      if (q.length > 0) {
        const hay =
          `${r.node.name} ${r.node.version} ${r.node.id} ${r.node.license ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const mult = sortDir === 'asc' ? 1 : -1;
    return filtered.sort((a, b) => {
      let cmp = 0;
      switch (sortKey) {
        case 'name':
          cmp = a.node.name.localeCompare(b.node.name);
          break;
        case 'depth': {
          const da = a.node.depth < 0 ? Number.MAX_SAFE_INTEGER : a.node.depth;
          const db = b.node.depth < 0 ? Number.MAX_SAFE_INTEGER : b.node.depth;
          cmp = da - db;
          break;
        }
        case 'transitiveDependents':
          cmp = a.transitiveDependents - b.transitiveDependents;
          break;
        case 'directDependents':
          cmp = a.directDependents - b.directDependents;
          break;
        case 'vulnCount': {
          const sevA = getHighestSeverity(a.findings);
          const sevB = getHighestSeverity(b.findings);
          const rankDiff =
            (sevA ? SEVERITY_RANK[sevA] : -1) -
            (sevB ? SEVERITY_RANK[sevB] : -1);
          cmp =
            rankDiff !== 0 ? rankDiff : a.findings.length - b.findings.length;
          break;
        }
        case 'sha512':
          cmp =
            Number(hasValidSha512(a.node)) - Number(hasValidSha512(b.node));
          break;
      }
      if (cmp !== 0) return cmp * mult;
      return a.node.id.localeCompare(b.node.id);
    });
  }, [depthFilter, filter, rows, search, sortDir, sortKey]);

  const toggleSort = useCallback(
    (key: SortKey) => {
      if (sortKey === key) {
        setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
      } else {
        setSortKey(key);
        setSortDir(key === 'name' || key === 'depth' ? 'asc' : 'desc');
      }
    },
    [sortKey],
  );

  const toggleFacet = useCallback((next: TableFilter) => {
    setFilter((prev) => (prev === next && next !== 'all' ? 'all' : next));
  }, []);

  const toggleDepthBucket = useCallback((bucket: DepthBucket) => {
    setDepthFilter((prev) => (prev === bucket ? null : bucket));
  }, []);

  useEffect(() => {
    if (!selectedNodeId) return;
    const rowEl = rowRefs.current.get(selectedNodeId);
    if (rowEl) {
      rowEl.scrollIntoView({ block: 'nearest' });
    }
  }, [selectedNodeId]);

  const handleExplorerKeyDown = useCallback(
    (e: KeyboardEvent<HTMLDivElement>) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }

      if (filteredAndSorted.length === 0) return;

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const currentIdx = selectedNodeId
          ? filteredAndSorted.findIndex((r) => r.node.id === selectedNodeId)
          : -1;

        let nextIdx: number;
        if (e.key === 'ArrowDown') {
          nextIdx =
            currentIdx < 0
              ? 0
              : Math.min(filteredAndSorted.length - 1, currentIdx + 1);
        } else {
          nextIdx =
            currentIdx < 0
              ? filteredAndSorted.length - 1
              : Math.max(0, currentIdx - 1);
        }

        const nextRow = filteredAndSorted[nextIdx];
        if (nextRow) {
          onSelectNode(nextRow.node.id);
        }
      } else if (e.key === 'Enter') {
        if (target?.tagName === 'BUTTON' || target?.tagName === 'A') return;
        const activeRow =
          (selectedNodeId
            ? filteredAndSorted.find((r) => r.node.id === selectedNodeId)
            : undefined) ?? filteredAndSorted[0];
        if (activeRow) {
          e.preventDefault();
          onSelectNode(activeRow.node.id);
        }
      }
    },
    [filteredAndSorted, onSelectNode, selectedNodeId],
  );

  return (
    <div
      ref={explorerRef}
      tabIndex={0}
      onKeyDown={handleExplorerKeyDown}
      aria-label="Package explorer and chokepoints table"
      className="flex h-full min-h-0 w-full flex-col overflow-hidden bg-[#08090c] text-[#f4f5f7] focus:outline-none"
    >
      {/* Interactive SVG Distribution Strip */}
      <section
        aria-label="Supply chain depth and integrity distribution"
        className="grid shrink-0 grid-cols-1 border-b border-white/[0.08] bg-[#0d0f14] lg:grid-cols-12 lg:divide-x lg:divide-white/[0.08]"
      >
        {/* Left Half: Interactive SVG Depth Histogram */}
        <div className="px-3 py-2.5 sm:px-4 lg:col-span-6">
          <div className="mb-2 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[#6b7280]">
                Depth Distribution
              </span>
              <span className="font-mono text-[10px] tabular text-[#9ca3af]">
                max D{metrics.maxDepth}
              </span>
              {distribution.unreachable > 0 && (
                <span className="font-mono text-[10px] tabular text-[#6b7280]">
                  · {distribution.unreachable} unlinked
                </span>
              )}
            </div>
            {depthFilter ? (
              <button
                type="button"
                onClick={() => setDepthFilter(null)}
                className="inline-flex items-center gap-1 font-mono text-[10px] text-[#2dd4bf] transition hover:text-[#f4f5f7]"
              >
                <span>Filtering D{depthFilter}</span>
                <X className="h-3 w-3" />
              </button>
            ) : (
              <span className="hidden font-mono text-[10px] text-[#6b7280] sm:inline">
                Click bar to filter depth
              </span>
            )}
          </div>

          <svg
            viewBox="0 0 400 74"
            role="img"
            aria-label="Dependency depth histogram bars for D1, D2, D3, and D4+"
            className="h-[74px] w-full select-none"
          >
            {/* Baseline rule */}
            <line
              x1="0"
              y1="54"
              x2="400"
              y2="54"
              stroke="rgba(255,255,255,0.08)"
              strokeWidth="1"
            />
            {distribution.buckets.map((bucket, idx) => {
              const slotWidth = 94;
              const gap = 8;
              const x = idx * (slotWidth + gap);
              const barMaxH = 38;
              const barH =
                bucket.count === 0
                  ? 2
                  : Math.max(
                      4,
                      Math.round(
                        (bucket.count / distribution.maxBucketCount) * barMaxH,
                      ),
                    );
              const y = 54 - barH;
              const isActive = depthFilter === bucket.key;
              const pct =
                distribution.total > 0
                  ? Math.round((bucket.count / distribution.total) * 100)
                  : 0;

              return (
                <g
                  key={bucket.key}
                  role="button"
                  tabIndex={0}
                  aria-pressed={isActive}
                  aria-label={`Filter depth ${bucket.label}: ${bucket.count} packages (${pct}%)`}
                  onClick={() => toggleDepthBucket(bucket.key)}
                  onKeyDown={(ev) => {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                      ev.preventDefault();
                      toggleDepthBucket(bucket.key);
                    }
                  }}
                  className="cursor-pointer focus:outline-none"
                >
                  {/* Full clickable hit zone */}
                  <rect
                    x={x}
                    y={0}
                    width={slotWidth}
                    height={74}
                    rx={3}
                    fill={
                      isActive ? 'rgba(45, 212, 191, 0.06)' : 'transparent'
                    }
                  />
                  {/* Background track */}
                  <rect
                    x={x + 4}
                    y={16}
                    width={slotWidth - 8}
                    height={barMaxH}
                    rx={2}
                    fill="rgba(255,255,255,0.03)"
                  />
                  {/* Bar */}
                  <rect
                    x={x + 4}
                    y={y}
                    width={slotWidth - 8}
                    height={barH}
                    rx={2}
                    fill={
                      isActive
                        ? '#2dd4bf'
                        : bucket.count > 0
                          ? 'rgba(244,245,247,0.22)'
                          : 'rgba(255,255,255,0.06)'
                    }
                  />
                  {/* Top tabular count */}
                  <text
                    x={x + 4}
                    y={11}
                    fill={isActive ? '#2dd4bf' : '#9ca3af'}
                    fontSize="10"
                    fontFamily="var(--font-mono)"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {bucket.count}
                  </text>
                  <text
                    x={x + slotWidth - 4}
                    y={11}
                    textAnchor="end"
                    fill="#6b7280"
                    fontSize="9"
                    fontFamily="var(--font-mono)"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {pct}%
                  </text>
                  {/* Bottom axis label */}
                  <text
                    x={x + slotWidth / 2}
                    y={68}
                    textAnchor="middle"
                    fill={isActive ? '#2dd4bf' : '#9ca3af'}
                    fontSize="10"
                    fontWeight={isActive ? 600 : 500}
                    fontFamily="var(--font-mono)"
                  >
                    {bucket.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Right Half: Supply Chain Posture Bars */}
        <div className="border-t border-white/[0.08] px-3 py-2.5 sm:px-4 lg:col-span-6 lg:border-t-0">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-[#6b7280]">
              Supply Chain Posture
            </span>
            <span className="font-mono text-[10px] tabular text-[#9ca3af]">
              {distribution.total} total packages
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {/* Direct vs Transitive */}
            <button
              type="button"
              onClick={() => toggleFacet('direct')}
              className={`group flex flex-col gap-1 border px-2.5 py-1.5 text-left transition ${
                filter === 'direct'
                  ? 'border-[#2dd4bf]/50 bg-[#2dd4bf]/[0.06]'
                  : 'border-white/[0.06] bg-[#12151c] hover:border-white/[0.15]'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af] group-hover:text-[#f4f5f7]">
                  Direct / Transitive
                </span>
                <span className="font-mono tabular text-[#f4f5f7]">
                  {distribution.direct}
                  <span className="text-[#6b7280]">
                    /{distribution.transitive}
                  </span>
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden bg-white/[0.06]">
                <div
                  className="h-full bg-[#2dd4bf] transition-all duration-300"
                  style={{ width: `${distribution.directPct}%` }}
                />
              </div>
            </button>

            {/* SHA-512 Integrity */}
            <button
              type="button"
              onClick={() => toggleFacet('missing-sha512')}
              className={`group flex flex-col gap-1 border px-2.5 py-1.5 text-left transition ${
                filter === 'missing-sha512'
                  ? 'border-[#2dd4bf]/50 bg-[#2dd4bf]/[0.06]'
                  : 'border-white/[0.06] bg-[#12151c] hover:border-white/[0.15]'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af] group-hover:text-[#f4f5f7]">
                  SHA-512 Integrity
                </span>
                <span className="font-mono tabular text-[#f4f5f7]">
                  {distribution.sha512Pct}%
                  {distribution.nonSha512 > 0 && (
                    <span className="ml-1 text-[10px] text-[#eab308]">
                      ({distribution.nonSha512} gap)
                    </span>
                  )}
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden bg-white/[0.06]">
                {distribution.total > 0 && (
                  <>
                    <div
                      className="h-full bg-[#34d399] transition-all duration-300"
                      style={{
                        width: `${(distribution.sha512 / distribution.total) * 100}%`,
                      }}
                    />
                    <div
                      className="h-full bg-[#eab308] transition-all duration-300"
                      style={{
                        width: `${(distribution.otherHash / distribution.total) * 100}%`,
                      }}
                    />
                    <div
                      className="h-full bg-[#f43f5e]/60 transition-all duration-300"
                      style={{
                        width: `${(distribution.missingHash / distribution.total) * 100}%`,
                      }}
                    />
                  </>
                )}
              </div>
            </button>

            {/* SPDX License Coverage */}
            <div className="flex flex-col gap-1 border border-white/[0.06] bg-[#12151c] px-2.5 py-1.5">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af]">SPDX License</span>
                <span className="font-mono tabular text-[#f4f5f7]">
                  {distribution.licensePct}%
                  <span className="ml-1 text-[10px] text-[#6b7280]">
                    ({distribution.licensed}/{distribution.total})
                  </span>
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden bg-white/[0.06]">
                <div
                  className="h-full bg-[#38bdf8] transition-all duration-300"
                  style={{ width: `${distribution.licensePct}%` }}
                />
              </div>
            </div>

            {/* Vulns & Duplicates Quick Toggles */}
            <div className="grid grid-cols-2 divide-x divide-white/[0.06] border border-white/[0.06] bg-[#12151c]">
              <button
                type="button"
                onClick={() => toggleFacet('vulnerable')}
                className={`flex items-center justify-between px-2.5 py-1.5 text-[11px] transition ${
                  filter === 'vulnerable'
                    ? 'bg-[#f43f5e]/12 text-[#fda4af]'
                    : 'text-[#9ca3af] hover:bg-[#181c26] hover:text-[#f4f5f7]'
                }`}
              >
                <span>Vuln pkgs</span>
                <span
                  className={`font-mono font-semibold tabular ${
                    distribution.vulnerable > 0
                      ? 'text-[#f43f5e]'
                      : 'text-[#6b7280]'
                  }`}
                >
                  {distribution.vulnerable}
                </span>
              </button>
              <button
                type="button"
                onClick={() => toggleFacet('duplicates')}
                className={`flex items-center justify-between px-2.5 py-1.5 text-[11px] transition ${
                  filter === 'duplicates'
                    ? 'bg-[#eab308]/12 text-[#fde047]'
                    : 'text-[#9ca3af] hover:bg-[#181c26] hover:text-[#f4f5f7]'
                }`}
              >
                <span>Duplicates</span>
                <span
                  className={`font-mono font-semibold tabular ${
                    distribution.duplicates > 0
                      ? 'text-[#eab308]'
                      : 'text-[#6b7280]'
                  }`}
                >
                  {distribution.duplicates}
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Compact Sticky Filter Bar */}
      <div className="flex shrink-0 flex-col gap-2 border-b border-white/[0.08] bg-[#0d0f14]/95 px-3 py-2 sm:px-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5">
          <FilterButton
            active={filter === 'all'}
            onClick={() => setFilter('all')}
            label="All"
            count={filterCounts.all}
          />
          <FilterButton
            active={filter === 'direct'}
            onClick={() => toggleFacet('direct')}
            label="Direct"
            count={filterCounts.direct}
          />
          <FilterButton
            active={filter === 'vulnerable'}
            onClick={() => toggleFacet('vulnerable')}
            label="Vulnerable"
            count={filterCounts.vulnerable}
          />
          <FilterButton
            active={filter === 'missing-sha512'}
            onClick={() => toggleFacet('missing-sha512')}
            label="Missing SHA-512"
            count={filterCounts['missing-sha512']}
          />
          <FilterButton
            active={filter === 'duplicates'}
            onClick={() => toggleFacet('duplicates')}
            label="Duplicates"
            count={filterCounts.duplicates}
          />

          {depthFilter && (
            <button
              type="button"
              onClick={() => setDepthFilter(null)}
              className="inline-flex items-center gap-1 rounded border border-[#2dd4bf]/40 bg-[#2dd4bf]/10 px-2 py-0.5 font-mono text-[11px] text-[#2dd4bf] transition hover:bg-[#2dd4bf]/20"
            >
              <span>Depth: D{depthFilter}</span>
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-3">
          <span className="hidden items-center gap-1.5 font-mono text-[10px] text-[#6b7280] xl:inline-flex">
            <kbd className="rounded border border-white/[0.12] bg-[#12151c] px-1 py-0.5 text-[10px] text-[#9ca3af]">
              ↑↓
            </kbd>
            <span>navigate</span>
            <span>·</span>
            <kbd className="rounded border border-white/[0.12] bg-[#12151c] px-1 py-0.5 text-[10px] text-[#9ca3af]">
              Enter
            </kbd>
            <span>inspect</span>
          </span>

          <div className="relative w-full min-w-[200px] lg:w-64">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6b7280]" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search packages, PURL..."
              aria-label="Search packages table"
              className="w-full rounded-md border border-white/[0.08] bg-[#08090c] py-1.5 pl-8 pr-7 font-mono text-xs text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
            />
            {search.length > 0 && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label="Clear search"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#6b7280] hover:text-[#f4f5f7]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* High-Density Linear-Grade Table */}
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full min-w-[820px] border-collapse text-left text-xs">
          <thead className="sticky top-0 z-10 border-b border-white/[0.08] bg-[#0d0f14] text-[10px] font-medium uppercase tracking-[0.06em] text-[#6b7280]">
            <tr>
              <SortableHeader
                label="Package"
                sortKey="name"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label="Depth"
                sortKey="depth"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label="Blast Radius"
                sortKey="transitiveDependents"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label="Direct Parents"
                sortKey="directDependents"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label="Vulnerabilities"
                sortKey="vulnCount"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label="Integrity"
                sortKey="sha512"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <th className="px-3 py-2 font-medium">License</th>
              <th className="px-3 py-2 text-right font-medium">Graph</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {filteredAndSorted.length === 0 ? (
              <tr>
                <td
                  colSpan={8}
                  className="px-4 py-12 text-center text-xs text-[#9ca3af]"
                >
                  No packages match the selected filters.
                </td>
              </tr>
            ) : (
              filteredAndSorted.map((row) => {
                const highest = getHighestSeverity(row.findings);
                const isSelected = selectedNodeId === row.node.id;
                const blastPct = Math.round(
                  (row.transitiveDependents / distribution.maxBlast) * 100,
                );
                const shaOk = hasValidSha512(row.node);

                return (
                  <tr
                    key={row.node.id}
                    ref={(el) => {
                      if (el) rowRefs.current.set(row.node.id, el);
                      else rowRefs.current.delete(row.node.id);
                    }}
                    onClick={() => {
                      onSelectNode(row.node.id);
                      explorerRef.current?.focus({ preventScroll: true });
                    }}
                    aria-selected={isSelected}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-[#2dd4bf]/[0.07] shadow-[inset_2px_0_0_0_#2dd4bf]'
                        : 'hover:bg-[#12151c]'
                    }`}
                  >
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-[#f4f5f7]">
                          {row.node.name}
                        </span>
                        <span className="font-mono text-[11px] tabular text-[#9ca3af]">
                          {row.node.version}
                        </span>
                        {row.node.isDirect && (
                          <span className="rounded border border-[#2dd4bf]/25 bg-[#2dd4bf]/10 px-1 py-0.2 font-mono text-[9px] uppercase text-[#2dd4bf]">
                            direct
                          </span>
                        )}
                        {row.node.isDev && (
                          <span className="rounded border border-white/[0.08] bg-white/[0.04] px-1 py-0.2 font-mono text-[9px] uppercase text-[#9ca3af]">
                            dev
                          </span>
                        )}
                        {row.isDuplicate && (
                          <span className="rounded border border-[#eab308]/25 bg-[#eab308]/10 px-1 py-0.2 font-mono text-[9px] uppercase text-[#fde047]">
                            dup
                          </span>
                        )}
                        {row.node.isLocal && (
                          <span className="rounded border border-[#38bdf8]/25 bg-[#38bdf8]/10 px-1 py-0.2 font-mono text-[9px] uppercase text-[#7dd3fc]">
                            local
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 max-w-[340px] truncate font-mono text-[10px] text-[#6b7280]">
                        {row.node.id}
                      </div>
                    </td>

                    <td className="px-3 py-2 font-mono text-[11px] tabular text-[#9ca3af]">
                      {row.node.depth > 0 ? (
                        <span
                          className={
                            row.node.depth === 1
                              ? 'text-[#2dd4bf]'
                              : 'text-[#d1d5db]'
                          }
                        >
                          D{row.node.depth}
                        </span>
                      ) : (
                        <span className="text-[#6b7280]">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <span className="w-7 font-mono text-[11px] font-semibold tabular text-[#f4f5f7]">
                          {row.transitiveDependents}
                        </span>
                        <div className="h-1 w-14 overflow-hidden bg-white/[0.06]">
                          <div
                            className="h-full bg-[#f4f5f7]/45"
                            style={{ width: `${blastPct}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    <td className="px-3 py-2 font-mono text-[11px] tabular text-[#9ca3af]">
                      {row.directDependents}
                    </td>

                    <td className="px-3 py-2">
                      {row.findings.length > 0 && highest ? (
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular ${SEVERITY_META[highest].pillClass}`}
                        >
                          <ShieldAlert className="h-3 w-3 shrink-0" />
                          <span>
                            {SEVERITY_META[highest].shortLabel} ·{' '}
                            {row.findings.length}
                          </span>
                        </span>
                      ) : (
                        <span className="font-mono text-[11px] tabular text-[#6b7280]">
                          0
                        </span>
                      )}
                    </td>

                    <td className="px-3 py-2">
                      {shaOk ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#34d399]">
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                          <span>SHA-512</span>
                        </span>
                      ) : row.node.checksumOther?.trim() ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#eab308]">
                          <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
                          <span>
                            {formatChecksumLabel(row.node.checksumOther)}
                          </span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#fda4af]">
                          <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
                          <span>Missing</span>
                        </span>
                      )}
                    </td>

                    <td className="max-w-[160px] truncate px-3 py-2 font-mono text-[11px] text-[#9ca3af]">
                      {row.node.license?.trim() ? (
                        <span className="text-[#d1d5db]">
                          {row.node.license}
                        </span>
                      ) : (
                        <span className="text-[#6b7280]">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onFocusNodeInGraph(row.node.id);
                        }}
                        title={`Focus ${row.node.name} in Supply Chain Graph`}
                        className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#12151c] px-2 py-1 font-mono text-[10px] text-[#d1d5db] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
                      >
                        <span>Graph</span>
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function FilterButton({
  active,
  onClick,
  label,
  count,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
  count: number;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] font-medium transition ${
        active
          ? 'border-white/[0.22] bg-[#181c26] text-[#f4f5f7]'
          : 'border-white/[0.08] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
      }`}
    >
      {active && <span className="h-1.5 w-1.5 rounded-full bg-[#2dd4bf]" />}
      <span>{label}</span>
      <span className="font-mono text-[10px] tabular text-[#6b7280]">
        {count}
      </span>
    </button>
  );
}

function SortableHeader({
  label,
  sortKey,
  activeKey,
  direction,
  onSort,
}: {
  label: string;
  sortKey: SortKey;
  activeKey: SortKey;
  direction: SortDirection;
  onSort: (key: SortKey) => void;
}) {
  const isActive = activeKey === sortKey;

  return (
    <th className="px-3 py-2 font-medium">
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className="inline-flex items-center gap-1 text-left transition hover:text-[#f4f5f7]"
      >
        <span>{label}</span>
        {isActive ? (
          direction === 'asc' ? (
            <ArrowUp className="h-3 w-3 text-[#2dd4bf]" />
          ) : (
            <ArrowDown className="h-3 w-3 text-[#2dd4bf]" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 text-[#4b5563]" />
        )}
      </button>
    </th>
  );
}
