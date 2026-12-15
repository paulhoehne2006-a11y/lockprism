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
import { useT } from '../i18n';
import { Badge, severityToBadgeTone } from './Badge';
import { getHighestSeverity, SEVERITY_RANK } from './uiHelpers';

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

function formatChecksumLabel(checksumOther: string | undefined, otherLabel: string, missingLabel: string): string {
  if (!checksumOther) return missingLabel;
  const trimmed = checksumOther.trim();
  if (trimmed.startsWith('sha256:') || trimmed.startsWith('sha256-')) {
    return 'SHA-256';
  }
  if (trimmed.startsWith('sha1:') || trimmed.startsWith('sha1-')) {
    return 'SHA-1';
  }
  if (/^[a-fA-F0-9]{64}$/.test(trimmed)) return 'SHA-256';
  if (/^[a-fA-F0-9]{40}$/.test(trimmed)) return 'SHA-1';
  return trimmed.split(':')[0]?.toUpperCase() || otherLabel;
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
  const { t } = useT();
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
      if (hasValidSha512(r.node)) sha512++;
      else if (r.node.checksumOther?.trim()) otherHash++;
      else missingHash++;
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
    if (rowEl) rowEl.scrollIntoView({ block: 'nearest' });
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

        const nextIdx =
          e.key === 'ArrowDown'
            ? currentIdx < 0
              ? 0
              : Math.min(filteredAndSorted.length - 1, currentIdx + 1)
            : currentIdx < 0
              ? filteredAndSorted.length - 1
              : Math.max(0, currentIdx - 1);

        const nextRow = filteredAndSorted[nextIdx];
        if (nextRow) onSelectNode(nextRow.node.id);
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
      tabIndex={-1}
      onKeyDown={handleExplorerKeyDown}
      aria-label={t.table.containerAria}
      className="flex h-full min-h-0 w-full flex-col overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#0e1015] text-[#f3f4f6] focus:outline-none"
    >
      {/* Distribution Strip */}
      <section
        aria-label={t.table.summaryAria}
        className="grid shrink-0 grid-cols-1 border-b border-white/[0.08] bg-[#0e1015] lg:grid-cols-12 lg:divide-x lg:divide-white/[0.08]"
      >
        {/* Depth Histogram */}
        <div className="px-4 py-3 lg:col-span-6">
          <div className="mb-2 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-medium text-[#d1d5db]">
                {t.table.depthTitle}
              </span>
              <span className="text-[11px] text-[#717887] tabular">
                {t.table.maxDepth(metrics.maxDepth)}
              </span>
              {distribution.unreachable > 0 && (
                <span className="text-[11px] text-[#717887] tabular">
                  · {distribution.unreachable} {t.common.unlinked}
                </span>
              )}
            </div>
            {depthFilter ? (
              <button
                type="button"
                onClick={() => setDepthFilter(null)}
                className="inline-flex items-center gap-1 rounded-[4px] text-[11px] font-medium text-[#62d4c5] transition hover:text-[#f3f4f6]"
              >
                <span>{t.table.filteringDepth(depthFilter)}</span>
                <X className="h-3 w-3" />
              </button>
            ) : (
              <span className="hidden text-[11px] text-[#717887] sm:inline">
                {t.table.clickBarHint}
              </span>
            )}
          </div>

          <svg
            viewBox="0 0 400 74"
            role="img"
            aria-label={t.table.histogramAria}
            className="h-[74px] w-full select-none"
          >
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
                  aria-label={t.table.histogramBarAria(
                    bucket.label,
                    bucket.count,
                    pct,
                  )}
                  onClick={() => toggleDepthBucket(bucket.key)}
                  onKeyDown={(ev) => {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                      ev.preventDefault();
                      toggleDepthBucket(bucket.key);
                    }
                  }}
                  className="cursor-pointer"
                >
                  <rect
                    x={x}
                    y={0}
                    width={slotWidth}
                    height={74}
                    rx={4}
                    fill={
                      isActive ? 'rgba(38, 181, 164, 0.08)' : 'transparent'
                    }
                  />
                  <rect
                    x={x + 4}
                    y={16}
                    width={slotWidth - 8}
                    height={barMaxH}
                    rx={2}
                    fill="rgba(255,255,255,0.03)"
                  />
                  <rect
                    x={x + 4}
                    y={y}
                    width={slotWidth - 8}
                    height={barH}
                    rx={2}
                    fill={
                      isActive
                        ? '#26b5a4'
                        : bucket.count > 0
                          ? 'rgba(243,244,246,0.22)'
                          : 'rgba(255,255,255,0.06)'
                    }
                  />
                  <text
                    x={x + 4}
                    y={11}
                    fill={isActive ? '#62d4c5' : '#9ca3af'}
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
                    fill="#717887"
                    fontSize="9"
                    fontFamily="var(--font-mono)"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {pct}%
                  </text>
                  <text
                    x={x + slotWidth / 2}
                    y={68}
                    textAnchor="middle"
                    fill={isActive ? '#62d4c5' : '#9ca3af'}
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

        {/* Integrity Overview */}
        <div className="border-t border-white/[0.08] px-4 py-3 lg:col-span-6 lg:border-t-0">
          <div className="mb-2 flex items-center justify-between gap-2 text-xs">
            <span className="font-medium text-[#d1d5db]">
              {t.table.overviewTitle}
            </span>
            <span className="text-[11px] text-[#717887] tabular">
              {t.table.totalPackages(distribution.total)}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => toggleFacet('direct')}
              className={`group flex flex-col gap-1.5 rounded-[6px] border px-3 py-2 text-left transition ${
                filter === 'direct'
                  ? 'border-[#26b5a4]/45 bg-[#26b5a4]/[0.06]'
                  : 'border-white/[0.08] bg-[#13161d] hover:border-white/[0.15]'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af] group-hover:text-[#f3f4f6]">
                  {t.table.directTransitive}
                </span>
                <span className="font-mono text-[#f3f4f6] tabular">
                  {distribution.direct}
                  <span className="text-[#717887]">
                    /{distribution.transitive}
                  </span>
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className="h-full bg-[#26b5a4] transition-all duration-300"
                  style={{ width: `${distribution.directPct}%` }}
                />
              </div>
            </button>

            <button
              type="button"
              onClick={() => toggleFacet('missing-sha512')}
              className={`group flex flex-col gap-1.5 rounded-[6px] border px-3 py-2 text-left transition ${
                filter === 'missing-sha512'
                  ? 'border-[#26b5a4]/45 bg-[#26b5a4]/[0.06]'
                  : 'border-white/[0.08] bg-[#13161d] hover:border-white/[0.15]'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af] group-hover:text-[#f3f4f6]">
                  {t.table.sha512Integrity}
                </span>
                <span className="font-mono text-[#f3f4f6] tabular">
                  {distribution.sha512Pct}%
                  {distribution.nonSha512 > 0 && (
                    <span className="ml-1 font-sans text-[10px] text-[#e8be6b]">
                      ({t.table.gapCount(distribution.nonSha512)})
                    </span>
                  )}
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                {distribution.total > 0 && (
                  <>
                    <div
                      className="h-full bg-[#26b5a4] transition-all duration-300"
                      style={{
                        width: `${(distribution.sha512 / distribution.total) * 100}%`,
                      }}
                    />
                    <div
                      className="h-full bg-[#d99b26] transition-all duration-300"
                      style={{
                        width: `${(distribution.otherHash / distribution.total) * 100}%`,
                      }}
                    />
                    <div
                      className="h-full bg-[#dc4c64]/75 transition-all duration-300"
                      style={{
                        width: `${(distribution.missingHash / distribution.total) * 100}%`,
                      }}
                    />
                  </>
                )}
              </div>
            </button>

            <div className="flex flex-col gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-3 py-2">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="text-[#9ca3af]">{t.table.spdxLicense}</span>
                <span className="font-mono text-[#f3f4f6] tabular">
                  {distribution.licensePct}%
                  <span className="ml-1 text-[10px] text-[#717887]">
                    ({distribution.licensed}/{distribution.total})
                  </span>
                </span>
              </div>
              <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className="h-full bg-[#f3f4f6]/45 transition-all duration-300"
                  style={{ width: `${distribution.licensePct}%` }}
                />
              </div>
            </div>

            <div className="grid grid-cols-2 divide-x divide-white/[0.08] overflow-hidden rounded-[6px] border border-white/[0.08] bg-[#13161d]">
              <button
                type="button"
                onClick={() => toggleFacet('vulnerable')}
                className={`flex items-center justify-between px-3 py-2 text-[11px] transition ${
                  filter === 'vulnerable'
                    ? 'bg-[#dc4c64]/10 text-[#f18f9f]'
                    : 'text-[#9ca3af] hover:bg-[#191d26] hover:text-[#f3f4f6]'
                }`}
              >
                <span>{t.table.vulnerableLabel}</span>
                <span
                  className={`font-mono font-semibold tabular ${
                    distribution.vulnerable > 0
                      ? 'text-[#f18f9f]'
                      : 'text-[#717887]'
                  }`}
                >
                  {distribution.vulnerable}
                </span>
              </button>
              <button
                type="button"
                onClick={() => toggleFacet('duplicates')}
                className={`flex items-center justify-between px-3 py-2 text-[11px] transition ${
                  filter === 'duplicates'
                    ? 'bg-[#d99b26]/10 text-[#e8be6b]'
                    : 'text-[#9ca3af] hover:bg-[#191d26] hover:text-[#f3f4f6]'
                }`}
              >
                <span>{t.table.duplicatesLabel}</span>
                <span
                  className={`font-mono font-semibold tabular ${
                    distribution.duplicates > 0
                      ? 'text-[#e8be6b]'
                      : 'text-[#717887]'
                  }`}
                >
                  {distribution.duplicates}
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Filter Bar */}
      <div className="flex shrink-0 flex-col gap-2 border-b border-white/[0.08] bg-[#0e1015] px-4 py-2.5 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5">
          <FilterButton
            active={filter === 'all'}
            onClick={() => setFilter('all')}
            label={t.common.all}
            count={filterCounts.all}
          />
          <FilterButton
            active={filter === 'direct'}
            onClick={() => toggleFacet('direct')}
            label={t.common.direct}
            count={filterCounts.direct}
          />
          <FilterButton
            active={filter === 'vulnerable'}
            onClick={() => toggleFacet('vulnerable')}
            label={t.table.vulnerableLabel}
            count={filterCounts.vulnerable}
          />
          <FilterButton
            active={filter === 'missing-sha512'}
            onClick={() => toggleFacet('missing-sha512')}
            label={t.table.filterMissingSha}
            count={filterCounts['missing-sha512']}
          />
          <FilterButton
            active={filter === 'duplicates'}
            onClick={() => toggleFacet('duplicates')}
            label={t.table.duplicatesLabel}
            count={filterCounts.duplicates}
          />

          {depthFilter && (
            <button
              type="button"
              onClick={() => setDepthFilter(null)}
              className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-[#26b5a4]/35 bg-[#26b5a4]/10 px-2 text-xs text-[#62d4c5] transition hover:bg-[#26b5a4]/18"
            >
              <span>{t.table.depthChip(depthFilter)}</span>
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-3">
          <span className="hidden items-center gap-1.5 text-[11px] text-[#717887] xl:inline-flex">
            <kbd className="rounded-[4px] border border-white/[0.1] bg-[#13161d] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
              ↑↓
            </kbd>
            <span>{t.table.keyNavigate}</span>
            <span>·</span>
            <kbd className="rounded-[4px] border border-white/[0.1] bg-[#13161d] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
              Enter
            </kbd>
            <span>{t.table.keyInspect}</span>
          </span>

          <div className="relative w-full min-w-[200px] lg:w-64">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#717887]" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.table.searchPlaceholder}
              aria-label={t.table.searchAria}
              data-focus-ring="inset"
              className="h-7 w-full rounded-[6px] border border-white/[0.08] bg-[#090a0d] pl-8 pr-7 font-mono text-xs text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] focus:border-[#26b5a4]"
            />
            {search.length > 0 && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label={t.table.searchClearAria}
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded-[4px] text-[#717887] hover:text-[#f3f4f6]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="min-h-0 flex-1 overflow-auto bg-[#090a0d]">
        <table className="w-full min-w-[820px] border-collapse text-left text-xs">
          <thead className="sticky top-0 z-10 border-b border-white/[0.08] bg-[#0e1015] text-[11px] font-medium text-[#9ca3af]">
            <tr>
              <SortableHeader
                label={t.table.colPackage}
                sortKey="name"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label={t.table.colDepth}
                sortKey="depth"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label={t.table.colDependents}
                sortKey="transitiveDependents"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label={t.table.colDirectParents}
                sortKey="directDependents"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label={t.table.colVulnerabilities}
                sortKey="vulnCount"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <SortableHeader
                label={t.table.colIntegrity}
                sortKey="sha512"
                activeKey={sortKey}
                direction={sortDir}
                onSort={toggleSort}
              />
              <th className="px-3 py-2 font-medium">{t.table.colLicense}</th>
              <th className="px-3 py-2 text-right font-medium">
                {t.table.colGraph}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {filteredAndSorted.length === 0 ? (
              <tr>
                <td
                  colSpan={8}
                  className="px-4 py-12 text-center text-xs text-[#9ca3af]"
                >
                  {t.table.emptyFiltered}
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
                        ? 'bg-[#26b5a4]/[0.07] shadow-[inset_2px_0_0_0_#26b5a4]'
                        : 'hover:bg-[#13161d]'
                    }`}
                  >
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono font-medium text-[#f3f4f6]">
                          {row.node.name}
                        </span>
                        <span className="font-mono text-[11px] text-[#9ca3af] tabular">
                          {row.node.version}
                        </span>
                        {row.node.isDirect && (
                          <Badge tone="accent">{t.common.direct}</Badge>
                        )}
                        {row.node.isDev && (
                          <Badge tone="neutral">{t.common.dev}</Badge>
                        )}
                        {row.isDuplicate && (
                          <Badge tone="warning">{t.common.dup}</Badge>
                        )}
                        {row.node.isLocal && (
                          <Badge tone="neutral">{t.common.local}</Badge>
                        )}
                      </div>
                      <div className="mt-0.5 max-w-[340px] truncate font-mono text-[10px] text-[#717887]">
                        {row.node.id}
                      </div>
                    </td>

                    <td className="px-3 py-2 font-mono text-[11px] text-[#9ca3af] tabular">
                      {row.node.depth > 0 ? (
                        <span
                          className={
                            row.node.depth === 1
                              ? 'text-[#62d4c5]'
                              : 'text-[#d1d5db]'
                          }
                        >
                          D{row.node.depth}
                        </span>
                      ) : (
                        <span className="text-[#717887]">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <span className="w-7 font-mono text-[11px] font-medium text-[#f3f4f6] tabular">
                          {row.transitiveDependents}
                        </span>
                        <div className="h-1 w-14 overflow-hidden rounded-full bg-white/[0.06]">
                          <div
                            className="h-full bg-[#f3f4f6]/40"
                            style={{ width: `${blastPct}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    <td className="px-3 py-2 font-mono text-[11px] text-[#9ca3af] tabular">
                      {row.directDependents}
                    </td>

                    <td className="px-3 py-2">
                      {row.findings.length > 0 && highest ? (
                        <Badge tone={severityToBadgeTone(highest)} mono>
                          <ShieldAlert className="h-3 w-3 shrink-0" />
                          <span>
                            {t.severityShort[highest]} · {row.findings.length}
                          </span>
                        </Badge>
                      ) : (
                        <span className="font-mono text-[11px] text-[#717887] tabular">
                          0
                        </span>
                      )}
                    </td>

                    <td className="px-3 py-2">
                      {shaOk ? (
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-[#d1d5db]">
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                          <span className="font-mono">SHA-512</span>
                        </span>
                      ) : row.node.checksumOther?.trim() ? (
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-[#e8be6b]">
                          <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
                          <span className="font-mono">
                            {formatChecksumLabel(
                              row.node.checksumOther,
                              t.common.other,
                              t.common.missing,
                            )}
                          </span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-[11px] text-[#f18f9f]">
                          <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
                          <span>{t.common.missing}</span>
                        </span>
                      )}
                    </td>

                    <td className="max-w-[160px] truncate px-3 py-2 font-mono text-[11px] text-[#9ca3af]">
                      {row.node.license?.trim() ? (
                        <span className="text-[#d1d5db]">
                          {row.node.license}
                        </span>
                      ) : (
                        <span className="text-[#717887]">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onFocusNodeInGraph(row.node.id);
                        }}
                        title={t.table.focusInGraphTitle(row.node.name)}
                        className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2 text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6]"
                      >
                        <span>{t.table.graphButton}</span>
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
      aria-pressed={active}
      className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition ${
        active
          ? 'border-white/[0.18] bg-[#191d26] text-[#f3f4f6]'
          : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
      }`}
    >
      <span>{label}</span>
      <span className="font-mono text-[10px] text-[#717887] tabular">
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
        className="inline-flex items-center gap-1 rounded-[4px] text-left transition hover:text-[#f3f4f6]"
      >
        <span>{label}</span>
        {isActive ? (
          direction === 'asc' ? (
            <ArrowUp className="h-3 w-3 text-[#26b5a4]" />
          ) : (
            <ArrowDown className="h-3 w-3 text-[#26b5a4]" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 text-[#525866]" />
        )}
      </button>
    </th>
  );
}
