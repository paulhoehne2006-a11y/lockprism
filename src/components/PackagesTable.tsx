import { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  Search,
  ShieldAlert,
  TriangleAlert,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  VulnerabilityFinding,
} from '../core/types';
import { getHighestSeverity, getSeverityBadgeClasses } from './uiHelpers';

type TableFilter = 'all' | 'direct' | 'vulnerable' | 'missing-sha512' | 'duplicates';
type SortKey =
  | 'name'
  | 'depth'
  | 'transitiveDependents'
  | 'directDependents'
  | 'vulnCount'
  | 'sha512';
type SortDirection = 'asc' | 'desc';

interface PackagesTableProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  findings: VulnerabilityFinding[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string) => void;
}

interface TableRow {
  node: PackageNode;
  transitiveDependents: number;
  directDependents: number;
  findings: VulnerabilityFinding[];
  isDuplicate: boolean;
}

export function PackagesTable({
  graph,
  metrics,
  findings,
  selectedNodeId,
  onSelectNode,
}: PackagesTableProps) {
  const [filter, setFilter] = useState<TableFilter>('all');
  const [search, setSearch] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('transitiveDependents');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');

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

  const filterCounts = useMemo(() => {
    return {
      all: rows.length,
      direct: rows.filter((r) => r.node.isDirect).length,
      vulnerable: rows.filter((r) => r.findings.length > 0).length,
      'missing-sha512': rows.filter((r) => !r.node.integritySha512).length,
      duplicates: rows.filter((r) => r.isDuplicate).length,
    };
  }, [rows]);

  const filteredAndSorted = useMemo(() => {
    const q = search.trim().toLowerCase();

    const filtered = rows.filter((r) => {
      if (filter === 'direct' && !r.node.isDirect) return false;
      if (filter === 'vulnerable' && r.findings.length === 0) return false;
      if (filter === 'missing-sha512' && r.node.integritySha512) return false;
      if (filter === 'duplicates' && !r.isDuplicate) return false;

      if (q.length > 0) {
        const hay = `${r.node.name} ${r.node.version} ${r.node.id} ${r.node.license ?? ''}`.toLowerCase();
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
        case 'depth':
          cmp = a.node.depth - b.node.depth;
          break;
        case 'transitiveDependents':
          cmp = a.transitiveDependents - b.transitiveDependents;
          break;
        case 'directDependents':
          cmp = a.directDependents - b.directDependents;
          break;
        case 'vulnCount':
          cmp = a.findings.length - b.findings.length;
          break;
        case 'sha512':
          cmp =
            Number(Boolean(a.node.integritySha512)) -
            Number(Boolean(b.node.integritySha512));
          break;
      }
      if (cmp !== 0) return cmp * mult;
      return a.node.id.localeCompare(b.node.id);
    });
  }, [filter, rows, search, sortDir, sortKey]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(key === 'name' || key === 'depth' ? 'asc' : 'desc');
    }
  };

  return (
    <div className="space-y-3">
      {/* Filter Pills + Search */}
      <div className="flex flex-col gap-2.5 rounded-xl border border-slate-800 bg-slate-900/60 p-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5">
          <FilterButton
            active={filter === 'all'}
            onClick={() => setFilter('all')}
            label="All"
            count={filterCounts.all}
          />
          <FilterButton
            active={filter === 'direct'}
            onClick={() => setFilter('direct')}
            label="Direct"
            count={filterCounts.direct}
          />
          <FilterButton
            active={filter === 'vulnerable'}
            onClick={() => setFilter('vulnerable')}
            label="Vulnerable"
            count={filterCounts.vulnerable}
          />
          <FilterButton
            active={filter === 'missing-sha512'}
            onClick={() => setFilter('missing-sha512')}
            label="Missing SHA-512"
            count={filterCounts['missing-sha512']}
          />
          <FilterButton
            active={filter === 'duplicates'}
            onClick={() => setFilter('duplicates')}
            label="Duplicates"
            count={filterCounts.duplicates}
          />
        </div>

        <div className="relative w-full lg:w-64">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name, PURL, license..."
            aria-label="Search packages table"
            className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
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
                  label="Transitive Dependents"
                  sortKey="transitiveDependents"
                  activeKey={sortKey}
                  direction={sortDir}
                  onSort={toggleSort}
                />
                <SortableHeader
                  label="Direct Dependents"
                  sortKey="directDependents"
                  activeKey={sortKey}
                  direction={sortDir}
                  onSort={toggleSort}
                />
                <SortableHeader
                  label="Vulns"
                  sortKey="vulnCount"
                  activeKey={sortKey}
                  direction={sortDir}
                  onSort={toggleSort}
                />
                <SortableHeader
                  label="SHA-512"
                  sortKey="sha512"
                  activeKey={sortKey}
                  direction={sortDir}
                  onSort={toggleSort}
                />
                <th className="px-3 py-2.5 font-medium">License</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredAndSorted.length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    className="px-4 py-8 text-center text-xs text-slate-400"
                  >
                    No packages match the selected filter.
                  </td>
                </tr>
              ) : (
                filteredAndSorted.map((row) => {
                  const highest = getHighestSeverity(row.findings);
                  const isSelected = selectedNodeId === row.node.id;

                  return (
                    <tr
                      key={row.node.id}
                      onClick={() => onSelectNode(row.node.id)}
                      className={`cursor-pointer transition hover:bg-slate-800/50 ${
                        isSelected ? 'bg-cyan-500/10' : ''
                      }`}
                    >
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-slate-100">
                            {row.node.name}
                          </span>
                          <span className="font-mono text-[11px] text-cyan-300">
                            {row.node.version}
                          </span>
                          {row.node.isDirect && (
                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.2 font-mono text-[10px] text-emerald-300">
                              direct
                            </span>
                          )}
                          {row.isDuplicate && (
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.2 font-mono text-[10px] text-amber-300">
                              dup
                            </span>
                          )}
                          {row.node.isLocal && (
                            <span className="rounded bg-indigo-500/20 px-1.5 py-0.2 font-mono text-[10px] text-indigo-300">
                              local
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 max-w-md truncate font-mono text-[10px] text-slate-500">
                          {row.node.id}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 font-mono text-slate-300">
                        {row.node.depth}
                      </td>

                      <td className="px-3 py-2.5">
                        <span className="font-mono font-semibold text-slate-100">
                          {row.transitiveDependents}
                        </span>
                      </td>

                      <td className="px-3 py-2.5 font-mono text-slate-300">
                        {row.directDependents}
                      </td>

                      <td className="px-3 py-2.5">
                        {row.findings.length > 0 && highest ? (
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getSeverityBadgeClasses(highest)}`}
                          >
                            <ShieldAlert className="h-3 w-3" />
                            <span>
                              {row.findings.length} · {highest}
                            </span>
                          </span>
                        ) : (
                          <span className="font-mono text-[11px] text-slate-500">
                            0
                          </span>
                        )}
                      </td>

                      <td className="px-3 py-2.5">
                        {row.node.integritySha512 ? (
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-emerald-300">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>SHA-512</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-amber-300">
                            <TriangleAlert className="h-3.5 w-3.5" />
                            <span>
                              {row.node.checksumOther
                                ? row.node.checksumOther.split(':')[0] ||
                                  'Other'
                                : 'Missing'}
                            </span>
                          </span>
                        )}
                      </td>

                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                        {row.node.license ?? (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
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
      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
        active
          ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-100'
          : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:bg-slate-800'
      }`}
    >
      <span>{label}</span>
      <span className="rounded bg-slate-900 px-1.5 py-0.2 font-mono text-[10px] text-slate-400">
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
    <th className="px-3 py-2.5 font-medium">
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className="inline-flex items-center gap-1 text-left transition hover:text-slate-100"
      >
        <span>{label}</span>
        {isActive ? (
          direction === 'asc' ? (
            <ArrowUp className="h-3 w-3 text-cyan-400" />
          ) : (
            <ArrowDown className="h-3 w-3 text-cyan-400" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 text-slate-600" />
        )}
      </button>
    </th>
  );
}
