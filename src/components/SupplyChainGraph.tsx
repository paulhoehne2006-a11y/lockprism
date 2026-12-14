import { useCallback, useEffect, useMemo, useState } from 'react';
import dagre from '@dagrejs/dagre';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import {
  AlertOctagon,
  ArrowDownUp,
  ArrowLeftRight,
  Crosshair,
  GitFork,
  Layers,
  Maximize2,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  SeverityLevel,
  VulnerabilityFinding,
} from '../core/types';
import {
  getHighestSeverity,
  getSeverityBadgeClasses,
  getSeverityBorderClass,
} from './uiHelpers';

export type GraphFocusMode = 'vulnerable' | 'chokepoints' | 'direct' | 'full';
type LayoutDirection = 'LR' | 'TB';

const ROOT_NODE_ID = '__lockprism_root__';
const NODE_WIDTH = 236;
const NODE_HEIGHT = 82;
const MAX_RENDERED_NODES = 120;

interface PackageNodeData extends Record<string, unknown> {
  kind: 'root' | 'package';
  label: string;
  version: string;
  ecosystem?: string;
  depth?: number;
  isDirect?: boolean;
  isDev?: boolean;
  isLocal?: boolean;
  duplicateCount?: number;
  vulnCount: number;
  highestSeverity: SeverityLevel | null;
  isSelected: boolean;
  isOnSelectedPath: boolean;
  direction: LayoutDirection;
}

type LockPrismFlowNode = Node<PackageNodeData, 'packageNode'>;

function PackageFlowNode({ data }: NodeProps<LockPrismFlowNode>) {
  const targetPos = data.direction === 'LR' ? Position.Left : Position.Top;
  const sourcePos = data.direction === 'LR' ? Position.Right : Position.Bottom;

  if (data.kind === 'root') {
    return (
      <div className="flex h-[72px] w-[220px] flex-col justify-center rounded-xl border-2 border-cyan-500/60 bg-gradient-to-br from-slate-900 to-slate-950 px-3.5 py-2 shadow-lg shadow-cyan-950/40">
        <Handle
          type="source"
          position={sourcePos}
          className="!h-2.5 !w-2.5 !border-slate-950 !bg-cyan-400"
        />
        <div className="flex items-center justify-between gap-2">
          <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
            ROOT APP
          </span>
          <span className="font-mono text-[10px] text-slate-400">depth 0</span>
        </div>
        <div className="mt-1 truncate text-xs font-semibold text-slate-100">
          {data.label}
        </div>
        <div className="truncate font-mono text-[11px] text-slate-400">
          v{data.version}
        </div>
      </div>
    );
  }

  const borderClass = data.isSelected
    ? 'border-cyan-400 ring-2 ring-cyan-400/40 shadow-[0_0_24px_-4px_rgba(34,211,238,0.55)]'
    : data.isOnSelectedPath
      ? 'border-amber-400/80 ring-1 ring-amber-400/30'
      : getSeverityBorderClass(data.highestSeverity);

  return (
    <div
      className={`flex h-[82px] w-[236px] cursor-pointer flex-col justify-between rounded-xl border bg-slate-900/95 px-3 py-2 transition hover:bg-slate-800/95 ${borderClass}`}
    >
      <Handle
        type="target"
        position={targetPos}
        className="!h-2 !w-2 !border-slate-950 !bg-slate-400"
      />
      <Handle
        type="source"
        position={sourcePos}
        className="!h-2 !w-2 !border-slate-950 !bg-slate-400"
      />

      <div className="flex items-center justify-between gap-1.5">
        <div className="flex min-w-0 items-center gap-1">
          {data.isDirect && (
            <span className="shrink-0 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-emerald-300">
              direct
            </span>
          )}
          {data.isLocal && (
            <span className="shrink-0 rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-indigo-300">
              local
            </span>
          )}
          {data.isDev && (
            <span className="shrink-0 rounded bg-slate-800 px-1 py-0.5 font-mono text-[9px] text-slate-400">
              dev
            </span>
          )}
          {(data.duplicateCount ?? 0) > 1 && (
            <span
              className="shrink-0 rounded border border-amber-500/30 bg-amber-500/15 px-1 py-0.5 font-mono text-[9px] font-semibold text-amber-300"
              title={`${data.duplicateCount} versions of this package in lockfile`}
            >
              ×{data.duplicateCount}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {data.highestSeverity && (
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold ${getSeverityBadgeClasses(data.highestSeverity)}`}
            >
              {data.highestSeverity}
              {data.vulnCount > 1 ? ` (${data.vulnCount})` : ''}
            </span>
          )}
          <span className="font-mono text-[10px] text-slate-500">
            d={data.depth ?? '?'}
          </span>
        </div>
      </div>

      <div className="min-w-0">
        <div className="truncate text-xs font-semibold text-slate-100">
          {data.label}
        </div>
        <div className="flex items-center justify-between gap-2">
          <span className="truncate font-mono text-[11px] text-slate-400">
            {data.version}
          </span>
          {data.ecosystem && (
            <span className="shrink-0 font-mono text-[10px] text-slate-500">
              {data.ecosystem}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

const nodeTypes = {
  packageNode: PackageFlowNode,
};

function layoutWithDagre(
  nodes: LockPrismFlowNode[],
  edges: Edge[],
  direction: LayoutDirection,
): LockPrismFlowNode[] {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({
    rankdir: direction,
    nodesep: 34,
    ranksep: direction === 'LR' ? 76 : 64,
    marginx: 24,
    marginy: 24,
  });

  for (const node of nodes) {
    g.setNode(node.id, {
      width: node.data.kind === 'root' ? 220 : NODE_WIDTH,
      height: node.data.kind === 'root' ? 72 : NODE_HEIGHT,
    });
  }

  for (const edge of edges) {
    g.setEdge(edge.source, edge.target);
  }

  dagre.layout(g);

  return nodes.map((node) => {
    const pos = g.node(node.id);
    const w = node.data.kind === 'root' ? 220 : NODE_WIDTH;
    const h = node.data.kind === 'root' ? 72 : NODE_HEIGHT;
    return {
      ...node,
      position: {
        x: (pos?.x ?? 0) - w / 2,
        y: (pos?.y ?? 0) - h / 2,
      },
    };
  });
}

interface SupplyChainGraphProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  findings: VulnerabilityFinding[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string) => void;
}

function SupplyChainGraphInner({
  graph,
  metrics,
  findings,
  selectedNodeId,
  onSelectNode,
}: SupplyChainGraphProps) {
  const { fitView, setCenter } = useReactFlow();
  const [focusMode, setFocusMode] = useState<GraphFocusMode>('full');
  const [direction, setDirection] = useState<LayoutDirection>('LR');
  const [searchQuery, setSearchQuery] = useState('');
  const [nodeLimit, setNodeLimit] = useState(MAX_RENDERED_NODES);

  const findingsByPurl = useMemo(() => {
    const map = new Map<string, VulnerabilityFinding[]>();
    for (const f of findings) {
      const list = map.get(f.packagePurl);
      if (list) {
        list.push(f);
      } else {
        map.set(f.packagePurl, [f]);
      }
    }
    return map;
  }, [findings]);

  const duplicateCountByKey = useMemo(() => {
    const map = new Map<string, number>();
    for (const dup of metrics.duplicatePackages) {
      map.set(`${dup.ecosystem}:${dup.name}`, dup.versions.length);
    }
    return map;
  }, [metrics.duplicatePackages]);

  const nodeById = useMemo(() => {
    const map = new Map<string, PackageNode>();
    for (const n of graph.nodes) {
      map.set(n.id, n);
    }
    return map;
  }, [graph.nodes]);

  const selectedPathSet = useMemo(() => {
    if (!selectedNodeId) return new Set<string>();
    const path = metrics.attackPathsByNode[selectedNodeId] ?? [];
    return new Set(path);
  }, [metrics.attackPathsByNode, selectedNodeId]);

  const { visibleNodeIds, totalCandidateCount, truncatedCount } = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    const candidates = new Set<string>();

    const addPathFor = (id: string) => {
      const path = metrics.attackPathsByNode[id];
      if (path && path.length > 0) {
        for (const hop of path) {
          candidates.add(hop);
        }
      } else {
        candidates.add(id);
      }
    };

    if (focusMode === 'vulnerable') {
      for (const purl of findingsByPurl.keys()) {
        if (nodeById.has(purl)) {
          addPathFor(purl);
        }
      }
    } else if (focusMode === 'chokepoints') {
      const top = metrics.chokepoints.slice(0, 15);
      for (const cp of top) {
        addPathFor(cp.packageId);
      }
    } else if (focusMode === 'direct') {
      for (const n of graph.nodes) {
        if (n.isDirect) candidates.add(n.id);
      }
    } else {
      for (const n of graph.nodes) {
        candidates.add(n.id);
      }
    }

    if (query.length > 0) {
      const matched = new Set<string>();
      for (const id of candidates) {
        const node = nodeById.get(id);
        if (!node) continue;
        if (
          node.name.toLowerCase().includes(query) ||
          node.id.toLowerCase().includes(query) ||
          node.version.toLowerCase().includes(query)
        ) {
          const path = metrics.attackPathsByNode[id];
          if (path && path.length > 0) {
            for (const hop of path) {
              if (candidates.has(hop)) matched.add(hop);
            }
          }
          matched.add(id);
        }
      }
      candidates.clear();
      for (const id of matched) candidates.add(id);
    }

    // Sort deterministically: selected path / vulnerable / direct / shallow depth / name
    const orderedIds = Array.from(candidates).sort((a, b) => {
      const aVuln = findingsByPurl.get(a)?.length ?? 0;
      const bVuln = findingsByPurl.get(b)?.length ?? 0;
      if (aVuln !== bVuln) return bVuln - aVuln;
      const na = nodeById.get(a);
      const nb = nodeById.get(b);
      const da = na && na.depth >= 0 ? na.depth : 999;
      const db = nb && nb.depth >= 0 ? nb.depth : 999;
      if (da !== db) return da - db;
      return (na?.name ?? a).localeCompare(nb?.name ?? b);
    });

    const capped = orderedIds.slice(0, nodeLimit);
    if (selectedNodeId && nodeById.has(selectedNodeId) && !capped.includes(selectedNodeId)) {
      capped.push(selectedNodeId);
    }

    return {
      visibleNodeIds: new Set(capped),
      totalCandidateCount: orderedIds.length,
      truncatedCount: Math.max(0, orderedIds.length - capped.length),
    };
  }, [
    findingsByPurl,
    focusMode,
    graph.nodes,
    metrics.attackPathsByNode,
    metrics.chokepoints,
    nodeById,
    nodeLimit,
    searchQuery,
    selectedNodeId,
  ]);

  const { layoutedNodes, flowEdges } = useMemo(() => {
    const rawNodes: LockPrismFlowNode[] = [];
    const rawEdges: Edge[] = [];

    if (visibleNodeIds.size === 0) {
      return { layoutedNodes: rawNodes, flowEdges: rawEdges };
    }

    rawNodes.push({
      id: ROOT_NODE_ID,
      type: 'packageNode',
      position: { x: 0, y: 0 },
      draggable: false,
      selectable: false,
      data: {
        kind: 'root',
        label: graph.rootName,
        version: graph.rootVersion,
        vulnCount: 0,
        highestSeverity: null,
        isSelected: false,
        isOnSelectedPath: Boolean(selectedNodeId),
        direction,
      },
    });

    for (const id of visibleNodeIds) {
      const pkg = nodeById.get(id);
      if (!pkg) continue;
      const pkgFindings = findingsByPurl.get(pkg.id) ?? [];
      const highestSeverity = getHighestSeverity(pkgFindings);
      const dupCount =
        duplicateCountByKey.get(`${pkg.ecosystem}:${pkg.name}`) ?? 1;

      rawNodes.push({
        id: pkg.id,
        type: 'packageNode',
        position: { x: 0, y: 0 },
        data: {
          kind: 'package',
          label: pkg.name,
          version: pkg.version,
          ecosystem: pkg.ecosystem,
          depth: pkg.depth,
          isDirect: pkg.isDirect,
          isDev: pkg.isDev,
          isLocal: pkg.isLocal,
          duplicateCount: dupCount,
          vulnCount: pkgFindings.length,
          highestSeverity,
          isSelected: selectedNodeId === pkg.id,
          isOnSelectedPath: selectedPathSet.has(pkg.id),
          direction,
        },
      });

      if (pkg.isDirect) {
        const isHighlighted =
          selectedPathSet.has(pkg.id) || findingsByPurl.has(pkg.id);
        rawEdges.push({
          id: `${ROOT_NODE_ID}->${pkg.id}`,
          source: ROOT_NODE_ID,
          target: pkg.id,
          animated: isHighlighted,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: isHighlighted ? '#22d3ee' : '#475569',
          },
          style: {
            stroke: isHighlighted ? '#22d3ee' : '#475569',
            strokeWidth: isHighlighted ? 2 : 1.25,
          },
        });
      }
    }

    for (const edge of graph.edges) {
      if (!visibleNodeIds.has(edge.from) || !visibleNodeIds.has(edge.to)) {
        continue;
      }
      const targetHasVuln = findingsByPurl.has(edge.to);
      const onSelectedPath =
        selectedPathSet.has(edge.from) && selectedPathSet.has(edge.to);
      const stroke = onSelectedPath
        ? '#f59e0b'
        : targetHasVuln
          ? '#f43f5e'
          : edge.isDev
            ? '#334155'
            : '#475569';

      rawEdges.push({
        id: `${edge.from}->${edge.to}`,
        source: edge.from,
        target: edge.to,
        animated: onSelectedPath || targetHasVuln,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 14,
          height: 14,
          color: stroke,
        },
        style: {
          stroke,
          strokeWidth: onSelectedPath || targetHasVuln ? 2 : 1.25,
          strokeDasharray: edge.isDev && !onSelectedPath ? '4 4' : undefined,
        },
      });
    }

    return {
      layoutedNodes: layoutWithDagre(rawNodes, rawEdges, direction),
      flowEdges: rawEdges,
    };
  }, [
    direction,
    duplicateCountByKey,
    findingsByPurl,
    graph.edges,
    graph.rootName,
    graph.rootVersion,
    nodeById,
    selectedNodeId,
    selectedPathSet,
    visibleNodeIds,
  ]);

  useEffect(() => {
    if (layoutedNodes.length === 0) return;
    const timer = window.setTimeout(() => {
      void fitView({ padding: 0.16, duration: 220 });
    }, 30);
    return () => window.clearTimeout(timer);
  }, [direction, focusMode, graph, nodeLimit, fitView, layoutedNodes.length]);

  useEffect(() => {
    if (!selectedNodeId) return;
    const target = layoutedNodes.find((n) => n.id === selectedNodeId);
    if (!target) return;
    void setCenter(
      target.position.x + NODE_WIDTH / 2,
      target.position.y + NODE_HEIGHT / 2,
      { zoom: 0.95, duration: 260 },
    );
  }, [selectedNodeId, layoutedNodes, setCenter]);

  const handleNodeClick = useCallback(
    (_: React.MouseEvent, node: LockPrismFlowNode) => {
      if (node.id === ROOT_NODE_ID) return;
      onSelectNode(node.id);
    },
    [onSelectNode],
  );

  const vulnPackageCount = findingsByPurl.size;

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-col gap-2.5 rounded-xl border border-slate-800 bg-slate-900/60 p-3 lg:flex-row lg:items-center lg:justify-between">
        {/* Focus Mode Pills */}
        <div className="flex flex-wrap items-center gap-1.5">
          <FocusPill
            active={focusMode === 'full'}
            onClick={() => setFocusMode('full')}
            icon={<Layers className="h-3.5 w-3.5" />}
            label="Full Graph"
            count={graph.nodes.length}
          />
          <FocusPill
            active={focusMode === 'vulnerable'}
            onClick={() => setFocusMode('vulnerable')}
            icon={<ShieldAlert className="h-3.5 w-3.5 text-rose-400" />}
            label="Vulnerable Paths Only"
            count={vulnPackageCount}
          />
          <FocusPill
            active={focusMode === 'chokepoints'}
            onClick={() => setFocusMode('chokepoints')}
            icon={<Crosshair className="h-3.5 w-3.5 text-amber-400" />}
            label="Top Chokepoints"
            count={Math.min(15, metrics.chokepoints.length)}
          />
          <FocusPill
            active={focusMode === 'direct'}
            onClick={() => setFocusMode('direct')}
            icon={<GitFork className="h-3.5 w-3.5 text-emerald-400" />}
            label="Direct Only"
            count={graph.nodes.filter((n) => n.isDirect).length}
          />
        </div>

        {/* Search + Layout Toggle */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-0 flex-1 sm:w-56 sm:flex-initial">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter package or PURL..."
              aria-label="Filter graph packages"
              className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-2.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={() => setDirection((d) => (d === 'LR' ? 'TB' : 'LR'))}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
            title="Toggle graph layout orientation"
          >
            {direction === 'LR' ? (
              <ArrowLeftRight className="h-3.5 w-3.5 text-cyan-400" />
            ) : (
              <ArrowDownUp className="h-3.5 w-3.5 text-cyan-400" />
            )}
            <span>{direction}</span>
          </button>

          <button
            type="button"
            onClick={() => void fitView({ padding: 0.16, duration: 220 })}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
            title="Fit graph to view"
          >
            <Maximize2 className="h-3.5 w-3.5 text-slate-400" />
            <span className="hidden sm:inline">Fit</span>
          </button>
        </div>
      </div>

      {/* Node Cap Notice */}
      {truncatedCount > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-xs text-amber-200">
          <span>
            Showing {visibleNodeIds.size} of {totalCandidateCount} matching
            packages to keep layout responsive.
          </span>
          <button
            type="button"
            onClick={() => setNodeLimit((n) => n + 100)}
            className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-medium text-amber-100 hover:bg-amber-500/25"
          >
            Load +100 nodes
          </button>
        </div>
      )}

      {/* Graph Canvas or Empty Filter State */}
      {layoutedNodes.length === 0 ? (
        <div className="flex h-[380px] flex-col items-center justify-center gap-3 rounded-xl border border-slate-800 bg-slate-950/80 p-6 text-center">
          <AlertOctagon className="h-8 w-8 text-slate-500" />
          {focusMode === 'vulnerable' && findings.length === 0 ? (
            <>
              <p className="text-sm font-medium text-slate-200">
                No vulnerabilities loaded yet
              </p>
              <p className="max-w-md text-xs text-slate-400">
                Click{' '}
                <strong className="text-emerald-300">
                  Scan Vulnerabilities via OSV.dev
                </strong>{' '}
                above to fetch advisories, or switch to another graph view.
              </p>
            </>
          ) : (
            <>
              <p className="text-sm font-medium text-slate-200">
                No packages match the current filter
              </p>
              <p className="text-xs text-slate-400">
                Try clearing the search query or switching back to Full Graph.
              </p>
            </>
          )}
          <div className="flex flex-wrap justify-center gap-2">
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setFocusMode('full');
              }}
              className="rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
            >
              Show Full Graph
            </button>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setFocusMode('chokepoints');
              }}
              className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              Top Chokepoints
            </button>
          </div>
        </div>
      ) : (
        <div className="relative h-[500px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950 sm:h-[600px]">
          <ReactFlow
            nodes={layoutedNodes}
            edges={flowEdges}
            nodeTypes={nodeTypes}
            onNodeClick={handleNodeClick}
            fitView
            minZoom={0.15}
            maxZoom={2}
            proOptions={{ hideAttribution: false }}
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={20}
              size={1}
              color="#1e293b"
            />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => {
                const data = node.data as PackageNodeData | undefined;
                if (!data) return '#334155';
                if (data.kind === 'root') return '#22d3ee';
                if (data.highestSeverity === 'CRITICAL') return '#f43f5e';
                if (data.highestSeverity === 'HIGH') return '#fb923c';
                if (data.highestSeverity === 'MEDIUM') return '#f59e0b';
                if (data.highestSeverity === 'LOW') return '#38bdf8';
                if (data.isDirect) return '#10b981';
                return '#475569';
              }}
              maskColor="rgba(2, 6, 23, 0.7)"
            />
          </ReactFlow>

          <div className="pointer-events-none absolute bottom-3 left-14 hidden rounded-md border border-slate-800 bg-slate-900/85 px-2.5 py-1 text-[11px] text-slate-400 backdrop-blur sm:block">
            Click any package node to inspect metadata, shortest attack path
            &amp; CVSS details
          </div>
        </div>
      )}
    </div>
  );
}

function FocusPill({
  active,
  onClick,
  icon,
  label,
  count,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
  count: number;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
        active
          ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-100'
          : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:bg-slate-800/80'
      }`}
    >
      {icon}
      <span>{label}</span>
      <span className="rounded bg-slate-900/90 px-1.5 py-0.2 font-mono text-[10px] text-slate-400">
        {count}
      </span>
    </button>
  );
}

export function SupplyChainGraph(props: SupplyChainGraphProps) {
  return (
    <ReactFlowProvider>
      <SupplyChainGraphInner {...props} />
    </ReactFlowProvider>
  );
}
