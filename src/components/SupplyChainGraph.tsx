import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
} from 'react';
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
  CopyCheck,
  Crosshair,
  Flame,
  GitFork,
  Layers,
  Map as MapIcon,
  Maximize2,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  SeverityLevel,
  VulnerabilityFinding,
} from '../core/types';
import { getHighestSeverity, SEVERITY_META } from './uiHelpers';

export type GraphFocusMode =
  | 'all'
  | 'vulnerable'
  | 'chokepoints'
  | 'direct'
  | 'duplicates';

type LayoutDirection = 'LR' | 'TB';
type DepthFilter = 'all' | number;

const ROOT_NODE_ID = '__lockprism_root__';
const NODE_WIDTH = 224;
const NODE_HEIGHT = 68;
const MAX_RENDERED_NODES = 120;

export interface SupplyChainGraphProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  findings: VulnerabilityFinding[];
  selectedNodeId: string | null;
  focusRequestNonce: number;
  onSelectNode: (nodeId: string | null) => void;
}

interface RootNodeData extends Record<string, unknown> {
  kind: 'root';
  label: string;
  version: string;
  format: string;
  directCount: number;
  isDimmed: boolean;
  isSpotlighted: boolean;
  direction: LayoutDirection;
}

interface PackageNodeData extends Record<string, unknown> {
  kind: 'package';
  label: string;
  version: string;
  ecosystem: string;
  depth: number;
  fanIn: number;
  maxFanIn: number;
  isDirect: boolean;
  isDev: boolean;
  isLocal: boolean;
  duplicateCount: number;
  vulnCount: number;
  highestSeverity: SeverityLevel | null;
  isSelected: boolean;
  isOnUpstreamPath: boolean;
  isOnBlastRadius: boolean;
  isPathVulnerable: boolean;
  isDimmed: boolean;
  direction: LayoutDirection;
}

type RootFlowNode = Node<RootNodeData, 'rootNode'>;
type PackageFlowNode = Node<PackageNodeData, 'packageNode'>;
type LockPrismFlowNode = RootFlowNode | PackageFlowNode;

function getStatusRailColor(data: PackageNodeData): string {
  if (data.highestSeverity) {
    switch (data.highestSeverity) {
      case 'CRITICAL':
        return '#f43f5e';
      case 'HIGH':
        return '#f97316';
      case 'MEDIUM':
        return '#eab308';
      case 'LOW':
        return '#38bdf8';
      default:
        break;
    }
  }
  if (data.isDirect) return '#2dd4bf';
  return 'rgba(255, 255, 255, 0.12)';
}

export function RootGraphNode({ data }: NodeProps<RootFlowNode>) {
  const sourcePos = data.direction === 'LR' ? Position.Right : Position.Bottom;

  return (
    <div
      className={`relative flex h-[68px] w-[224px] flex-col justify-between overflow-hidden rounded-[6px] border bg-[#12151c] px-3 py-2 transition-opacity duration-200 ${
        data.isSpotlighted
          ? 'border-white/25 bg-[#181c26]'
          : 'border-white/[0.12]'
      } ${data.isDimmed ? 'opacity-[0.24]' : 'opacity-100'}`}
    >
      <span
        aria-hidden="true"
        className="absolute bottom-0 left-0 top-0 w-[3px] bg-[#f4f5f7]"
      />
      <Handle
        type="source"
        position={sourcePos}
        className="!h-1.5 !w-1.5 !border-[#08090c] !bg-[#f4f5f7]"
      />

      <div className="flex items-center justify-between gap-2 pl-1">
        <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[#f4f5f7]">
          ROOT
        </span>
        <span className="font-mono text-[10px] tabular-nums text-[#6b7280]">
          D0 · {data.format}
        </span>
      </div>

      <div className="flex items-baseline justify-between gap-2 pl-1">
        <span className="truncate font-display text-[12px] font-semibold tracking-[-0.01em] text-[#f4f5f7]">
          {data.label}
        </span>
        <span className="shrink-0 font-mono text-[10px] tabular-nums text-[#9ca3af]">
          v{data.version}
        </span>
      </div>
    </div>
  );
}

export function PackageGraphNode({ data }: NodeProps<PackageFlowNode>) {
  const targetPos = data.direction === 'LR' ? Position.Left : Position.Top;
  const sourcePos = data.direction === 'LR' ? Position.Right : Position.Bottom;

  const railColor = getStatusRailColor(data);
  const fanInRatio =
    data.maxFanIn > 0
      ? Math.min(100, Math.max(8, Math.round((data.fanIn / data.maxFanIn) * 100)))
      : 0;

  let containerBorder = 'border-white/[0.08] hover:border-white/[0.16]';
  let containerBg = 'bg-[#12151c] hover:bg-[#181c26]';

  if (data.isSelected) {
    containerBorder = 'border-white/35';
    containerBg = 'bg-[#181c26]';
  } else if (data.isOnUpstreamPath) {
    containerBorder = data.isPathVulnerable
      ? 'border-[#f43f5e]/55'
      : 'border-[#2dd4bf]/50';
    containerBg = 'bg-[#161a23]';
  } else if (data.isOnBlastRadius) {
    containerBorder = 'border-[#f59e0b]/45';
    containerBg = 'bg-[#161a23]';
  }

  const sevMeta = data.highestSeverity ? SEVERITY_META[data.highestSeverity] : null;

  return (
    <div
      className={`relative flex h-[68px] w-[224px] cursor-pointer flex-col justify-between overflow-hidden rounded-[6px] border px-3 py-2 transition-opacity duration-200 ${containerBorder} ${containerBg} ${
        data.isDimmed ? 'opacity-[0.24]' : 'opacity-100'
      }`}
    >
      <span
        aria-hidden="true"
        className="absolute bottom-0 left-0 top-0 w-[3px]"
        style={{ backgroundColor: railColor }}
      />

      <Handle
        type="target"
        position={targetPos}
        className="!h-1.5 !w-1.5 !border-[#08090c] !bg-[#6b7280]"
      />
      <Handle
        type="source"
        position={sourcePos}
        className="!h-1.5 !w-1.5 !border-[#08090c] !bg-[#6b7280]"
      />

      {/* Row 1: Package name + monospace version tag */}
      <div className="flex items-center justify-between gap-1.5 pl-1">
        <span className="min-w-0 truncate font-display text-[12px] font-medium tracking-[-0.01em] text-[#f4f5f7]">
          {data.label}
        </span>
        <span className="shrink-0 rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#9ca3af]">
          {data.version}
        </span>
      </div>

      {/* Row 2: Micro-metrics row */}
      <div className="flex items-center justify-between gap-1.5 pl-1">
        <div className="flex min-w-0 items-center gap-1.5 font-mono text-[10px] tabular-nums text-[#6b7280]">
          <span>D{data.depth >= 0 ? data.depth : '?'}</span>
          <span className="text-white/15">·</span>
          <span
            className="inline-flex items-center gap-1 text-[#9ca3af]"
            title={`${data.fanIn} transitive dependents`}
          >
            <span>↑{data.fanIn}</span>
            {data.fanIn > 0 && (
              <span className="inline-block h-1 w-7 overflow-hidden rounded-full bg-white/[0.07]">
                <span
                  className="block h-full rounded-full bg-[#9ca3af]/70"
                  style={{ width: `${fanInRatio}%` }}
                />
              </span>
            )}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {data.duplicateCount > 1 && (
            <span
              className="rounded border border-[#eab308]/25 bg-[#eab308]/10 px-1 py-0.2 font-mono text-[9px] font-medium tabular-nums text-[#fde047]"
              title={`${data.duplicateCount} resolved versions in lockfile`}
            >
              DUP
            </span>
          )}
          {data.isDev && (
            <span className="rounded border border-white/[0.08] bg-white/[0.04] px-1 py-0.2 font-mono text-[9px] text-[#9ca3af]">
              DEV
            </span>
          )}
          {sevMeta && data.highestSeverity && data.highestSeverity !== 'NONE' && (
            <span
              className={`rounded border px-1 py-0.2 font-mono text-[9px] font-semibold tabular-nums ${sevMeta.pillClass}`}
            >
              {sevMeta.shortLabel}
              {data.vulnCount > 1 ? `·${data.vulnCount}` : ''}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

const nodeTypes = {
  rootNode: RootGraphNode,
  packageNode: PackageGraphNode,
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
    nodesep: 26,
    ranksep: direction === 'LR' ? 84 : 66,
    marginx: 32,
    marginy: 72,
  });

  for (const node of nodes) {
    g.setNode(node.id, {
      width: NODE_WIDTH,
      height: NODE_HEIGHT,
    });
  }

  for (const edge of edges) {
    g.setEdge(edge.source, edge.target);
  }

  dagre.layout(g);

  return nodes.map((node) => {
    const pos = g.node(node.id);
    return {
      ...node,
      position: {
        x: (pos?.x ?? 0) - NODE_WIDTH / 2,
        y: (pos?.y ?? 0) - NODE_HEIGHT / 2,
      },
    };
  });
}

function GraphCanvasInner({
  graph,
  metrics,
  findings,
  selectedNodeId,
  focusRequestNonce,
  onSelectNode,
}: SupplyChainGraphProps) {
  const { fitView, setCenter } = useReactFlow();
  const [focusMode, setFocusMode] = useState<GraphFocusMode>('all');
  const [direction, setDirection] = useState<LayoutDirection>('LR');
  const [depthFilter, setDepthFilter] = useState<DepthFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [nodeLimit, setNodeLimit] = useState(MAX_RENDERED_NODES);
  const [blastRadiusMode, setBlastRadiusMode] = useState(false);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [showMinimap, setShowMinimap] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 768 : true,
  );

  const lastHandledFocusNonceRef = useRef<number>(0);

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

  const duplicateNodeIds = useMemo(() => {
    const set = new Set<string>();
    for (const dup of metrics.duplicatePackages) {
      for (const id of dup.nodeIds) {
        set.add(id);
      }
    }
    return set;
  }, [metrics.duplicatePackages]);

  const { fanInByNodeId, maxFanIn } = useMemo(() => {
    const map = new Map<string, number>();
    let maxVal = 0;
    for (const cp of metrics.chokepoints) {
      map.set(cp.packageId, cp.transitiveDependents);
      if (cp.transitiveDependents > maxVal) {
        maxVal = cp.transitiveDependents;
      }
    }
    return { fanInByNodeId: map, maxFanIn: maxVal };
  }, [metrics.chokepoints]);

  const nodeById = useMemo(() => {
    const map = new Map<string, PackageNode>();
    for (const n of graph.nodes) {
      map.set(n.id, n);
    }
    return map;
  }, [graph.nodes]);

  const reverseAdj = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const edge of graph.edges) {
      if (edge.from === edge.to) continue;
      const list = map.get(edge.to);
      if (list) {
        list.push(edge.from);
      } else {
        map.set(edge.to, [edge.from]);
      }
    }
    return map;
  }, [graph.edges]);

  const spotlightNodeId = selectedNodeId ?? hoveredNodeId;

  const {
    upstreamNodeSet,
    upstreamEdgeSet,
    isPathVulnerable,
    upstreamHopCount,
    downstreamNodeSet,
    downstreamEdgeSet,
  } = useMemo(() => {
    const upNodes = new Set<string>();
    const upEdges = new Set<string>();
    const downNodes = new Set<string>();
    const downEdges = new Set<string>();

    if (!spotlightNodeId) {
      return {
        upstreamNodeSet: upNodes,
        upstreamEdgeSet: upEdges,
        isPathVulnerable: false,
        upstreamHopCount: 0,
        downstreamNodeSet: downNodes,
        downstreamEdgeSet: downEdges,
      };
    }

    const path = metrics.attackPathsByNode[spotlightNodeId] ?? [];
    let pathVuln = findingsByPurl.has(spotlightNodeId);

    if (path.length > 0) {
      const firstId = path[0]!;
      const firstNode = nodeById.get(firstId);
      if (firstNode?.isDirect) {
        upNodes.add(ROOT_NODE_ID);
        upEdges.add(`${ROOT_NODE_ID}->${firstId}`);
      }
      for (let i = 0; i < path.length; i++) {
        const curr = path[i]!;
        upNodes.add(curr);
        if (findingsByPurl.has(curr)) {
          pathVuln = true;
        }
        if (i > 0) {
          const prev = path[i - 1]!;
          upEdges.add(`${prev}->${curr}`);
        }
      }
    } else if (nodeById.has(spotlightNodeId)) {
      upNodes.add(spotlightNodeId);
    }

    if (blastRadiusMode && nodeById.has(spotlightNodeId)) {
      const visited = new Set<string>([spotlightNodeId]);
      const queue: string[] = [spotlightNodeId];
      let head = 0;
      while (head < queue.length) {
        const curr = queue[head++]!;
        const parents = reverseAdj.get(curr) ?? [];
        for (const parent of parents) {
          downEdges.add(`${parent}->${curr}`);
          downNodes.add(parent);
          if (!visited.has(parent)) {
            visited.add(parent);
            queue.push(parent);
          }
        }
      }
    }

    return {
      upstreamNodeSet: upNodes,
      upstreamEdgeSet: upEdges,
      isPathVulnerable: pathVuln,
      upstreamHopCount: path.length,
      downstreamNodeSet: downNodes,
      downstreamEdgeSet: downEdges,
    };
  }, [
    blastRadiusMode,
    findingsByPurl,
    metrics.attackPathsByNode,
    nodeById,
    reverseAdj,
    spotlightNodeId,
  ]);

  const {
    visibleNodeIds,
    totalCandidateCount,
    truncatedCount,
    searchMatchCount,
  } = useMemo(() => {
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
    } else if (focusMode === 'duplicates') {
      for (const id of duplicateNodeIds) {
        if (nodeById.has(id)) {
          addPathFor(id);
        }
      }
    } else {
      for (const n of graph.nodes) {
        candidates.add(n.id);
      }
    }

    if (blastRadiusMode && selectedNodeId && nodeById.has(selectedNodeId)) {
      for (const id of downstreamNodeSet) {
        candidates.add(id);
      }
      for (const id of upstreamNodeSet) {
        if (id !== ROOT_NODE_ID) candidates.add(id);
      }
    }

    if (depthFilter !== 'all') {
      for (const id of Array.from(candidates)) {
        const node = nodeById.get(id);
        if (!node || node.depth < 0 || node.depth > depthFilter) {
          candidates.delete(id);
        }
      }
    }

    let matchCount = 0;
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
          matchCount++;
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
      searchMatchCount: matchCount,
    };
  }, [
    blastRadiusMode,
    depthFilter,
    downstreamNodeSet,
    duplicateNodeIds,
    findingsByPurl,
    focusMode,
    graph.nodes,
    metrics.attackPathsByNode,
    metrics.chokepoints,
    nodeById,
    nodeLimit,
    searchQuery,
    selectedNodeId,
    upstreamNodeSet,
  ]);

  const { layoutedNodes, flowEdges } = useMemo(() => {
    const rawNodes: LockPrismFlowNode[] = [];
    const rawEdges: Edge[] = [];

    if (visibleNodeIds.size === 0) {
      return { layoutedNodes: rawNodes, flowEdges: rawEdges };
    }

    const hasSpotlight = Boolean(spotlightNodeId);
    const rootIsHighlighted =
      !hasSpotlight ||
      upstreamNodeSet.has(ROOT_NODE_ID) ||
      downstreamNodeSet.has(ROOT_NODE_ID);

    const directCount = graph.nodes.filter((n) => n.isDirect).length;

    rawNodes.push({
      id: ROOT_NODE_ID,
      type: 'rootNode',
      position: { x: 0, y: 0 },
      draggable: false,
      selectable: false,
      data: {
        kind: 'root',
        label: graph.rootName,
        version: graph.rootVersion,
        format: graph.format,
        directCount,
        isDimmed: hasSpotlight && !rootIsHighlighted,
        isSpotlighted: hasSpotlight && upstreamNodeSet.has(ROOT_NODE_ID),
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
      const fanIn = fanInByNodeId.get(pkg.id) ?? 0;

      const isOnUpstreamPath = upstreamNodeSet.has(pkg.id);
      const isOnBlastRadius = downstreamNodeSet.has(pkg.id);
      const isSpotlighted =
        pkg.id === spotlightNodeId || isOnUpstreamPath || isOnBlastRadius;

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
          fanIn,
          maxFanIn,
          isDirect: pkg.isDirect,
          isDev: pkg.isDev,
          isLocal: Boolean(pkg.isLocal),
          duplicateCount: dupCount,
          vulnCount: pkgFindings.length,
          highestSeverity,
          isSelected: selectedNodeId === pkg.id,
          isOnUpstreamPath,
          isOnBlastRadius,
          isPathVulnerable,
          isDimmed: hasSpotlight && !isSpotlighted,
          direction,
        },
      });

      if (pkg.isDirect) {
        const edgeId = `${ROOT_NODE_ID}->${pkg.id}`;
        const onUpstream = upstreamEdgeSet.has(edgeId);
        const onDownstream = downstreamEdgeSet.has(edgeId);
        const isActiveEdge = onUpstream || onDownstream;

        let stroke = 'rgba(255, 255, 255, 0.14)';
        if (onUpstream) {
          stroke = isPathVulnerable ? '#f43f5e' : '#2dd4bf';
        } else if (onDownstream) {
          stroke = '#f59e0b';
        }

        rawEdges.push({
          id: edgeId,
          source: ROOT_NODE_ID,
          target: pkg.id,
          animated: isActiveEdge,
          className: isActiveEdge ? 'lp-edge-animated' : undefined,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 13,
            height: 13,
            color: stroke,
          },
          style: {
            stroke,
            strokeWidth: isActiveEdge ? 2 : 1.15,
            strokeDasharray: isActiveEdge ? '6 4' : undefined,
            opacity: hasSpotlight && !isActiveEdge ? 0.18 : 1,
            transition: 'opacity 200ms ease',
          },
        });
      }
    }

    for (const edge of graph.edges) {
      if (!visibleNodeIds.has(edge.from) || !visibleNodeIds.has(edge.to)) {
        continue;
      }

      const edgeId = `${edge.from}->${edge.to}`;
      const onUpstream = upstreamEdgeSet.has(edgeId);
      const onDownstream = downstreamEdgeSet.has(edgeId);
      const isActiveEdge = onUpstream || onDownstream;

      let stroke = edge.isDev
        ? 'rgba(255, 255, 255, 0.09)'
        : 'rgba(255, 255, 255, 0.14)';

      if (onUpstream) {
        stroke = isPathVulnerable ? '#f43f5e' : '#2dd4bf';
      } else if (onDownstream) {
        stroke = '#f59e0b';
      } else if (!hasSpotlight && findingsByPurl.has(edge.to)) {
        stroke = 'rgba(244, 63, 94, 0.35)';
      }

      rawEdges.push({
        id: edgeId,
        source: edge.from,
        target: edge.to,
        animated: isActiveEdge,
        className: isActiveEdge ? 'lp-edge-animated' : undefined,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 13,
          height: 13,
          color: stroke,
        },
        style: {
          stroke,
          strokeWidth: isActiveEdge ? 2 : 1.15,
          strokeDasharray: isActiveEdge
            ? '6 4'
            : edge.isDev
              ? '3 3'
              : undefined,
          opacity: hasSpotlight && !isActiveEdge ? 0.18 : 1,
          transition: 'opacity 200ms ease',
        },
      });
    }

    return {
      layoutedNodes: layoutWithDagre(rawNodes, rawEdges, direction),
      flowEdges: rawEdges,
    };
  }, [
    direction,
    downstreamEdgeSet,
    downstreamNodeSet,
    duplicateCountByKey,
    fanInByNodeId,
    findingsByPurl,
    graph.edges,
    graph.format,
    graph.nodes,
    graph.rootName,
    graph.rootVersion,
    isPathVulnerable,
    maxFanIn,
    nodeById,
    selectedNodeId,
    spotlightNodeId,
    upstreamEdgeSet,
    upstreamNodeSet,
    visibleNodeIds,
  ]);

  const layoutedNodesRef = useRef<LockPrismFlowNode[]>(layoutedNodes);
  layoutedNodesRef.current = layoutedNodes;

  // Auto-fit when graph, layout direction, focus mode, or depth filter changes,
  // unless an explicit focusRequestNonce fly-to is pending.
  useEffect(() => {
    if (layoutedNodes.length === 0) return;
    if (
      focusRequestNonce > 0 &&
      focusRequestNonce !== lastHandledFocusNonceRef.current &&
      selectedNodeId
    ) {
      return;
    }
    const timer = window.setTimeout(() => {
      void fitView({ padding: 0.18, duration: 240 });
    }, 35);
    return () => window.clearTimeout(timer);
  }, [
    depthFilter,
    direction,
    fitView,
    focusMode,
    focusRequestNonce,
    graph,
    layoutedNodes.length,
    nodeLimit,
    selectedNodeId,
  ]);

  // Smooth camera fly-to when focusRequestNonce changes for selectedNodeId
  useEffect(() => {
    if (!selectedNodeId) return;
    if (focusRequestNonce === lastHandledFocusNonceRef.current) return;

    const target = layoutedNodesRef.current.find((n) => n.id === selectedNodeId);
    if (!target) return;

    lastHandledFocusNonceRef.current = focusRequestNonce;
    const timer = window.setTimeout(() => {
      void setCenter(
        target.position.x + 112,
        target.position.y + 34,
        { zoom: 1.05, duration: 420 },
      );
    }, 30);

    return () => window.clearTimeout(timer);
  }, [selectedNodeId, focusRequestNonce, setCenter]);

  const handleNodeClick = useCallback(
    (_: ReactMouseEvent, node: LockPrismFlowNode) => {
      if (node.id === ROOT_NODE_ID) return;
      onSelectNode(node.id);
    },
    [onSelectNode],
  );

  const handleNodeMouseEnter = useCallback(
    (_: ReactMouseEvent, node: LockPrismFlowNode) => {
      if (node.id === ROOT_NODE_ID) return;
      setHoveredNodeId(node.id);
    },
    [],
  );

  const handleNodeMouseLeave = useCallback(() => {
    setHoveredNodeId(null);
  }, []);

  const handlePaneClick = useCallback(() => {
    setHoveredNodeId(null);
    onSelectNode(null);
  }, [onSelectNode]);

  const vulnPackageCount = useMemo(() => {
    let count = 0;
    for (const purl of findingsByPurl.keys()) {
      if (nodeById.has(purl)) count++;
    }
    return count;
  }, [findingsByPurl, nodeById]);

  const directCount = useMemo(
    () => graph.nodes.filter((n) => n.isDirect).length,
    [graph.nodes],
  );

  const depthOptions = useMemo(() => {
    const ceiling = Math.max(3, Math.min(8, metrics.maxDepth || 3));
    const opts: number[] = [];
    for (let d = 1; d <= ceiling; d++) {
      opts.push(d);
    }
    return opts;
  }, [metrics.maxDepth]);

  const activeBlastCount = useMemo(() => {
    if (!spotlightNodeId) return 0;
    return fanInByNodeId.get(spotlightNodeId) ?? downstreamNodeSet.size;
  }, [downstreamNodeSet.size, fanInByNodeId, spotlightNodeId]);

  return (
    <div className="relative h-full min-h-[460px] w-full flex-1 overflow-hidden bg-[#08090c] select-none">
      {/* Floating Glassmorphic Micro-HUD Toolbar */}
      <div className="pointer-events-none absolute left-3 right-3 top-3 z-20 flex flex-wrap items-start justify-between gap-2">
        <div className="pointer-events-auto flex max-w-full flex-wrap items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#0d0f14]/85 px-2 py-1.5 shadow-xl shadow-black/40 backdrop-blur-md">
          {/* Segmented Focus Pills */}
          <div
            role="group"
            aria-label="Graph focus mode"
            className="flex flex-wrap items-center gap-1"
          >
            <HudPill
              active={focusMode === 'all'}
              onClick={() => setFocusMode('all')}
              icon={<Layers className="h-3 w-3" />}
              label="All"
              count={graph.nodes.length}
            />
            <HudPill
              active={focusMode === 'vulnerable'}
              onClick={() => setFocusMode('vulnerable')}
              icon={<ShieldAlert className="h-3 w-3 text-[#f43f5e]" />}
              label="Vuln Paths"
              count={vulnPackageCount}
            />
            <HudPill
              active={focusMode === 'chokepoints'}
              onClick={() => setFocusMode('chokepoints')}
              icon={<Crosshair className="h-3 w-3 text-[#eab308]" />}
              label="Chokepoints"
              count={Math.min(15, metrics.chokepoints.length)}
            />
            <HudPill
              active={focusMode === 'direct'}
              onClick={() => setFocusMode('direct')}
              icon={<GitFork className="h-3 w-3 text-[#2dd4bf]" />}
              label="Direct"
              count={directCount}
            />
            <HudPill
              active={focusMode === 'duplicates'}
              onClick={() => setFocusMode('duplicates')}
              icon={<CopyCheck className="h-3 w-3 text-[#f59e0b]" />}
              label="Duplicates"
              count={duplicateNodeIds.size}
            />
          </div>

          <span className="hidden h-4 w-px bg-white/[0.08] sm:inline-block" />

          {/* Inline Search Filter */}
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2 h-3 w-3 text-[#6b7280]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter nodes..."
              aria-label="Filter graph packages or PURL"
              className={`w-36 rounded border border-white/[0.08] bg-[#08090c]/85 py-1.5 pl-6 font-mono text-[11px] text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none sm:w-44 sm:py-1 ${
                searchQuery.trim().length > 0 ? 'pr-12' : 'pr-2.5'
              }`}
            />
            {searchQuery.trim().length > 0 && (
              <div className="absolute right-1 flex items-center gap-1">
                <span className="rounded bg-[#2dd4bf]/15 px-1 py-0.2 font-mono text-[9px] font-medium tabular-nums text-[#2dd4bf]">
                  {searchMatchCount}
                </span>
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear graph search"
                  className="rounded p-0.5 text-[#9ca3af] hover:bg-white/[0.08] hover:text-[#f4f5f7]"
                >
                  <X className="h-3 w-3" />
                </button>
              </div>
            )}
          </div>

          {/* Blast Radius Mode Toggle (when a node is selected) */}
          {selectedNodeId && (
            <>
              <span className="hidden h-4 w-px bg-white/[0.08] sm:inline-block" />
              <button
                type="button"
                onClick={() => setBlastRadiusMode((prev) => !prev)}
                aria-pressed={blastRadiusMode}
                title="Toggle downstream dependents blast radius illumination"
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-1.5 font-mono text-[11px] font-medium tabular-nums transition sm:py-1 ${
                  blastRadiusMode
                    ? 'border-[#f59e0b]/45 bg-[#f59e0b]/15 text-[#fcd34d]'
                    : 'border-white/[0.08] bg-[#08090c]/75 text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
                }`}
              >
                <Flame
                  className={`h-3 w-3 ${
                    blastRadiusMode ? 'text-[#f59e0b]' : 'text-[#9ca3af]'
                  }`}
                />
                <span>Blast Radius</span>
                {activeBlastCount > 0 && (
                  <span className="rounded bg-black/30 px-1 font-mono text-[10px] tabular-nums">
                    {activeBlastCount}
                  </span>
                )}
              </button>
            </>
          )}

          <span className="hidden h-4 w-px bg-white/[0.08] sm:inline-block" />

          {/* Layout Controls: Orientation, Depth, Fit, Minimap */}
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setDirection((d) => (d === 'LR' ? 'TB' : 'LR'))}
              title={`Orientation: ${direction} (click to switch)`}
              className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#08090c]/75 px-2 py-1.5 font-mono text-[11px] text-[#f4f5f7] transition hover:border-white/[0.16] hover:bg-[#181c26] sm:py-1"
            >
              {direction === 'LR' ? (
                <ArrowLeftRight className="h-3 w-3 text-[#2dd4bf]" />
              ) : (
                <ArrowDownUp className="h-3 w-3 text-[#2dd4bf]" />
              )}
              <span>{direction}</span>
            </button>

            <select
              aria-label="Filter maximum dependency depth"
              value={depthFilter === 'all' ? 'all' : String(depthFilter)}
              onChange={(e) => {
                const val = e.target.value;
                setDepthFilter(val === 'all' ? 'all' : Number(val));
              }}
              className="rounded border border-white/[0.08] bg-[#08090c]/85 px-1.5 py-1.5 font-mono text-[11px] tabular-nums text-[#f4f5f7] focus:border-[#2dd4bf]/60 focus:outline-none sm:py-1"
            >
              <option value="all">All depths</option>
              {depthOptions.map((d) => (
                <option key={d} value={String(d)}>
                  ≤ D{d}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => void fitView({ padding: 0.18, duration: 260 })}
              title="Fit graph to viewport"
              className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#08090c]/75 px-2 py-1.5 font-mono text-[11px] text-[#9ca3af] transition hover:border-white/[0.16] hover:bg-[#181c26] hover:text-[#f4f5f7] sm:py-1"
            >
              <Maximize2 className="h-3 w-3" />
              <span className="hidden sm:inline">Fit</span>
            </button>

            <button
              type="button"
              onClick={() => setShowMinimap((m) => !m)}
              aria-pressed={showMinimap}
              title="Toggle minimap"
              className={`inline-flex items-center gap-1 rounded border px-2 py-1.5 font-mono text-[11px] transition sm:py-1 ${
                showMinimap
                  ? 'border-[#2dd4bf]/40 bg-[#2dd4bf]/10 text-[#2dd4bf]'
                  : 'border-white/[0.08] bg-[#08090c]/75 text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
              }`}
            >
              <MapIcon className="h-3 w-3" />
              <span className="hidden md:inline">Map</span>
            </button>
          </div>
        </div>

        {/* Node Cap Pill (when truncated) */}
        {truncatedCount > 0 && (
          <div className="pointer-events-auto flex items-center gap-2 rounded-lg border border-[#eab308]/30 bg-[#0d0f14]/90 px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-[#fde047] backdrop-blur-md">
            <span>
              {visibleNodeIds.size}/{totalCandidateCount} pkgs
            </span>
            <button
              type="button"
              onClick={() => setNodeLimit((n) => n + 100)}
              className="rounded border border-[#eab308]/35 bg-[#eab308]/15 px-1.5 py-0.5 text-[10px] font-medium text-[#fef08a] hover:bg-[#eab308]/25"
            >
              +100
            </button>
          </div>
        )}
      </div>

      {/* Empty Filter / Empty Graph State */}
      {layoutedNodes.length === 0 ? (
        <div className="flex h-full min-h-[460px] flex-col items-center justify-center gap-3 px-6 text-center">
          <AlertOctagon className="h-7 w-7 text-[#6b7280]" />
          {focusMode === 'vulnerable' && findings.length === 0 ? (
            <>
              <p className="font-display text-sm font-medium text-[#f4f5f7]">
                No vulnerability findings loaded
              </p>
              <p className="max-w-sm text-xs text-[#9ca3af]">
                Run <span className="font-mono text-[#f4f5f7]">OSV Scan</span>{' '}
                from the top command bar to map CVE &amp; GHSA attack paths, or
                switch back to all packages.
              </p>
            </>
          ) : (
            <>
              <p className="font-display text-sm font-medium text-[#f4f5f7]">
                No packages match the active graph filter
              </p>
              <p className="text-xs text-[#9ca3af]">
                Clear the search query or reset depth &amp; focus filters.
              </p>
            </>
          )}
          <div className="mt-1 flex flex-wrap justify-center gap-2">
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setDepthFilter('all');
                setFocusMode('all');
              }}
              className="rounded-md bg-[#f4f5f7] px-3 py-1.5 text-xs font-medium text-[#08090c] transition hover:bg-white"
            >
              Show All Packages
            </button>
            {metrics.chokepoints.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setDepthFilter('all');
                  setFocusMode('chokepoints');
                }}
                className="rounded-md border border-white/[0.12] bg-[#12151c] px-3 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:bg-[#181c26]"
              >
                Top Chokepoints
              </button>
            )}
          </div>
        </div>
      ) : (
        <ReactFlow
          nodes={layoutedNodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          onNodeClick={handleNodeClick}
          onNodeMouseEnter={handleNodeMouseEnter}
          onNodeMouseLeave={handleNodeMouseLeave}
          onPaneClick={handlePaneClick}
          fitView
          minZoom={0.12}
          maxZoom={2.2}
          proOptions={{ hideAttribution: false }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={22}
            size={1}
            color="rgba(255, 255, 255, 0.06)"
          />
          <Controls showInteractive={false} position="bottom-left" />
          {showMinimap && (
            <MiniMap
              position="bottom-right"
              pannable
              zoomable
              nodeStrokeWidth={2}
              nodeStrokeColor="rgba(255, 255, 255, 0.16)"
              nodeColor={(node) => {
                const data = node.data as
                  | RootNodeData
                  | PackageNodeData
                  | undefined;
                if (!data) return '#4b5563';
                if (data.kind === 'root') {
                  return data.isSpotlighted ? '#2dd4bf' : '#f4f5f7';
                }
                if (data.isSelected || data.isOnUpstreamPath) {
                  return data.highestSeverity && data.highestSeverity !== 'NONE'
                    ? '#f43f5e'
                    : '#2dd4bf';
                }
                if (data.isOnBlastRadius) return '#f59e0b';
                if (data.highestSeverity && data.highestSeverity !== 'NONE') {
                  return '#f43f5e';
                }
                return '#4b5563';
              }}
              maskColor="rgba(8, 9, 12, 0.72)"
            />
          )}
        </ReactFlow>
      )}

      {/* Bottom-Left Floating Minimal Legend & Canvas Stats */}
      {layoutedNodes.length > 0 && (
        <div className="pointer-events-auto absolute bottom-3 left-13 z-10 flex max-w-[calc(100%-4rem)] flex-wrap items-center gap-2 rounded-lg border border-white/[0.08] bg-[#0d0f14]/85 px-2.5 py-1.5 font-mono text-[11px] tabular-nums text-[#9ca3af] shadow-lg backdrop-blur-md">
          <span className="text-[#f4f5f7]">
            {visibleNodeIds.size} nodes · {flowEdges.length} edges
          </span>

          <span className="hidden items-center gap-2 border-l border-white/[0.08] pl-2 text-[10px] sm:inline-flex">
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-[#2dd4bf]" />
              Direct / Path
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-[#f43f5e]" />
              Vuln
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-[#f59e0b]" />
              Blast
            </span>
          </span>

          {spotlightNodeId && (
            <span className="inline-flex items-center gap-1.5 border-l border-white/[0.08] pl-2 text-[10px]">
              <span
                className={
                  isPathVulnerable ? 'text-[#fda4af]' : 'text-[#2dd4bf]'
                }
              >
                {upstreamHopCount > 0
                  ? `${upstreamHopCount}-hop path`
                  : 'Unreachable'}
              </span>
              {blastRadiusMode && activeBlastCount > 0 && (
                <span className="text-[#fcd34d]">
                  · ↑{activeBlastCount} blast
                </span>
              )}
            </span>
          )}

          {selectedNodeId && (
            <button
              type="button"
              onClick={() => onSelectNode(null)}
              className="inline-flex items-center gap-1 rounded border border-white/[0.12] bg-white/[0.05] px-1.5 py-0.5 text-[10px] font-medium text-[#f4f5f7] transition hover:bg-white/[0.12]"
            >
              <X className="h-2.5 w-2.5" />
              <span>Clear Spotlight</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function HudPill({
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
      aria-pressed={active}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-1.5 text-[11px] font-medium transition sm:py-1 ${
        active
          ? 'border-white/25 bg-[#181c26] text-[#f4f5f7]'
          : 'border-transparent bg-transparent text-[#9ca3af] hover:border-white/[0.08] hover:bg-white/[0.04] hover:text-[#f4f5f7]'
      }`}
    >
      {icon}
      <span>{label}</span>
      <span className="rounded bg-black/35 px-1 py-0.2 font-mono text-[10px] tabular-nums text-[#9ca3af]">
        {count}
      </span>
    </button>
  );
}

export function SupplyChainGraph(props: SupplyChainGraphProps) {
  return (
    <ReactFlowProvider>
      <GraphCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
