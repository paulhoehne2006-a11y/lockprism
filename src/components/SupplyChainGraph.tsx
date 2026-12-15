import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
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
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  useUpdateNodeInternals,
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
import { useT } from '../i18n';
import { Badge, severityToBadgeTone } from './Badge';
import { getHighestSeverity } from './uiHelpers';

export type GraphFocusMode =
  | 'all'
  | 'vulnerable'
  | 'chokepoints'
  | 'direct'
  | 'duplicates';

type LayoutDirection = 'LR' | 'TB';
type DepthFilter = 'all' | number;

const ROOT_NODE_ID = '__lockprism_root__';
const NODE_WIDTH = 232;
const NODE_HEIGHT = 72;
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
        return '#dc4c64';
      case 'HIGH':
        return '#d96b27';
      case 'MEDIUM':
        return '#d99b26';
      case 'LOW':
        return '#64748b';
      default:
        break;
    }
  }
  if (data.isDirect) return '#26b5a4';
  return 'rgba(255, 255, 255, 0.14)';
}

export function RootGraphNode({ data }: NodeProps<RootFlowNode>) {
  const { t } = useT();
  const sourcePos = data.direction === 'LR' ? Position.Right : Position.Bottom;

  return (
    <div
      className={`relative flex h-[72px] w-[232px] flex-col justify-between overflow-hidden rounded-[6px] border bg-[#13161d] px-3 py-2.5 transition-opacity duration-200 ${
        data.isSpotlighted
          ? 'border-white/25 bg-[#191d26]'
          : 'border-white/[0.12]'
      } ${data.isDimmed ? 'opacity-25' : 'opacity-100'}`}
    >
      <span
        aria-hidden="true"
        className="absolute bottom-0 left-0 top-0 w-[3px] bg-[#f3f4f6]"
      />
      <Handle
        type="source"
        position={sourcePos}
        className="!h-1.5 !w-1.5 !border-[#090a0d] !bg-[#f3f4f6]"
      />

      <div className="flex items-center justify-between gap-2 pl-1">
        <span className="text-[11px] font-medium text-[#9ca3af]">
          {t.common.root}
        </span>
        <span className="font-mono text-[10px] text-[#717887] tabular">
          D0 · {data.format}
        </span>
      </div>

      <div className="flex items-baseline justify-between gap-2 pl-1">
        <span className="truncate font-mono text-[12px] font-medium text-[#f3f4f6]">
          {data.label}
        </span>
        <span className="shrink-0 font-mono text-[10px] text-[#9ca3af] tabular">
          v{data.version}
        </span>
      </div>
    </div>
  );
}

export function PackageGraphNode({ data }: NodeProps<PackageFlowNode>) {
  const { t } = useT();
  const targetPos = data.direction === 'LR' ? Position.Left : Position.Top;
  const sourcePos = data.direction === 'LR' ? Position.Right : Position.Bottom;

  const railColor = getStatusRailColor(data);
  const fanInRatio =
    data.maxFanIn > 0
      ? Math.min(100, Math.max(8, Math.round((data.fanIn / data.maxFanIn) * 100)))
      : 0;

  let containerBorder = 'border-white/[0.08] hover:border-white/[0.16]';
  let containerBg = 'bg-[#13161d] hover:bg-[#191d26]';

  if (data.isSelected) {
    containerBorder = 'border-white/35';
    containerBg = 'bg-[#191d26]';
  } else if (data.isOnUpstreamPath) {
    containerBorder = data.isPathVulnerable
      ? 'border-[#dc4c64]/55'
      : 'border-[#26b5a4]/55';
    containerBg = 'bg-[#161a23]';
  } else if (data.isOnBlastRadius) {
    containerBorder = 'border-[#d99b26]/50';
    containerBg = 'bg-[#161a23]';
  }

  return (
    <div
      className={`relative flex h-[72px] w-[232px] cursor-pointer flex-col justify-between overflow-hidden rounded-[6px] border px-3 py-2 transition-opacity duration-200 ${containerBorder} ${containerBg} ${
        data.isDimmed ? 'opacity-25' : 'opacity-100'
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
        className="!h-1.5 !w-1.5 !border-[#090a0d] !bg-[#717887]"
      />
      <Handle
        type="source"
        position={sourcePos}
        className="!h-1.5 !w-1.5 !border-[#090a0d] !bg-[#717887]"
      />

      {/* Row 1: Package name + version */}
      <div className="flex items-center justify-between gap-2 pl-1">
        <span className="min-w-0 truncate font-mono text-[12px] font-medium text-[#f3f4f6]">
          {data.label}
        </span>
        <span className="shrink-0 font-mono text-[10px] text-[#9ca3af] tabular">
          {data.version}
        </span>
      </div>

      {/* Row 2: Metrics + unified badges */}
      <div className="flex items-center justify-between gap-1.5 pl-1">
        <div className="flex min-w-0 items-center gap-1.5 font-mono text-[10px] text-[#717887] tabular">
          <span>D{data.depth >= 0 ? data.depth : '?'}</span>
          <span className="text-white/15">·</span>
          <span
            className="inline-flex items-center gap-1 text-[#9ca3af]"
            title={t.graph.dependentsTooltip(data.fanIn)}
          >
            <span>↑{data.fanIn}</span>
            {data.fanIn > 0 && (
              <span className="inline-block h-1 w-6 overflow-hidden rounded-full bg-white/[0.08]">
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
            <Badge
              tone="warning"
              title={t.graph.duplicateTooltip(data.duplicateCount)}
            >
              {t.common.dup}
            </Badge>
          )}
          {data.isDev && <Badge tone="neutral">{t.common.dev}</Badge>}
          {data.highestSeverity && data.highestSeverity !== 'NONE' && (
            <Badge tone={severityToBadgeTone(data.highestSeverity)} mono>
              {t.severityShort[data.highestSeverity]}
              {data.vulnCount > 1 ? `·${data.vulnCount}` : ''}
            </Badge>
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
    nodesep: 28,
    ranksep: direction === 'LR' ? 88 : 68,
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
  const { t } = useT();
  const { fitView, setCenter } = useReactFlow();
  const [focusMode, setFocusMode] = useState<GraphFocusMode>('all');
  const [direction, setDirection] = useState<LayoutDirection>('LR');
  const [depthFilter, setDepthFilter] = useState<DepthFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [nodeLimit, setNodeLimit] = useState(MAX_RENDERED_NODES);
  const [blastRadiusMode, setBlastRadiusMode] = useState(false);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  // Hidden by default for a clean canvas and to keep bottom-right clear for toasts
  const [showMinimap, setShowMinimap] = useState(false);

  const lastHandledFocusNonceRef = useRef<number>(0);

  const findingsByPurl = useMemo(() => {
    const map = new Map<string, VulnerabilityFinding[]>();
    for (const f of findings) {
      const list = map.get(f.packagePurl);
      if (list) list.push(f);
      else map.set(f.packagePurl, [f]);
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
      for (const id of dup.nodeIds) set.add(id);
    }
    return set;
  }, [metrics.duplicatePackages]);

  const { fanInByNodeId, maxFanIn } = useMemo(() => {
    const map = new Map<string, number>();
    let maxVal = 0;
    for (const cp of metrics.chokepoints) {
      map.set(cp.packageId, cp.transitiveDependents);
      if (cp.transitiveDependents > maxVal) maxVal = cp.transitiveDependents;
    }
    return { fanInByNodeId: map, maxFanIn: maxVal };
  }, [metrics.chokepoints]);

  const nodeById = useMemo(() => {
    const map = new Map<string, PackageNode>();
    for (const n of graph.nodes) map.set(n.id, n);
    return map;
  }, [graph.nodes]);

  const reverseAdj = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const edge of graph.edges) {
      if (edge.from === edge.to) continue;
      const list = map.get(edge.to);
      if (list) list.push(edge.from);
      else map.set(edge.to, [edge.from]);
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
        if (findingsByPurl.has(curr)) pathVuln = true;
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
        for (const hop of path) candidates.add(hop);
      } else {
        candidates.add(id);
      }
    };

    if (focusMode === 'vulnerable') {
      for (const purl of findingsByPurl.keys()) {
        if (nodeById.has(purl)) addPathFor(purl);
      }
    } else if (focusMode === 'chokepoints') {
      for (const cp of metrics.chokepoints.slice(0, 15)) {
        addPathFor(cp.packageId);
      }
    } else if (focusMode === 'direct') {
      for (const n of graph.nodes) {
        if (n.isDirect) candidates.add(n.id);
      }
    } else if (focusMode === 'duplicates') {
      for (const id of duplicateNodeIds) {
        if (nodeById.has(id)) addPathFor(id);
      }
    } else {
      for (const n of graph.nodes) candidates.add(n.id);
    }

    if (blastRadiusMode && selectedNodeId && nodeById.has(selectedNodeId)) {
      for (const id of downstreamNodeSet) candidates.add(id);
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
    if (
      selectedNodeId &&
      nodeById.has(selectedNodeId) &&
      !capped.includes(selectedNodeId)
    ) {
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
          stroke = isPathVulnerable ? '#dc4c64' : '#26b5a4';
        } else if (onDownstream) {
          stroke = '#d99b26';
        }

        rawEdges.push({
          id: edgeId,
          source: ROOT_NODE_ID,
          target: pkg.id,
          animated: isActiveEdge,
          className: isActiveEdge ? 'lp-edge-animated' : undefined,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 12,
            height: 12,
            color: stroke,
          },
          style: {
            stroke,
            strokeWidth: isActiveEdge ? 1.8 : 1.1,
            strokeDasharray: isActiveEdge ? '6 4' : undefined,
            opacity: hasSpotlight && !isActiveEdge ? 0.18 : 1,
            transition: 'opacity 180ms ease',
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
        ? 'rgba(255, 255, 255, 0.08)'
        : 'rgba(255, 255, 255, 0.14)';

      if (onUpstream) {
        stroke = isPathVulnerable ? '#dc4c64' : '#26b5a4';
      } else if (onDownstream) {
        stroke = '#d99b26';
      } else if (!hasSpotlight && findingsByPurl.has(edge.to)) {
        stroke = 'rgba(220, 76, 100, 0.35)';
      }

      rawEdges.push({
        id: edgeId,
        source: edge.from,
        target: edge.to,
        animated: isActiveEdge,
        className: isActiveEdge ? 'lp-edge-animated' : undefined,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 12,
          height: 12,
          color: stroke,
        },
        style: {
          stroke,
          strokeWidth: isActiveEdge ? 1.8 : 1.1,
          strokeDasharray: isActiveEdge
            ? '6 4'
            : edge.isDev
              ? '3 3'
              : undefined,
          opacity: hasSpotlight && !isActiveEdge ? 0.18 : 1,
          transition: 'opacity 180ms ease',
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

  // Structural identity of the current layout: changes only when the set of
  // visible nodes or the direction changes, not on hover/selection styling.
  const layoutKey = useMemo(
    () => `${direction}|${layoutedNodes.map((n) => n.id).join(',')}`,
    [direction, layoutedNodes],
  );

  // Nodes live in React Flow state so users can drag them and React Flow can
  // keep measured sizes. Styling updates (hover, selection) keep the current
  // positions; a structural change resets to the fresh dagre layout.
  const [nodes, setNodes, onNodesChange] = useNodesState<LockPrismFlowNode>(layoutedNodes);
  const appliedLayoutKeyRef = useRef(layoutKey);
  // Layout key of the nodes currently held in React Flow state. Fitting waits
  // until this catches up, so it never measures the previous layout.
  const [nodesLayoutKey, setNodesLayoutKey] = useState(layoutKey);
  useEffect(() => {
    const structural = appliedLayoutKeyRef.current !== layoutKey;
    appliedLayoutKeyRef.current = layoutKey;
    setNodesLayoutKey(layoutKey);
    setNodes((prev) => {
      if (structural) return layoutedNodes;
      const prevById = new Map(prev.map((n) => [n.id, n]));
      return layoutedNodes.map((n) => {
        const p = prevById.get(n.id);
        return p ? { ...n, position: p.position, measured: p.measured } : n;
      });
    });
  }, [layoutKey, layoutedNodes, setNodes]);

  const updateNodeInternals = useUpdateNodeInternals();
  const nodesInitialized = useNodesInitialized();

  // Re-fit only when the layout structure changes (filters, depth, direction,
  // new graph) and after React Flow has measured the nodes, never on a plain
  // selection change, which previously made the canvas jump.
  const fittedLayoutKeyRef = useRef<string | null>(null);
  useEffect(() => {
    if (layoutedNodes.length === 0 || !nodesInitialized) return;
    if (nodesLayoutKey !== layoutKey) return;
    if (fittedLayoutKeyRef.current === layoutKey) return;
    if (
      focusRequestNonce > 0 &&
      focusRequestNonce !== lastHandledFocusNonceRef.current &&
      selectedNodeId
    ) {
      return;
    }
    // Handles move between Right and Bottom when the direction flips.
    updateNodeInternals(layoutedNodes.map((n) => n.id));
    let raf2 = 0;
    const raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        // Marked only once the fit really runs: a re-measure in between
        // cancels this frame and the effect schedules it again.
        fittedLayoutKeyRef.current = layoutKey;
        void fitView({ padding: 0.18, maxZoom: 1.1, duration: 220 });
      });
    });
    return () => {
      window.cancelAnimationFrame(raf1);
      window.cancelAnimationFrame(raf2);
    };
  }, [
    fitView,
    focusRequestNonce,
    layoutKey,
    layoutedNodes,
    nodesInitialized,
    nodesLayoutKey,
    selectedNodeId,
    updateNodeInternals,
  ]);

  useEffect(() => {
    if (!selectedNodeId) return;
    if (focusRequestNonce === lastHandledFocusNonceRef.current) return;

    const target = layoutedNodesRef.current.find((n) => n.id === selectedNodeId);
    if (!target) return;

    lastHandledFocusNonceRef.current = focusRequestNonce;
    const timer = window.setTimeout(() => {
      void setCenter(
        target.position.x + NODE_WIDTH / 2,
        target.position.y + NODE_HEIGHT / 2,
        { zoom: 1.05, duration: 360 },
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
    for (let d = 1; d <= ceiling; d++) opts.push(d);
    return opts;
  }, [metrics.maxDepth]);

  const activeBlastCount = useMemo(() => {
    if (!spotlightNodeId) return 0;
    return fanInByNodeId.get(spotlightNodeId) ?? downstreamNodeSet.size;
  }, [downstreamNodeSet.size, fanInByNodeId, spotlightNodeId]);

  return (
    <div className="relative h-full min-h-[460px] w-full flex-1 select-none overflow-hidden bg-[#090a0d]">
      {/* Floating Toolbar */}
      <div className="pointer-events-none absolute left-3 right-3 top-3 z-20 flex flex-wrap items-start justify-between gap-2">
        <div className="pointer-events-auto flex max-w-full flex-wrap items-center gap-1 rounded-[8px] border border-white/[0.08] bg-[#0e1015]/95 p-1 shadow-lg shadow-black/50 backdrop-blur-md">
          <div
            role="group"
            aria-label={t.graph.toolbarAria}
            className="flex flex-wrap items-center gap-0.5"
          >
            <ToolbarFilterButton
              active={focusMode === 'all'}
              onClick={() => setFocusMode('all')}
              icon={<Layers className="h-3.5 w-3.5" />}
              label={t.graph.filterAll}
              count={graph.nodes.length}
            />
            <ToolbarFilterButton
              active={focusMode === 'vulnerable'}
              onClick={() => setFocusMode('vulnerable')}
              icon={
                <ShieldAlert
                  className={`h-3.5 w-3.5 ${
                    vulnPackageCount > 0 ? 'text-[#dc4c64]' : ''
                  }`}
                />
              }
              label={t.graph.filterVulnerable}
              count={vulnPackageCount}
            />
            <ToolbarFilterButton
              active={focusMode === 'chokepoints'}
              onClick={() => setFocusMode('chokepoints')}
              icon={<Crosshair className="h-3.5 w-3.5" />}
              label={t.graph.filterChokepoints}
              count={Math.min(15, metrics.chokepoints.length)}
            />
            <ToolbarFilterButton
              active={focusMode === 'direct'}
              onClick={() => setFocusMode('direct')}
              icon={<GitFork className="h-3.5 w-3.5" />}
              label={t.graph.filterDirect}
              count={directCount}
            />
            <ToolbarFilterButton
              active={focusMode === 'duplicates'}
              onClick={() => setFocusMode('duplicates')}
              icon={<CopyCheck className="h-3.5 w-3.5" />}
              label={t.graph.filterDuplicates}
              count={duplicateNodeIds.size}
            />
          </div>

          <span className="mx-0.5 hidden h-4 w-px bg-white/[0.08] sm:inline-block" />

          {/* Search */}
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[#717887]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t.graph.searchPlaceholder}
              aria-label={t.graph.searchAria}
              data-focus-ring="inset"
              className={`h-7 w-36 rounded-[6px] border border-white/[0.08] bg-[#090a0d] pl-7 font-mono text-xs text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] focus:border-[#26b5a4] sm:w-44 ${
                searchQuery.trim().length > 0 ? 'pr-12' : 'pr-2.5'
              }`}
            />
            {searchQuery.trim().length > 0 && (
              <div className="absolute right-1.5 flex items-center gap-1">
                <span className="font-mono text-[10px] text-[#62d4c5] tabular">
                  {searchMatchCount}
                </span>
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label={t.graph.searchClearAria}
                  className="rounded-[4px] p-0.5 text-[#9ca3af] hover:bg-white/[0.08] hover:text-[#f3f4f6]"
                >
                  <X className="h-3 w-3" />
                </button>
              </div>
            )}
          </div>

          {/* Impact Mode Toggle */}
          {selectedNodeId && (
            <>
              <span className="mx-0.5 hidden h-4 w-px bg-white/[0.08] sm:inline-block" />
              <button
                type="button"
                onClick={() => setBlastRadiusMode((prev) => !prev)}
                aria-pressed={blastRadiusMode}
                title={t.graph.blastRadiusTitle}
                className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2 text-xs font-medium transition tabular ${
                  blastRadiusMode
                    ? 'border-[#d99b26]/40 bg-[#d99b26]/10 text-[#e8be6b]'
                    : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
                }`}
              >
                <Flame className="h-3.5 w-3.5" />
                <span>{t.graph.blastRadius}</span>
                {activeBlastCount > 0 && (
                  <span className="font-mono text-[10px] tabular">
                    {activeBlastCount}
                  </span>
                )}
              </button>
            </>
          )}

          <span className="mx-0.5 hidden h-4 w-px bg-white/[0.08] sm:inline-block" />

          {/* Layout Controls */}
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setDirection((d) => (d === 'LR' ? 'TB' : 'LR'))}
              title={t.graph.orientationTitle(direction)}
              aria-label={t.graph.orientationTitle(direction)}
              className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]"
            >
              {direction === 'LR' ? (
                <ArrowLeftRight className="h-3.5 w-3.5 text-[#9ca3af]" />
              ) : (
                <ArrowDownUp className="h-3.5 w-3.5 text-[#9ca3af]" />
              )}
              <span className="font-mono text-[11px]">{direction}</span>
            </button>

            <select
              aria-label={t.graph.depthAria}
              data-focus-ring="inset"
              value={depthFilter === 'all' ? 'all' : String(depthFilter)}
              onChange={(e) => {
                const val = e.target.value;
                setDepthFilter(val === 'all' ? 'all' : Number(val));
              }}
              className="h-7 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2 text-xs text-[#d1d5db] focus:border-[#26b5a4] tabular"
            >
              <option value="all">{t.graph.allDepths}</option>
              {depthOptions.map((d) => (
                <option key={d} value={String(d)}>
                  ≤ D{d}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => void fitView({ padding: 0.18, maxZoom: 1.1, duration: 240 })}
              title={t.graph.fitTitle}
              aria-label={t.graph.fitTitle}
              className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]"
            >
              <Maximize2 className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{t.graph.fitLabel}</span>
            </button>

            <button
              type="button"
              onClick={() => setShowMinimap((m) => !m)}
              aria-pressed={showMinimap}
              title={t.graph.mapTitle}
              aria-label={t.graph.mapTitle}
              className={`inline-flex h-7 items-center gap-1 rounded-[6px] border px-2 text-xs font-medium transition ${
                showMinimap
                  ? 'border-[#26b5a4]/35 bg-[#26b5a4]/10 text-[#62d4c5]'
                  : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
              }`}
            >
              <MapIcon className="h-3.5 w-3.5" />
              <span className="hidden md:inline">{t.graph.mapLabel}</span>
            </button>
          </div>
        </div>

        {truncatedCount > 0 && (
          <div className="pointer-events-auto flex h-9 items-center gap-2 rounded-[8px] border border-[#d99b26]/30 bg-[#0e1015]/95 px-2.5 text-xs text-[#e8be6b] backdrop-blur-md tabular">
            <span>
              {t.graph.truncatedCount(visibleNodeIds.size, totalCandidateCount)}
            </span>
            <button
              type="button"
              onClick={() => setNodeLimit((n) => n + 100)}
              className="inline-flex h-6 items-center rounded-[4px] border border-[#d99b26]/35 bg-[#d99b26]/10 px-1.5 font-mono text-[10px] font-medium text-[#e8be6b] hover:bg-[#d99b26]/20"
            >
              {t.graph.loadMore}
            </button>
          </div>
        )}
      </div>

      {/* Empty State or Canvas */}
      {layoutedNodes.length === 0 ? (
        <div className="flex h-full min-h-[460px] flex-col items-center justify-center gap-3 px-6 text-center">
          <AlertOctagon className="h-6 w-6 text-[#717887]" />
          {focusMode === 'vulnerable' && findings.length === 0 ? (
            <>
              <p className="text-sm font-medium text-[#f3f4f6]">
                {t.graph.emptyNoFindingsTitle}
              </p>
              <p className="max-w-sm text-xs leading-relaxed text-[#9ca3af]">
                {t.graph.emptyNoFindingsBodyBefore}
                <span className="font-medium text-[#f3f4f6]">
                  {t.header.osvScanLabel}
                </span>
                {t.graph.emptyNoFindingsBodyAfter}
              </p>
            </>
          ) : (
            <>
              <p className="text-sm font-medium text-[#f3f4f6]">
                {t.graph.emptyFilteredTitle}
              </p>
              <p className="text-xs text-[#9ca3af]">
                {t.graph.emptyFilteredBody}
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
              className="h-8 rounded-[6px] bg-[#f3f4f6] px-3 text-xs font-medium text-[#090a0d] transition hover:bg-white"
            >
              {t.graph.showAllButton}
            </button>
            {metrics.chokepoints.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setDepthFilter('all');
                  setFocusMode('chokepoints');
                }}
                className="h-8 rounded-[6px] border border-white/[0.12] bg-[#13161d] px-3 text-xs font-medium text-[#f3f4f6] transition hover:bg-[#191d26]"
              >
                {t.graph.showHighImpactButton}
              </button>
            )}
          </div>
        </div>
      ) : (
        <ReactFlow
          nodes={nodes}
          onNodesChange={onNodesChange}
          nodesConnectable={false}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          onNodeClick={handleNodeClick}
          onNodeMouseEnter={handleNodeMouseEnter}
          onNodeMouseLeave={handleNodeMouseLeave}
          onPaneClick={handlePaneClick}
          fitView
          fitViewOptions={{ padding: 0.18, maxZoom: 1.1 }}
          minZoom={0.12}
          maxZoom={2.2}
          proOptions={{ hideAttribution: false }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={24}
            size={1}
            color="rgba(255, 255, 255, 0.05)"
          />
          <Controls showInteractive={false} position="bottom-left" />
          {showMinimap && (
            <MiniMap
              position="bottom-right"
              ariaLabel={t.graph.minimapAria}
              pannable
              zoomable
              bgColor="#0e1015"
              maskColor="rgba(6, 7, 10, 0.76)"
              maskStrokeColor="rgba(38, 181, 164, 0.45)"
              maskStrokeWidth={1}
              nodeBorderRadius={2}
              nodeStrokeWidth={1}
              nodeStrokeColor="rgba(255, 255, 255, 0.14)"
              style={{ width: 176, height: 112, marginBottom: 22 }}
              nodeColor={(node) => {
                const data = node.data as
                  | RootNodeData
                  | PackageNodeData
                  | undefined;
                if (!data) return '#2d3340';
                if (data.kind === 'root') {
                  return data.isSpotlighted ? '#26b5a4' : '#e5e7eb';
                }
                if (data.isSelected || data.isOnUpstreamPath) {
                  return data.highestSeverity && data.highestSeverity !== 'NONE'
                    ? '#dc4c64'
                    : '#26b5a4';
                }
                if (data.isOnBlastRadius) return '#d99b26';
                if (data.highestSeverity && data.highestSeverity !== 'NONE') {
                  return '#dc4c64';
                }
                if (data.isDirect) return '#245954';
                return '#2d3340';
              }}
            />
          )}
        </ReactFlow>
      )}

      {/* Bottom-Left Compact Legend aligned with Controls */}
      {layoutedNodes.length > 0 && (
        <div className="pointer-events-auto absolute bottom-[15px] left-[54px] z-10 flex min-h-7 max-w-[calc(100%-4.5rem)] flex-wrap items-center gap-2.5 rounded-[6px] border border-white/[0.08] bg-[#0e1015]/95 px-2.5 py-1 text-[11px] text-[#9ca3af] shadow-md shadow-black/40 backdrop-blur-md tabular">
          <span className="text-[#d1d5db]">
            {t.graph.stats(visibleNodeIds.size, flowEdges.length)}
          </span>

          <span className="hidden items-center gap-2.5 border-l border-white/[0.08] pl-2.5 sm:inline-flex">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-[#26b5a4]" />
              {t.graph.legendDirect}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-[#dc4c64]" />
              {t.graph.legendVuln}
            </span>
            {blastRadiusMode && (
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-[#d99b26]" />
                {t.graph.legendImpact}
              </span>
            )}
          </span>

          {spotlightNodeId && (
            <span className="inline-flex items-center gap-1.5 border-l border-white/[0.08] pl-2.5">
              <span
                className={
                  isPathVulnerable ? 'text-[#f18f9f]' : 'text-[#62d4c5]'
                }
              >
                {upstreamHopCount > 0
                  ? t.graph.hopPath(upstreamHopCount)
                  : t.common.unreachable}
              </span>
              {blastRadiusMode && activeBlastCount > 0 && (
                <span className="text-[#e8be6b]">
                  · {t.graph.impactCount(activeBlastCount)}
                </span>
              )}
            </span>
          )}

          {selectedNodeId && (
            <button
              type="button"
              onClick={() => onSelectNode(null)}
              className="inline-flex h-5 items-center gap-1 rounded-[4px] border border-white/[0.1] bg-white/[0.04] px-1.5 text-[10px] font-medium text-[#d1d5db] transition hover:bg-white/[0.1] hover:text-[#f3f4f6]"
            >
              <X className="h-2.5 w-2.5" />
              <span>{t.graph.clearSelection}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function ToolbarFilterButton({
  active,
  onClick,
  icon,
  label,
  count,
}: {
  active: boolean;
  onClick: () => void;
  icon: ReactNode;
  label: string;
  count: number;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] px-2 text-xs font-medium transition ${
        active
          ? 'bg-[#191d26] text-[#f3f4f6]'
          : 'text-[#9ca3af] hover:bg-white/[0.04] hover:text-[#f3f4f6]'
      }`}
    >
      <span className={active ? 'text-[#d1d5db]' : 'text-[#717887]'}>
        {icon}
      </span>
      <span>{label}</span>
      <span
        className={`font-mono text-[10px] tabular ${
          active ? 'text-[#d1d5db]' : 'text-[#717887]'
        }`}
      >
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
