import type {
  ChokepointMetric,
  DependencyGraph,
  DuplicatePackageGroup,
  GraphMetrics,
  PackageNode,
} from '../types';

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareStringArrays(a: string[], b: string[]): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const cmp = compareStrings(a[i]!, b[i]!);
    if (cmp !== 0) return cmp;
  }
  return a.length - b.length;
}

function canonicalizeCycle(cycle: string[]): string[] {
  if (cycle.length <= 1) {
    return [...cycle];
  }
  let minIdx = 0;
  for (let i = 1; i < cycle.length; i++) {
    if (compareStrings(cycle[i]!, cycle[minIdx]!) < 0) {
      minIdx = i;
    }
  }
  return [...cycle.slice(minIdx), ...cycle.slice(0, minIdx)];
}

/**
 * Computes deterministic, cycle-safe dependency graph metrics:
 * - Shortest root-to-package attack paths and depths via BFS
 * - Elementary cycle detection via iterative 3-color DFS
 * - Transitive fan-in chokepoint blast radius via reverse-edge traversal
 * - Multi-version duplicate package groups
 */
export function analyzeGraph(graph: DependencyGraph): GraphMetrics {
  const nodeMap = new Map<string, PackageNode>();
  for (const node of graph.nodes) {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, node);
    }
  }

  const adjSets = new Map<string, Set<string>>();
  const revAdjNoSelfSets = new Map<string, Set<string>>();

  for (const id of nodeMap.keys()) {
    adjSets.set(id, new Set<string>());
    revAdjNoSelfSets.set(id, new Set<string>());
  }

  for (const edge of graph.edges) {
    if (!nodeMap.has(edge.from) || !nodeMap.has(edge.to)) {
      continue;
    }
    adjSets.get(edge.from)!.add(edge.to);
    if (edge.from !== edge.to) {
      revAdjNoSelfSets.get(edge.to)!.add(edge.from);
    }
  }

  const sortedNodeIds = Array.from(nodeMap.keys()).sort(compareStrings);
  const adj = new Map<string, string[]>();
  const revAdjNoSelf = new Map<string, string[]>();

  for (const id of sortedNodeIds) {
    adj.set(id, Array.from(adjSets.get(id)!).sort(compareStrings));
    revAdjNoSelf.set(id, Array.from(revAdjNoSelfSets.get(id)!).sort(compareStrings));
  }

  // 1. Cycle-safe BFS shortest paths from direct dependencies (fallback: in-degree-0 nodes)
  const explicitDirectIds = sortedNodeIds.filter((id) => nodeMap.get(id)!.isDirect);
  const rootIds =
    explicitDirectIds.length > 0
      ? explicitDirectIds
      : sortedNodeIds.filter((id) => revAdjNoSelf.get(id)!.length === 0);

  const depthsByNode: Record<string, number> = {};
  const attackPathsByNode: Record<string, string[]> = {};
  const queue: string[] = [];

  for (const rootId of rootIds) {
    depthsByNode[rootId] = 1;
    attackPathsByNode[rootId] = [rootId];
    queue.push(rootId);
  }

  let queueHead = 0;
  while (queueHead < queue.length) {
    const u = queue[queueHead++]!;
    const uDepth = depthsByNode[u]!;
    const uPath = attackPathsByNode[u]!;
    const neighbors = adj.get(u) ?? [];

    for (const v of neighbors) {
      if (depthsByNode[v] === undefined) {
        depthsByNode[v] = uDepth + 1;
        attackPathsByNode[v] = [...uPath, v];
        queue.push(v);
      }
    }
  }

  let maxDepth = 0;
  for (const id of sortedNodeIds) {
    const d = depthsByNode[id];
    if (d === undefined) {
      depthsByNode[id] = -1;
    } else if (d > maxDepth) {
      maxDepth = d;
    }
  }

  // 2. Deterministic iterative 3-color DFS cycle detection
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const stackIndex = new Map<string, number>();
  const seenCycleKeys = new Set<string>();
  const cyclesDetected: string[][] = [];

  interface DfsFrame {
    nodeId: string;
    neighbors: string[];
    nextIdx: number;
  }

  for (const startId of sortedNodeIds) {
    if ((color.get(startId) ?? 0) !== 0) {
      continue;
    }

    color.set(startId, 1);
    stackIndex.set(startId, stack.length);
    stack.push(startId);

    const frames: DfsFrame[] = [
      { nodeId: startId, neighbors: adj.get(startId) ?? [], nextIdx: 0 },
    ];

    while (frames.length > 0) {
      const top = frames[frames.length - 1]!;
      if (top.nextIdx < top.neighbors.length) {
        const v = top.neighbors[top.nextIdx++]!;
        const vColor = color.get(v) ?? 0;

        if (vColor === 0) {
          color.set(v, 1);
          stackIndex.set(v, stack.length);
          stack.push(v);
          frames.push({ nodeId: v, neighbors: adj.get(v) ?? [], nextIdx: 0 });
        } else if (vColor === 1) {
          const idx = stackIndex.get(v);
          if (idx !== undefined) {
            const rawCycle = stack.slice(idx);
            const canonical = canonicalizeCycle(rawCycle);
            const key = canonical.join('\0');
            if (!seenCycleKeys.has(key)) {
              seenCycleKeys.add(key);
              cyclesDetected.push(canonical);
            }
          }
        }
      } else {
        frames.pop();
        stack.pop();
        stackIndex.delete(top.nodeId);
        color.set(top.nodeId, 2);
      }
    }
  }

  cyclesDetected.sort(compareStringArrays);

  // 3. Transitive fan-in (chokepoints / blast radius)
  const chokepoints: ChokepointMetric[] = [];
  for (const targetId of sortedNodeIds) {
    const node = nodeMap.get(targetId)!;
    const directParents = revAdjNoSelf.get(targetId) ?? [];
    const directDependents = directParents.length;

    const visited = new Set<string>([targetId]);
    const revQueue: string[] = [...directParents];
    for (const p of directParents) {
      visited.add(p);
    }

    let revHead = 0;
    while (revHead < revQueue.length) {
      const curr = revQueue[revHead++]!;
      const currParents = revAdjNoSelf.get(curr) ?? [];
      for (const p of currParents) {
        if (!visited.has(p)) {
          visited.add(p);
          revQueue.push(p);
        }
      }
    }

    // Subtract 1 to exclude targetId itself
    const transitiveDependents = visited.size - 1;

    chokepoints.push({
      packageId: targetId,
      name: node.name,
      version: node.version,
      transitiveDependents,
      directDependents,
      depth: depthsByNode[targetId] ?? -1,
    });
  }

  chokepoints.sort((a, b) => {
    if (b.transitiveDependents !== a.transitiveDependents) {
      return b.transitiveDependents - a.transitiveDependents;
    }
    if (b.directDependents !== a.directDependents) {
      return b.directDependents - a.directDependents;
    }
    return compareStrings(a.packageId, b.packageId);
  });

  // 4. Duplicate packages grouped by ecosystem + name
  const dupGroups = new Map<
    string,
    { ecosystem: PackageNode['ecosystem']; name: string; versions: Set<string>; nodeIds: Set<string> }
  >();

  for (const id of sortedNodeIds) {
    const node = nodeMap.get(id)!;
    const key = `${node.ecosystem}\0${node.name}`;
    let group = dupGroups.get(key);
    if (!group) {
      group = {
        ecosystem: node.ecosystem,
        name: node.name,
        versions: new Set<string>(),
        nodeIds: new Set<string>(),
      };
      dupGroups.set(key, group);
    }
    group.versions.add(node.version);
    group.nodeIds.add(node.id);
  }

  const duplicatePackages: DuplicatePackageGroup[] = [];
  for (const group of dupGroups.values()) {
    if (group.versions.size >= 2) {
      duplicatePackages.push({
        name: group.name,
        ecosystem: group.ecosystem,
        versions: Array.from(group.versions).sort(compareStrings),
        nodeIds: Array.from(group.nodeIds).sort(compareStrings),
      });
    }
  }

  duplicatePackages.sort((a, b) => {
    const ecoCmp = compareStrings(a.ecosystem, b.ecosystem);
    if (ecoCmp !== 0) return ecoCmp;
    return compareStrings(a.name, b.name);
  });

  return {
    attackPathsByNode,
    chokepoints,
    duplicatePackages,
    maxDepth,
    cyclesDetected,
    depthsByNode,
  };
}

/**
 * Returns a non-mutated copy of `graph` enriched with computed BFS depths and detected cycles,
 * alongside the full `GraphMetrics` summary.
 */
export function enrichGraphWithMetrics(graph: DependencyGraph): {
  graph: DependencyGraph;
  metrics: GraphMetrics;
} {
  const metrics = analyzeGraph(graph);
  const enrichedGraph: DependencyGraph = {
    ...graph,
    nodes: graph.nodes.map((node) => ({
      ...node,
      depth: metrics.depthsByNode[node.id] ?? -1,
    })),
    edges: graph.edges.map((edge) => ({ ...edge })),
    parseWarnings: [...graph.parseWarnings],
    cyclesDetected: metrics.cyclesDetected.map((cycle) => [...cycle]),
  };

  return {
    graph: enrichedGraph,
    metrics,
  };
}
