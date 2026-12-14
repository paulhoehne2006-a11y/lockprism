import type { DependencyEdge, PackageNode } from '../types';

export interface IntegrityClassification {
  integritySha512?: string;
  checksumOther?: string;
}

/**
 * Classifies an SRI integrity string (or space-separated SRI digests) into
 * `integritySha512` and `checksumOther`. Never fabricates SHA-512.
 */
export function classifyIntegrity(integrity: unknown): IntegrityClassification {
  if (typeof integrity !== 'string') {
    return {};
  }
  const tokens = integrity
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 0);

  if (tokens.length === 0) {
    return {};
  }

  let integritySha512: string | undefined;
  const others: string[] = [];

  for (const token of tokens) {
    if (token.toLowerCase().startsWith('sha512-')) {
      integritySha512 = integritySha512 ?? token;
    } else {
      others.push(token);
    }
  }

  return {
    integritySha512,
    checksumOther: others.length > 0 ? others.join(' ') : undefined,
  };
}

/**
 * Extracts a distribution archive filename (e.g. `lodash-4.17.15.tgz`) from a
 * registry tarball URL when determinable.
 */
export function extractFilenameFromUrl(url: unknown): string | undefined {
  if (typeof url !== 'string') {
    return undefined;
  }
  const trimmed = url.trim();
  if (!trimmed) {
    return undefined;
  }

  const withoutQuery = trimmed.split(/[?#]/)[0] ?? '';
  const schemeIdx = withoutQuery.indexOf('://');
  if (schemeIdx !== -1) {
    const afterHostSlash = withoutQuery.indexOf('/', schemeIdx + 3);
    if (afterHostSlash === -1) {
      return undefined;
    }
  }

  const lastSegment = withoutQuery.split('/').pop() ?? '';
  if (!lastSegment || !lastSegment.includes('.')) {
    return undefined;
  }
  return lastSegment;
}

/**
 * Populates `node.depth` via BFS starting from `isDirect === true` nodes (`depth = 1`,
 * unreachable = `-1`) and detects directed cycles in the dependency graph.
 */
export function populateBfsDepthsAndDetectCycles(
  nodes: PackageNode[],
  edges: DependencyEdge[],
): string[][] {
  const nodeMap = new Map<string, PackageNode>();
  const adjacency = new Map<string, string[]>();

  for (const node of nodes) {
    node.depth = node.isDirect ? 1 : -1;
    nodeMap.set(node.id, node);
    adjacency.set(node.id, []);
  }

  for (const edge of edges) {
    if (!nodeMap.has(edge.from) || !nodeMap.has(edge.to)) {
      continue;
    }
    const list = adjacency.get(edge.from);
    if (list) {
      list.push(edge.to);
    }
  }

  for (const list of adjacency.values()) {
    list.sort();
  }

  // BFS for shortest hop distance from direct dependencies
  const queue: string[] = [];
  for (const node of nodes) {
    if (node.isDirect) {
      queue.push(node.id);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const currentId = queue[head++];
    if (currentId === undefined) continue;
    const currentNode = nodeMap.get(currentId);
    if (!currentNode) continue;

    const neighbors = adjacency.get(currentId) ?? [];
    for (const nextId of neighbors) {
      const nextNode = nodeMap.get(nextId);
      if (nextNode && nextNode.depth === -1) {
        nextNode.depth = currentNode.depth + 1;
        queue.push(nextId);
      }
    }
  }

  // 3-color DFS for cycle detection (0 = unvisited, 1 = visiting, 2 = visited)
  const color = new Map<string, 0 | 1 | 2>();
  for (const node of nodes) {
    color.set(node.id, 0);
  }

  const stack: string[] = [];
  const stackIndex = new Map<string, number>();
  const cyclesDetected: string[][] = [];
  const seenCycleKeys = new Set<string>();
  const MAX_RECORDED_CYCLES = 50;

  const recordCycle = (backTargetId: string): void => {
    if (cyclesDetected.length >= MAX_RECORDED_CYCLES) return;
    const startIdx = stackIndex.get(backTargetId);
    if (startIdx === undefined) return;
    const cycleSlice = stack.slice(startIdx);
    const cycle = [...cycleSlice, backTargetId];
    // Canonicalize rotation for deduplication
    const minElem = [...cycleSlice].sort()[0] ?? '';
    const rotIdx = cycleSlice.indexOf(minElem);
    const canonical =
      rotIdx >= 0
        ? [...cycleSlice.slice(rotIdx), ...cycleSlice.slice(0, rotIdx)].join('->')
        : cycleSlice.join('->');
    if (!seenCycleKeys.has(canonical)) {
      seenCycleKeys.add(canonical);
      cyclesDetected.push(cycle);
    }
  };

  // Iterative DFS: lockfiles are untrusted input, so recursion depth must not depend on graph depth.
  const visit = (startId: string): void => {
    interface Frame {
      id: string;
      neighbors: string[];
      next: number;
    }
    const enter = (id: string): Frame => {
      color.set(id, 1);
      stackIndex.set(id, stack.length);
      stack.push(id);
      return { id, neighbors: adjacency.get(id) ?? [], next: 0 };
    };
    const frames: Frame[] = [enter(startId)];
    while (frames.length > 0) {
      const top = frames[frames.length - 1]!;
      if (top.next < top.neighbors.length) {
        const nextId = top.neighbors[top.next++]!;
        const nextColor = color.get(nextId);
        if (nextColor === 1) {
          recordCycle(nextId);
        } else if (nextColor === 0) {
          frames.push(enter(nextId));
        }
      } else {
        frames.pop();
        stack.pop();
        stackIndex.delete(top.id);
        color.set(top.id, 2);
      }
    }
  };

  // Visit direct dependencies first, then remaining nodes deterministically
  const orderedIds = [
    ...nodes.filter((n) => n.isDirect).map((n) => n.id),
    ...nodes.filter((n) => !n.isDirect).map((n) => n.id),
  ];

  for (const id of orderedIds) {
    if (color.get(id) === 0) {
      visit(id);
    }
  }

  return cyclesDetected;
}
