import { describe, expect, it } from 'vitest';
import { analyzeGraph, enrichGraphWithMetrics } from '../src/core/graph/graphMetrics';
import type { DependencyEdge, DependencyGraph, PackageNode } from '../src/core/types';

function makeNode(
  name: string,
  version: string,
  overrides: Partial<PackageNode> = {},
): PackageNode {
  const ecosystem = overrides.ecosystem ?? 'npm';
  const id =
    overrides.id ??
    (ecosystem === 'Cargo' ? `pkg:cargo/${name}@${version}` : `pkg:npm/${name}@${version}`);
  return {
    id,
    name,
    version,
    ecosystem,
    isDirect: false,
    isDev: false,
    depth: -1,
    ...overrides,
  };
}

function makeGraph(nodes: PackageNode[], edges: DependencyEdge[]): DependencyGraph {
  return {
    rootName: 'test-root',
    rootVersion: '1.0.0',
    format: 'npm-v3',
    nodes,
    edges,
    parseWarnings: [],
    cyclesDetected: [],
  };
}

describe('graphMetrics', () => {
  it('terminates cleanly and reports 2-node (A<->B) and 3-node (A->B->C->A) cycles', () => {
    const a = makeNode('pkg-a', '1.0.0', { isDirect: true });
    const b = makeNode('pkg-b', '1.0.0');
    const twoNodeGraph = makeGraph(
      [a, b],
      [
        { from: a.id, to: b.id, isDev: false },
        { from: b.id, to: a.id, isDev: false },
      ],
    );

    const twoMetrics = analyzeGraph(twoNodeGraph);
    expect(twoMetrics.cyclesDetected.length).toBeGreaterThanOrEqual(1);
    expect(
      twoMetrics.cyclesDetected.some((c) => c.includes(a.id) && c.includes(b.id)),
    ).toBe(true);
    expect(twoMetrics.depthsByNode[a.id]).toBe(1);
    expect(twoMetrics.depthsByNode[b.id]).toBe(2);
    expect(twoMetrics.attackPathsByNode[b.id]).toEqual([a.id, b.id]);

    const x = makeNode('pkg-x', '1.0.0', { isDirect: true });
    const y = makeNode('pkg-y', '1.0.0');
    const z = makeNode('pkg-z', '1.0.0');
    const threeNodeGraph = makeGraph(
      [x, y, z],
      [
        { from: x.id, to: y.id, isDev: false },
        { from: y.id, to: z.id, isDev: false },
        { from: z.id, to: x.id, isDev: false },
      ],
    );

    const threeMetrics = analyzeGraph(threeNodeGraph);
    expect(threeMetrics.cyclesDetected.length).toBeGreaterThanOrEqual(1);
    expect(
      threeMetrics.cyclesDetected.some(
        (c) => c.includes(x.id) && c.includes(y.id) && c.includes(z.id),
      ),
    ).toBe(true);
    expect(threeMetrics.depthsByNode[x.id]).toBe(1);
    expect(threeMetrics.depthsByNode[y.id]).toBe(2);
    expect(threeMetrics.depthsByNode[z.id]).toBe(3);
    expect(threeMetrics.attackPathsByNode[z.id]).toEqual([x.id, y.id, z.id]);
  });

  it('computes the shortest BFS attack path when both short and long paths exist', () => {
    const directLong = makeNode('entry-long', '1.0.0', { isDirect: true });
    const mid1 = makeNode('mid-1', '1.0.0');
    const mid2 = makeNode('mid-2', '1.0.0');
    const directShort = makeNode('entry-short', '1.0.0', { isDirect: true });
    const target = makeNode('target-vuln', '1.0.0');
    const orphan = makeNode('orphan-pkg', '1.0.0');

    const graph = makeGraph(
      [directLong, mid1, mid2, directShort, target, orphan],
      [
        // Long path: entry-long -> mid-1 -> mid-2 -> target (depth 4)
        { from: directLong.id, to: mid1.id, isDev: false },
        { from: mid1.id, to: mid2.id, isDev: false },
        { from: mid2.id, to: target.id, isDev: false },
        // Short path: entry-short -> target (depth 2)
        { from: directShort.id, to: target.id, isDev: false },
      ],
    );

    const metrics = analyzeGraph(graph);

    expect(metrics.depthsByNode[target.id]).toBe(2);
    expect(metrics.attackPathsByNode[target.id]).toEqual([directShort.id, target.id]);
    expect(metrics.depthsByNode[mid2.id]).toBe(3);
    expect(metrics.maxDepth).toBe(3);
    expect(metrics.depthsByNode[orphan.id]).toBe(-1);
    expect(metrics.attackPathsByNode[orphan.id]).toBeUndefined();
  });

  it('detects diamond-dependency duplicate package versions', () => {
    const appA = makeNode('app-a', '1.0.0', { isDirect: true });
    const appB = makeNode('app-b', '1.0.0', { isDirect: true });
    const semver6 = makeNode('semver', '6.3.1');
    const semver7 = makeNode('semver', '7.6.3');
    const single = makeNode('ms', '2.1.3');

    const graph = makeGraph(
      [appA, appB, semver6, semver7, single],
      [
        { from: appA.id, to: semver6.id, isDev: false },
        { from: appB.id, to: semver7.id, isDev: false },
        { from: appA.id, to: single.id, isDev: false },
      ],
    );

    const metrics = analyzeGraph(graph);
    expect(metrics.duplicatePackages).toHaveLength(1);

    const dup = metrics.duplicatePackages[0];
    expect(dup?.name).toBe('semver');
    expect(dup?.ecosystem).toBe('npm');
    expect(dup?.versions).toEqual(['6.3.1', '7.6.3']);
    expect(dup?.nodeIds).toContain(semver6.id);
    expect(dup?.nodeIds).toContain(semver7.id);
  });

  it('ranks chokepoints accurately by transitiveDependents and directDependents', () => {
    // Structure:
    // top1 -> mid1 -> core
    // top2 -> mid1 -> core
    // top3 -> mid2 -> core
    // top3 -> side
    // Direct dependents:
    //   core: mid1, mid2 (2)
    //   mid1: top1, top2 (2)
    //   mid2: top3 (1)
    //   side: top3 (1)
    // Transitive dependents:
    //   core: mid1, mid2, top1, top2, top3 (5)
    //   mid1: top1, top2 (2)
    //   mid2: top3 (1)
    //   side: top3 (1)
    const top1 = makeNode('top1', '1.0.0', { isDirect: true });
    const top2 = makeNode('top2', '1.0.0', { isDirect: true });
    const top3 = makeNode('top3', '1.0.0', { isDirect: true });
    const mid1 = makeNode('mid1', '1.0.0');
    const mid2 = makeNode('mid2', '1.0.0');
    const core = makeNode('core', '1.0.0');
    const side = makeNode('side', '1.0.0');

    const graph = makeGraph(
      [top1, top2, top3, mid1, mid2, core, side],
      [
        { from: top1.id, to: mid1.id, isDev: false },
        { from: top2.id, to: mid1.id, isDev: false },
        { from: top3.id, to: mid2.id, isDev: false },
        { from: mid1.id, to: core.id, isDev: false },
        { from: mid2.id, to: core.id, isDev: false },
        { from: top3.id, to: side.id, isDev: false },
      ],
    );

    const metrics = analyzeGraph(graph);
    expect(metrics.chokepoints[0]).toMatchObject({
      packageId: core.id,
      transitiveDependents: 5,
      directDependents: 2,
      depth: 3,
    });
    expect(metrics.chokepoints[1]).toMatchObject({
      packageId: mid1.id,
      transitiveDependents: 2,
      directDependents: 2,
      depth: 2,
    });

    const sideMetric = metrics.chokepoints.find((c) => c.packageId === side.id);
    expect(sideMetric).toMatchObject({
      transitiveDependents: 1,
      directDependents: 1,
      depth: 2,
    });
  });

  it('enrichGraphWithMetrics returns enriched graph without mutating original input', () => {
    const a = makeNode('a', '1.0.0', { isDirect: true, depth: -1 });
    const b = makeNode('b', '1.0.0', { depth: -1 });
    const original = makeGraph([a, b], [{ from: a.id, to: b.id, isDev: false }]);

    const { graph: enriched, metrics } = enrichGraphWithMetrics(original);

    // Input remains unmutated
    expect(original.nodes[0]?.depth).toBe(-1);
    expect(original.nodes[1]?.depth).toBe(-1);

    // Output has updated depths
    expect(enriched.nodes.find((n) => n.id === a.id)?.depth).toBe(1);
    expect(enriched.nodes.find((n) => n.id === b.id)?.depth).toBe(2);
    expect(metrics.maxDepth).toBe(2);
  });
});
