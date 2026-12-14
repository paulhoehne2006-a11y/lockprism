import { describe, expect, it } from 'vitest';
import type { DependencyGraph, PackageNode } from '../src/core/types';

describe('LockPrism Phase 0 foundation smoke test', () => {
  it('validates frozen core contract structure', () => {
    const node: PackageNode = {
      id: 'pkg:npm/lodash@4.17.15',
      name: 'lodash',
      version: '4.17.15',
      ecosystem: 'npm',
      isDirect: true,
      isDev: false,
      depth: 1,
    };

    const graph: DependencyGraph = {
      rootName: 'demo-app',
      rootVersion: '1.0.0',
      format: 'npm-v3',
      nodes: [node],
      edges: [],
      parseWarnings: [],
      cyclesDetected: [],
    };

    expect(graph.nodes).toHaveLength(1);
    expect(graph.nodes[0]?.id).toBe('pkg:npm/lodash@4.17.15');
  });
});
