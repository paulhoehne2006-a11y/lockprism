import { describe, expect, it } from 'vitest';
import {
  diffLockfileContents,
  diffLockfileGraphs,
} from '../src/core/graph/diffEngine';
import {
  applyDepsDevEnrichment,
  enrichWithDepsDev,
} from '../src/core/security/depsDevClient';
import type { DependencyEdge, DependencyGraph, PackageNode } from '../src/core/types';

function makeNode(
  name: string,
  version: string,
  overrides: Partial<PackageNode> = {},
): PackageNode {
  const ecosystem = overrides.ecosystem ?? 'npm';
  const id =
    overrides.id ??
    (ecosystem === 'Cargo'
      ? `pkg:cargo/${name}@${version}`
      : name.startsWith('@')
        ? `pkg:npm/${encodeURIComponent(name.split('/')[0] ?? '')}/${name.split('/')[1] ?? ''}@${version}`
        : `pkg:npm/${name}@${version}`);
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

function makeGraph(
  rootName: string,
  nodes: PackageNode[],
  edges: DependencyEdge[],
): DependencyGraph {
  return {
    rootName,
    rootVersion: '1.0.0',
    format: 'npm-v3',
    nodes,
    edges,
    parseWarnings: [],
    cyclesDetected: [],
  };
}

describe('diffEngine', () => {
  it('detects added, removed, upgraded, downgraded packages, depth deltas, duplicate deltas, and SHA-512 / license coverage deltas', () => {
    const sha = 'sha512-ToeXldQetrktNSLQPuNpi//U1JJ50bRqetTjE6ASu8JUshWJocctij6xAN6HI2Usjyh3a/UMruFwNX8+nCwPbw==';

    // Base graph (5 nodes):
    // - express@4.20.0 (direct, depth 1, sha512, MIT) -> lodash@4.17.15 (depth 2, no sha512, no license)
    // - express@4.20.0 -> old-pkg@1.0.0 (depth 2, sha512, MIT)
    // - semver@6.3.1 (direct, depth 1, sha512, ISC) & semver@7.5.0 (depth 2 via express, sha512, ISC) [duplicated in base]
    // Base SHA-512 coverage: 4/5 = 80%, License coverage: 4/5 = 80%, maxDepthBase: 2
    const baseExpress = makeNode('express', '4.20.0', {
      isDirect: true,
      integritySha512: sha,
      license: 'MIT',
    });
    const baseLodash = makeNode('lodash', '4.17.15');
    const baseOldPkg = makeNode('old-pkg', '1.0.0', {
      integritySha512: sha,
      license: 'MIT',
    });
    const baseSemver6 = makeNode('semver', '6.3.1', {
      isDirect: true,
      integritySha512: sha,
      license: 'ISC',
    });
    const baseSemver7 = makeNode('semver', '7.5.0', {
      integritySha512: sha,
      license: 'ISC',
    });

    const base = makeGraph(
      'app-base',
      [baseExpress, baseLodash, baseOldPkg, baseSemver6, baseSemver7],
      [
        { from: baseExpress.id, to: baseLodash.id, isDev: false },
        { from: baseExpress.id, to: baseOldPkg.id, isDev: false },
        { from: baseExpress.id, to: baseSemver7.id, isDev: false },
      ],
    );

    // Head graph (6 nodes):
    // - express@4.19.0 (downgraded, direct, depth 1, sha512, MIT)
    // - wrapper@1.0.0 (added, direct, depth 1, sha512, MIT) -> mid@1.0.0 (added, depth 2, sha512, MIT) -> lodash@4.17.21 (upgraded, depth 3, sha512, MIT)
    // - semver@7.6.3 (resolved duplicate: only 1 version now! direct, depth 1, sha512, ISC)
    // - dup-new@1.0.0 & dup-new@2.0.0 (new duplicate! depth 2, sha512, MIT)
    // Wait: let's keep head simple and crystal-clear (7 nodes, all 7 have sha512 and license -> 100% coverage, maxDepthHead = 3):
    const headExpress = makeNode('express', '4.19.0', {
      isDirect: true,
      integritySha512: sha,
      license: 'MIT',
    });
    const headWrapper = makeNode('wrapper', '1.0.0', {
      isDirect: true,
      integritySha512: sha,
      license: 'MIT',
    });
    const headMid = makeNode('mid', '1.0.0', {
      integritySha512: sha,
      license: 'MIT',
    });
    const headLodash = makeNode('lodash', '4.17.21', {
      integritySha512: sha,
      license: 'MIT',
    });
    const headSemver7 = makeNode('semver', '7.6.3', {
      isDirect: true,
      integritySha512: sha,
      license: 'ISC',
    });
    const headDup1 = makeNode('dup-new', '1.0.0', {
      integritySha512: sha,
      license: 'MIT',
    });
    const headDup2 = makeNode('dup-new', '2.0.0', {
      integritySha512: sha,
      license: 'MIT',
    });

    const head = makeGraph(
      'app-head',
      [headExpress, headWrapper, headMid, headLodash, headSemver7, headDup1, headDup2],
      [
        { from: headWrapper.id, to: headMid.id, isDev: false },
        { from: headMid.id, to: headLodash.id, isDev: false },
        { from: headExpress.id, to: headDup1.id, isDev: false },
        { from: headWrapper.id, to: headDup2.id, isDev: false },
      ],
    );

    const diff = diffLockfileGraphs(base, head);

    expect(diff.summary.baseTotal).toBe(5);
    expect(diff.summary.headTotal).toBe(7);

    // Changed: express downgraded (4.20.0 -> 4.19.0), lodash upgraded (4.17.15 -> 4.17.21, depth 2 -> 3, delta +1)
    const lodashChange = diff.changed.find((c) => c.name === 'lodash');
    expect(lodashChange).toBeDefined();
    expect(lodashChange?.fromVersion).toBe('4.17.15');
    expect(lodashChange?.toVersion).toBe('4.17.21');
    expect(lodashChange?.direction).toBe('upgraded');
    expect(lodashChange?.fromDepth).toBe(2);
    expect(lodashChange?.toDepth).toBe(3);
    expect(lodashChange?.depthDelta).toBe(1);

    const expressChange = diff.changed.find((c) => c.name === 'express');
    expect(expressChange).toBeDefined();
    expect(expressChange?.fromVersion).toBe('4.20.0');
    expect(expressChange?.toVersion).toBe('4.19.0');
    expect(expressChange?.direction).toBe('downgraded');

    // Added / Removed
    expect(diff.added.map((n) => n.name)).toContain('wrapper');
    expect(diff.added.map((n) => n.name)).toContain('mid');
    expect(diff.removed.map((n) => n.name)).toContain('old-pkg');

    expect(diff.summary.upgradedCount).toBeGreaterThanOrEqual(1);
    expect(diff.summary.downgradedCount).toBeGreaterThanOrEqual(1);
    expect(diff.summary.addedCount).toBe(diff.added.length);
    expect(diff.summary.removedCount).toBe(diff.removed.length);
    expect(diff.summary.changedCount).toBe(diff.changed.length);

    // Duplicate deltas
    expect(diff.summary.newDuplicatePackages).toEqual(['dup-new']);
    expect(diff.summary.resolvedDuplicatePackages).toEqual(['semver']);

    // Max depth delta: base 2 -> head 3 (+1)
    expect(diff.summary.maxDepthBase).toBe(2);
    expect(diff.summary.maxDepthHead).toBe(3);
    expect(diff.summary.maxDepthDelta).toBe(1);

    // SHA-512 & License coverage deltas: 80% -> 100% (+20%)
    expect(diff.summary.sha512CoverageBasePercent).toBe(80);
    expect(diff.summary.sha512CoverageHeadPercent).toBe(100);
    expect(diff.summary.sha512CoverageDeltaPercent).toBe(20);
    expect(diff.summary.licenseCoverageBasePercent).toBe(80);
    expect(diff.summary.licenseCoverageHeadPercent).toBe(100);
    expect(diff.summary.licenseCoverageDeltaPercent).toBe(20);
  });

  it('diffs raw lockfile contents end-to-end via diffLockfileContents', () => {
    const baseJson = JSON.stringify({
      name: 'demo',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0', dependencies: { lodash: '4.17.15' } },
        'node_modules/lodash': {
          version: '4.17.15',
          resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz',
        },
      },
    });
    const headJson = JSON.stringify({
      name: 'demo',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0', dependencies: { lodash: '4.17.21', ms: '2.1.3' } },
        'node_modules/lodash': {
          version: '4.17.21',
          resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
          integrity:
            'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==',
          license: 'MIT',
        },
        'node_modules/ms': {
          version: '2.1.3',
          resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
          integrity:
            'sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==',
          license: 'MIT',
        },
      },
    });

    const result = diffLockfileContents(baseJson, headJson, 'package-lock.json', 'package-lock.json');
    expect(result.changed).toHaveLength(1);
    expect(result.changed[0]?.direction).toBe('upgraded');
    expect(result.added.map((n) => n.name)).toEqual(['ms']);
    expect(result.summary.sha512CoverageDeltaPercent).toBe(100);
    expect(result.summary.licenseCoverageDeltaPercent).toBe(100);
  });
});

describe('depsDevClient', () => {
  it('queries strict deps.dev v3 URLs, caps concurrency <= 6, skips local packages, preserves existing licenses, and handles errors gracefully', async () => {
    const nodes: PackageNode[] = [
      // Scoped npm package missing license & repo
      makeNode('@scope/ui', '2.1.0', { ecosystem: 'npm' }),
      // Cargo package missing license & repo
      makeNode('serde', '1.0.210', { ecosystem: 'Cargo' }),
      // Package with existing license (MUST NOT be overwritten) but missing repo
      makeNode('existing-lic', '1.0.0', { ecosystem: 'npm', license: 'BSD-3-Clause' }),
      // Local package (MUST be skipped completely)
      makeNode('local-crate', '0.1.0', { ecosystem: 'Cargo', isLocal: true }),
      // Already fully enriched (MUST be skipped)
      makeNode('already-complete', '1.0.0', {
        ecosystem: 'npm',
        license: 'MIT',
        repositoryUrl: 'https://github.com/example/already-complete',
      }),
      // Package returning 404 (must record warning, not crash)
      makeNode('missing-404', '0.0.1', { ecosystem: 'npm' }),
      // Package returning non-standard license (must not be stored)
      makeNode('nonstd-pkg', '1.0.0', { ecosystem: 'npm' }),
      // Extra packages to push concurrency above 6
      ...Array.from({ length: 10 }, (_, i) => makeNode(`batch-pkg-${i}`, '1.0.0')),
    ];

    const requestedUrls: string[] = [];
    let active = 0;
    let maxActive = 0;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);

      // Strictly enforce deps.dev v3 URL format
      expect(url.startsWith('https://api.deps.dev/v3/systems/')).toBe(true);

      active += 1;
      if (active > maxActive) maxActive = active;
      await new Promise((resolve) => setTimeout(resolve, 12));
      active -= 1;

      if (url.includes('missing-404')) {
        return new Response('Not Found', { status: 404 });
      }
      if (url.includes('nonstd-pkg')) {
        return new Response(
          JSON.stringify({
            licenses: ['non-standard'],
            links: [{ label: 'HOMEPAGE', url: 'https://example.org/nonstd' }],
          }),
          { status: 200 },
        );
      }
      if (url.includes('existing-lic')) {
        return new Response(
          JSON.stringify({
            licenses: ['Apache-2.0'],
            links: [{ label: 'SOURCE_REPO', url: 'https://github.com/example/existing-lic' }],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          licenses: ['MIT'],
          links: [{ label: 'SOURCE_REPO', url: 'https://github.com/example/repo' }],
        }),
        { status: 200 },
      );
    };

    const result = await enrichWithDepsDev(nodes, {
      fetchImpl: mockFetch,
      maxConcurrency: 20, // must clamp strictly to <= 6
    });

    // Concurrency strictly <= 6
    expect(maxActive).toBeLessThanOrEqual(6);
    expect(maxActive).toBeGreaterThanOrEqual(1);

    // Local & already-complete packages were never queried
    expect(requestedUrls.some((u) => u.includes('local-crate'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('already-complete'))).toBe(false);

    // Exact URL encoding for scoped npm & cargo systems
    expect(requestedUrls).toContain(
      'https://api.deps.dev/v3/systems/npm/packages/%40scope%2Fui/versions/2.1.0',
    );
    expect(requestedUrls).toContain(
      'https://api.deps.dev/v3/systems/cargo/packages/serde/versions/1.0.210',
    );

    // Scoped npm & cargo enriched cleanly
    expect(result.enrichedLicenses['pkg:npm/%40scope/ui@2.1.0']).toBe('MIT');
    expect(result.enrichedLicenses['pkg:cargo/serde@1.0.210']).toBe('MIT');
    expect(result.enrichedRepoUrls['pkg:cargo/serde@1.0.210']).toBe(
      'https://github.com/example/repo',
    );

    // Existing license NOT overwritten, but missing repo URL enriched
    expect(result.enrichedLicenses['pkg:npm/existing-lic@1.0.0']).toBeUndefined();
    expect(result.enrichedRepoUrls['pkg:npm/existing-lic@1.0.0']).toBe(
      'https://github.com/example/existing-lic',
    );

    // non-standard license ignored, homepage fallback kept
    expect(result.enrichedLicenses['pkg:npm/nonstd-pkg@1.0.0']).toBeUndefined();
    expect(result.enrichedRepoUrls['pkg:npm/nonstd-pkg@1.0.0']).toBe(
      'https://example.org/nonstd',
    );

    // 404 recorded as warning without failing the batch
    expect(result.warnings.length).toBeGreaterThanOrEqual(1);

    // applyDepsDevEnrichment applies cleanly without mutating original graph or overwriting existing license
    const originalGraph = makeGraph('enrich-test', nodes, []);
    const enrichedGraph = applyDepsDevEnrichment(originalGraph, result);

    // Original untouched
    expect(originalGraph.nodes.find((n) => n.id === 'pkg:cargo/serde@1.0.210')?.license).toBeUndefined();
    // Enriched updated
    expect(enrichedGraph.nodes.find((n) => n.id === 'pkg:cargo/serde@1.0.210')?.license).toBe('MIT');
    expect(enrichedGraph.nodes.find((n) => n.id === 'pkg:npm/existing-lic@1.0.0')?.license).toBe(
      'BSD-3-Clause',
    );
    expect(
      enrichedGraph.nodes.find((n) => n.id === 'pkg:npm/existing-lic@1.0.0')?.repositoryUrl,
    ).toBe('https://github.com/example/existing-lic');
  });

  it('respects AbortSignal cleanly', async () => {
    const controller = new AbortController();
    controller.abort();

    const nodes = [makeNode('slow-pkg', '1.0.0')];
    const mockFetch: typeof fetch = async (_input, init) => {
      if (init?.signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }
      return new Response('{}', { status: 200 });
    };

    await expect(
      enrichWithDepsDev(nodes, { fetchImpl: mockFetch, signal: controller.signal }),
    ).rejects.toThrow();
  });
});
