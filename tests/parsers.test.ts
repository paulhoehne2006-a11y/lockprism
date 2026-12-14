import { describe, expect, it } from 'vitest';
import { buildNpmPurl, parseNpmLockfile } from '../src/core/parsers/npmParser';
import { parsePnpmLockfile } from '../src/core/parsers/pnpmParser';
import { buildCargoPurl, parseCargoLockfile } from '../src/core/parsers/cargoParser';
import { detectLockfileFormat, parseLockfile } from '../src/core/parsers/detectAndParse';
import {
  fetchPublicGitHubLockfile,
  parseGitHubRepoInput,
} from '../src/core/parsers/githubRawLoader';
import {
  DEMO_NPM_VULNERABLE_FILENAME,
  DEMO_NPM_VULNERABLE_LOCKFILE,
} from '../src/fixtures/demoNpmVulnerable';
import { DEMO_PNPM_V9_FILENAME, DEMO_PNPM_V9_LOCKFILE } from '../src/fixtures/demoPnpmV9';
import { DEMO_CARGO_FILENAME, DEMO_CARGO_LOCKFILE } from '../src/fixtures/demoCargo';
import { analyzeGraph } from '../src/core/graph/graphMetrics';

describe('npm lockfile parser (v2 & v3)', () => {
  it('builds canonical npm PURLs for unscoped and scoped packages', () => {
    expect(buildNpmPurl('lodash', '4.17.15')).toBe('pkg:npm/lodash@4.17.15');
    expect(buildNpmPurl('@scope/pkg', '1.2.3')).toBe('pkg:npm/%40scope/pkg@1.2.3');
  });

  it('parses npm v3 with nested node_modules, scoped packages, links, integrity separation, dev flag, and missing integrity warnings', () => {
    const lockfile = JSON.stringify({
      name: 'demo-app',
      version: '1.2.0',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'demo-app',
          version: '1.2.0',
          dependencies: {
            alpha: '^1.0.0',
            '@acme/core': '^2.0.0',
            'local-lib': 'file:packages/local-lib',
          },
          devDependencies: {
            vitest: '^3.0.0',
          },
        },
        'node_modules/alpha': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz',
          integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          license: 'MIT',
          dependencies: {
            beta: '^2.0.0',
          },
        },
        'node_modules/alpha/node_modules/beta': {
          version: '2.0.1',
          resolved: 'https://registry.npmjs.org/beta/-/beta-2.0.1.tgz',
          integrity: 'sha1-BBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          dependencies: {
            gamma: '^1.0.0',
          },
        },
        'node_modules/beta': {
          version: '1.5.0',
          resolved: 'https://registry.npmjs.org/beta/-/beta-1.5.0.tgz',
          integrity: 'sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
        },
        'node_modules/gamma': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/gamma/-/gamma-1.0.0.tgz',
          // Intentionally missing integrity to trigger parse warning
        },
        'node_modules/@acme/core': {
          version: '2.0.0',
          resolved: 'https://registry.npmjs.org/@acme/core/-/core-2.0.0.tgz',
          integrity: 'sha512-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=',
          dependencies: {
            beta: '^1.5.0',
          },
        },
        'node_modules/local-lib': {
          resolved: 'packages/local-lib',
          link: true,
        },
        'packages/local-lib': {
          name: 'local-lib',
          version: '0.1.0',
        },
        'node_modules/vitest': {
          version: '3.0.0',
          dev: true,
          resolved: 'https://registry.npmjs.org/vitest/-/vitest-3.0.0.tgz',
          integrity: 'sha512-EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
        },
      },
    });

    const graph = parseNpmLockfile(lockfile, 'package-lock.json');

    expect(graph.format).toBe('npm-v3');
    expect(graph.rootName).toBe('demo-app');
    expect(graph.rootVersion).toBe('1.2.0');

    const byId = new Map(graph.nodes.map((n) => [n.id, n]));

    // Root itself is NOT in nodes
    expect(byId.has('pkg:npm/demo-app@1.2.0')).toBe(false);

    // Direct and transitive nodes
    const alpha = byId.get('pkg:npm/alpha@1.0.0');
    expect(alpha).toBeDefined();
    expect(alpha?.isDirect).toBe(true);
    expect(alpha?.isDev).toBe(false);
    expect(alpha?.integritySha512).toBe('sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
    expect(alpha?.checksumOther).toBeUndefined();
    expect(alpha?.filename).toBe('alpha-1.0.0.tgz');
    expect(alpha?.license).toBe('MIT');

    // Nested beta uses legacy SHA-1 -> strictly checksumOther, NEVER integritySha512
    const nestedBeta = byId.get('pkg:npm/beta@2.0.1');
    expect(nestedBeta).toBeDefined();
    expect(nestedBeta?.isDirect).toBe(false);
    expect(nestedBeta?.integritySha512).toBeUndefined();
    expect(nestedBeta?.checksumOther).toContain('sha1-');

    // Hoisted beta uses SHA-512
    const hoistedBeta = byId.get('pkg:npm/beta@1.5.0');
    expect(hoistedBeta).toBeDefined();
    expect(hoistedBeta?.integritySha512).toBe('sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=');

    // Scoped package
    const acmeCore = byId.get('pkg:npm/%40acme/core@2.0.0');
    expect(acmeCore).toBeDefined();
    expect(acmeCore?.name).toBe('@acme/core');
    expect(acmeCore?.isDirect).toBe(true);

    // Dev flag
    const vitest = byId.get('pkg:npm/vitest@3.0.0');
    expect(vitest).toBeDefined();
    expect(vitest?.isDev).toBe(true);
    expect(vitest?.isDirect).toBe(true);

    // Local link package resolved cleanly without crashing
    const localNode = graph.nodes.find((n) => n.name === 'local-lib');
    expect(localNode).toBeDefined();
    expect(localNode?.isLocal).toBe(true);

    // Nested resolution: alpha -> beta@2.0.1 (nested), @acme/core -> beta@1.5.0 (hoisted), beta@2.0.1 -> gamma@1.0.0
    const edgeSet = new Set(graph.edges.map((e) => `${e.from}->${e.to}`));
    expect(edgeSet.has('pkg:npm/alpha@1.0.0->pkg:npm/beta@2.0.1')).toBe(true);
    expect(edgeSet.has('pkg:npm/%40acme/core@2.0.0->pkg:npm/beta@1.5.0')).toBe(true);
    expect(edgeSet.has('pkg:npm/beta@2.0.1->pkg:npm/gamma@1.0.0')).toBe(true);

    // Missing integrity on gamma triggers warning
    expect(graph.parseWarnings.length).toBeGreaterThan(0);
    expect(graph.parseWarnings.some((w) => /gamma|integrity|hash|sha/i.test(w))).toBe(true);
  });

  it('parses npm lockfileVersion 2 and identifies format as npm-v2', () => {
    const v2Lock = JSON.stringify({
      name: 'v2-app',
      version: '0.5.0',
      lockfileVersion: 2,
      packages: {
        '': {
          name: 'v2-app',
          version: '0.5.0',
          dependencies: {
            ms: '^2.1.3',
          },
        },
        'node_modules/ms': {
          version: '2.1.3',
          resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
          integrity: 'sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==',
        },
      },
    });

    const graph = parseNpmLockfile(v2Lock);
    expect(graph.format).toBe('npm-v2');
    expect(graph.nodes).toHaveLength(1);
    expect(graph.nodes[0]?.id).toBe('pkg:npm/ms@2.1.3');
  });

  it('throws clear errors on npm v1 (no packages map) and malformed JSON', () => {
    const v1Lock = JSON.stringify({
      name: 'legacy',
      version: '1.0.0',
      lockfileVersion: 1,
      dependencies: { ms: { version: '2.1.2' } },
    });

    expect(() => parseNpmLockfile(v1Lock)).toThrow(/lockfileVersion|v1|v2|v3|packages/i);
    expect(() => parseNpmLockfile('{ invalid json')).toThrow();
  });
});

describe('pnpm v9 lockfile parser', () => {
  it('parses pnpm v9 importers, packages, snapshots, and strips peer-dep suffixes into canonical PURLs', () => {
    const pnpmYaml = `
lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      react-dom:
        specifier: ^19.0.0
        version: 19.0.0(react@19.0.0)
      '@acme/ui':
        specifier: ^2.1.0
        version: 2.1.0(react@19.0.0)(react-dom@19.0.0(react@19.0.0))
    devDependencies:
      typescript:
        specifier: ^5.8.0
        version: 5.8.3

packages:
  react@19.0.0:
    resolution: {integrity: sha512-REACT512HASHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}
  react-dom@19.0.0:
    resolution: {integrity: sha512-REACTDOM512HASHAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}
  '@acme/ui@2.1.0':
    resolution: {integrity: sha512-ACMEUI512HASHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}
  scheduler@0.25.0:
    resolution: {integrity: sha1-SCHEDULERSHA1HASHAAAAAAAAAAA=}
  typescript@5.8.3:
    resolution: {integrity: sha512-TS512HASHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}

snapshots:
  react@19.0.0: {}
  react-dom@19.0.0(react@19.0.0):
    dependencies:
      react: 19.0.0
      scheduler: 0.25.0
  '@acme/ui@2.1.0(react@19.0.0)(react-dom@19.0.0(react@19.0.0))':
    dependencies:
      react: 19.0.0
      react-dom: 19.0.0(react@19.0.0)
  scheduler@0.25.0: {}
  typescript@5.8.3: {}
`;

    const graph = parsePnpmLockfile(pnpmYaml, 'pnpm-lock.yaml');
    expect(graph.format).toBe('pnpm-v9');

    const byId = new Map(graph.nodes.map((n) => [n.id, n]));

    // Peer-dep suffixes stripped cleanly into canonical PURLs
    expect(byId.has('pkg:npm/react-dom@19.0.0')).toBe(true);
    expect(byId.has('pkg:npm/%40acme/ui@2.1.0')).toBe(true);
    expect(byId.has('pkg:npm/react@19.0.0')).toBe(true);
    expect(byId.has('pkg:npm/scheduler@0.25.0')).toBe(true);
    expect(byId.has('pkg:npm/typescript@5.8.3')).toBe(true);

    // No PURL should ever retain peer-dep parentheticals
    for (const node of graph.nodes) {
      expect(node.id).not.toContain('(');
      expect(node.version).not.toContain('(');
    }

    expect(byId.get('pkg:npm/react-dom@19.0.0')?.isDirect).toBe(true);
    expect(byId.get('pkg:npm/%40acme/ui@2.1.0')?.isDirect).toBe(true);
    expect(byId.get('pkg:npm/typescript@5.8.3')?.isDirect).toBe(true);
    expect(byId.get('pkg:npm/typescript@5.8.3')?.isDev).toBe(true);
    expect(byId.get('pkg:npm/scheduler@0.25.0')?.isDirect).toBe(false);

    // SHA-512 vs SHA-1 separation
    expect(byId.get('pkg:npm/react@19.0.0')?.integritySha512).toContain('sha512-');
    expect(byId.get('pkg:npm/scheduler@0.25.0')?.integritySha512).toBeUndefined();
    expect(byId.get('pkg:npm/scheduler@0.25.0')?.checksumOther).toContain('sha1-');

    // Transitive edges from snapshots
    const edgeSet = new Set(graph.edges.map((e) => `${e.from}->${e.to}`));
    expect(edgeSet.has('pkg:npm/react-dom@19.0.0->pkg:npm/scheduler@0.25.0')).toBe(true);
    expect(edgeSet.has('pkg:npm/%40acme/ui@2.1.0->pkg:npm/react-dom@19.0.0')).toBe(true);
  });

  it('rejects experimental pnpm v13 lockfiles with a clear, actionable error', () => {
    const pnpmV13String = `
lockfileVersion: '13.0'
importers:
  .: {}
`;
    const pnpmV13Number = `
lockfileVersion: 13.0
importers:
  .: {}
`;

    expect(() => parsePnpmLockfile(pnpmV13String)).toThrow(/13/);
    expect(() => parsePnpmLockfile(pnpmV13String)).toThrow(/v9|9/i);
    expect(() => parsePnpmLockfile(pnpmV13Number)).toThrow(/13/);
  });

  it('rejects malformed YAML cleanly', () => {
    expect(() => parsePnpmLockfile('lockfileVersion: [unclosed')).toThrow();
  });
});

describe('Cargo.lock parser', () => {
  it('builds canonical Cargo PURLs', () => {
    expect(buildCargoPurl('serde', '1.0.210')).toBe('pkg:cargo/serde@1.0.210');
  });

  it('parses [[package]], duplicate crate versions, local workspace/path crates, and stores SHA-256 strictly in checksumOther', () => {
    const cargoToml = `
version = 3

[[package]]
name = "my-service"
version = "0.2.0"
dependencies = [
 "local-utils",
 "serde",
 "legacy-macro",
]

[[package]]
name = "local-utils"
version = "0.1.0"
dependencies = [
 "syn 2.0.79",
]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8e3592472072e6e22e0a54d5904d9febf8508f65fb8552499a1abc7d1078c3a"
dependencies = [
 "syn 2.0.79",
]

[[package]]
name = "legacy-macro"
version = "0.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1111111111111111111111111111111111111111111111111111111111111111"
dependencies = [
 "syn 1.0.109",
]

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "72b64191b275b66ffe2469e8af2c1cfe3bafa67b529ead792a6d0160888b4237"

[[package]]
name = "syn"
version = "2.0.79"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "89132cd0bf050864e1d38dc3bbc07a0eb8e7530af26344d3d2bbbef83499f590"
`;

    const graph = parseCargoLockfile(cargoToml, 'Cargo.lock');
    expect(graph.format).toBe('cargo-lock');
    expect(graph.rootName).toBe('my-service');
    expect(graph.rootVersion).toBe('0.2.0');

    const byId = new Map(graph.nodes.map((n) => [n.id, n]));

    // Root crate not in nodes
    expect(byId.has('pkg:cargo/my-service@0.2.0')).toBe(false);

    // Local path dependency crate kept with isLocal: true and no fabricated URL/hashes
    const localUtils = byId.get('pkg:cargo/local-utils@0.1.0');
    expect(localUtils).toBeDefined();
    expect(localUtils?.isLocal).toBe(true);
    expect(localUtils?.isDirect).toBe(true);
    expect(localUtils?.resolvedUrl).toBeUndefined();
    expect(localUtils?.integritySha512).toBeUndefined();
    expect(localUtils?.checksumOther).toBeUndefined();

    // Both syn 1.0.109 and syn 2.0.79 present
    const syn1 = byId.get('pkg:cargo/syn@1.0.109');
    const syn2 = byId.get('pkg:cargo/syn@2.0.79');
    expect(syn1).toBeDefined();
    expect(syn2).toBeDefined();

    // SHA-256 strictly in checksumOther, NEVER in integritySha512
    for (const node of graph.nodes) {
      expect(node.integritySha512).toBeUndefined();
    }
    expect(syn1?.checksumOther).toContain(
      '72b64191b275b66ffe2469e8af2c1cfe3bafa67b529ead792a6d0160888b4237',
    );
    expect(syn2?.checksumOther).toContain(
      '89132cd0bf050864e1d38dc3bbc07a0eb8e7530af26344d3d2bbbef83499f590',
    );

    // Disambiguated edges
    const edgeSet = new Set(graph.edges.map((e) => `${e.from}->${e.to}`));
    expect(edgeSet.has('pkg:cargo/serde@1.0.210->pkg:cargo/syn@2.0.79')).toBe(true);
    expect(edgeSet.has('pkg:cargo/legacy-macro@0.4.0->pkg:cargo/syn@1.0.109')).toBe(true);
    expect(edgeSet.has('pkg:cargo/local-utils@0.1.0->pkg:cargo/syn@2.0.79')).toBe(true);

    // Honest SHA-256 vs SHA-512 parse warning
    expect(graph.parseWarnings.some((w) => /sha-?256/i.test(w) && /sha-?512/i.test(w))).toBe(true);
  });

  it('throws clear error on malformed Cargo.lock TOML', () => {
    expect(() => parseCargoLockfile('[[package]\nname = "broken"')).toThrow();
  });
});

describe('detectAndParse', () => {
  it('detects all supported lockfile formats accurately', () => {
    expect(detectLockfileFormat(DEMO_NPM_VULNERABLE_LOCKFILE, DEMO_NPM_VULNERABLE_FILENAME)).toBe(
      'npm-v3',
    );
    expect(detectLockfileFormat(DEMO_PNPM_V9_LOCKFILE, DEMO_PNPM_V9_FILENAME)).toBe('pnpm-v9');
    expect(detectLockfileFormat(DEMO_CARGO_LOCKFILE, DEMO_CARGO_FILENAME)).toBe('cargo-lock');

    // Content sniffing without filename hint
    expect(detectLockfileFormat(DEMO_NPM_VULNERABLE_LOCKFILE)).toBe('npm-v3');
    expect(detectLockfileFormat(DEMO_PNPM_V9_LOCKFILE)).toBe('pnpm-v9');
    expect(detectLockfileFormat(DEMO_CARGO_LOCKFILE)).toBe('cargo-lock');
  });

  it('throws clear errors on unrecognized or malformed inputs', () => {
    expect(() => parseLockfile('not a lockfile at all ::: :::')).toThrow();
    expect(() => parseLockfile('{ "broken": ', 'package-lock.json')).toThrow();
    expect(() => parseLockfile('lockfileVersion: [broken', 'pnpm-lock.yaml')).toThrow();
    expect(() => parseLockfile('[[package]\nname = ', 'Cargo.lock')).toThrow();
  });
});

describe('githubRawLoader', () => {
  it('parses GitHub owner/repo shorthand and full URLs', () => {
    expect(parseGitHubRepoInput('acme/lockprism')).toEqual({
      owner: 'acme',
      repo: 'lockprism',
    });
    expect(parseGitHubRepoInput('https://github.com/acme/lockprism')).toMatchObject({
      owner: 'acme',
      repo: 'lockprism',
    });
  });

  it('fetches strictly from raw.githubusercontent.com and falls back across main -> master and filenames', async () => {
    const requestedUrls: string[] = [];

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);

      // Simulate Cargo.lock existing only on master branch
      if (url === 'https://raw.githubusercontent.com/octo/demo/master/Cargo.lock') {
        return new Response(DEMO_CARGO_LOCKFILE, { status: 200 });
      }
      return new Response('Not Found', { status: 404 });
    };

    const result = await fetchPublicGitHubLockfile('octo/demo', { fetchImpl: mockFetch });

    expect(result.branch).toBe('master');
    expect(result.filename).toBe('Cargo.lock');
    expect(result.rawUrl).toBe('https://raw.githubusercontent.com/octo/demo/master/Cargo.lock');
    expect(result.content).toBe(DEMO_CARGO_LOCKFILE);

    // Every single request must strictly target raw.githubusercontent.com and never github.com/.../raw/...
    expect(requestedUrls.length).toBeGreaterThanOrEqual(4);
    for (const url of requestedUrls) {
      expect(url.startsWith('https://raw.githubusercontent.com/octo/demo/')).toBe(true);
      expect(url).not.toContain('github.com/octo/demo/raw');
    }

    // Verify main was probed before master
    const firstMainIdx = requestedUrls.findIndex((u) => u.includes('/main/'));
    const firstMasterIdx = requestedUrls.findIndex((u) => u.includes('/master/'));
    expect(firstMainIdx).toBeGreaterThanOrEqual(0);
    expect(firstMasterIdx).toBeGreaterThan(firstMainIdx);
  });

  it('throws descriptive error when no lockfile is found on any branch', async () => {
    const mockFetch: typeof fetch = async () => new Response('Not Found', { status: 404 });
    await expect(
      fetchPublicGitHubLockfile('octo/missing-repo', { fetchImpl: mockFetch }),
    ).rejects.toThrow(/raw\.githubusercontent\.com|not found|lockfile/i);
  });
});

describe('bundled demo fixtures', () => {
  it('parses demoNpmVulnerable cleanly with lodash@4.17.15, fast-uri@3.1.8, transitive paths, and duplicates', () => {
    const graph = parseLockfile(DEMO_NPM_VULNERABLE_LOCKFILE, DEMO_NPM_VULNERABLE_FILENAME);
    const metrics = analyzeGraph(graph);

    expect(graph.format).toBe('npm-v3');
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));

    expect(byId.has('pkg:npm/lodash@4.17.15')).toBe(true);
    expect(byId.has('pkg:npm/fast-uri@3.1.8')).toBe(true);

    // Both vulnerable targets must have multi-hop transitive attack paths
    const lodashPath = metrics.attackPathsByNode['pkg:npm/lodash@4.17.15'];
    const fastUriPath = metrics.attackPathsByNode['pkg:npm/fast-uri@3.1.8'];
    expect(lodashPath).toBeDefined();
    expect(fastUriPath).toBeDefined();
    expect((lodashPath?.length ?? 0) >= 2).toBe(true);
    expect((fastUriPath?.length ?? 0) >= 2).toBe(true);

    // At least one diamond duplicate package
    expect(metrics.duplicatePackages.length).toBeGreaterThanOrEqual(1);
  });

  it('parses demoPnpmV9 cleanly with packages, edges, and integrity hashes', () => {
    const graph = parseLockfile(DEMO_PNPM_V9_LOCKFILE, DEMO_PNPM_V9_FILENAME);
    expect(graph.format).toBe('pnpm-v9');
    expect(graph.nodes.length).toBeGreaterThan(0);
    expect(graph.edges.length).toBeGreaterThan(0);
    expect(graph.nodes.some((n) => Boolean(n.integritySha512))).toBe(true);
  });

  it('parses demoCargo cleanly with a local path crate, duplicate crate versions, and zero fabricated SHA-512', () => {
    const graph = parseLockfile(DEMO_CARGO_LOCKFILE, DEMO_CARGO_FILENAME);
    const metrics = analyzeGraph(graph);

    expect(graph.format).toBe('cargo-lock');
    expect(graph.nodes.some((n) => n.isLocal === true)).toBe(true);
    expect(metrics.duplicatePackages.length).toBeGreaterThanOrEqual(1);
    expect(graph.nodes.every((n) => n.integritySha512 === undefined)).toBe(true);
  });
});
