import { execFile } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index';
import { auditBsiCompliance } from '../src/core/compliance/bsiAuditor';
import { exportCycloneDxSbom, exportCycloneDxVex } from '../src/core/compliance/cyclonedxExporter';
import { hasValidSha512 } from '../src/core/compliance/hashes';
import { isSpdxExpressionSyntax, isSpdxLicenseValue } from '../src/core/compliance/spdx';
import { compareSemver } from '../src/core/graph/semver';
import { parseLockfile } from '../src/core/parsers/detectAndParse';
import { calculateCvss31BaseScore } from '../src/core/security/cvss31';
import { enrichWithDepsDev } from '../src/core/security/depsDevClient';
import { scanOsvVulnerabilities } from '../src/core/security/osvClient';
import type { DependencyGraph, PackageNode, VulnerabilityFinding } from '../src/core/types';
import { safeHttpUrl } from '../src/components/uiHelpers';
import { stripScriptUnsafeInline } from '../vite.config';

const REPO_ROOT = path.resolve(__dirname, '..');

function npmNode(name: string, version: string, extra: Partial<PackageNode> = {}): PackageNode {
  return {
    id: `pkg:npm/${name}@${version}`,
    name,
    version,
    ecosystem: 'npm',
    isDirect: true,
    isDev: false,
    depth: 1,
    ...extra,
  };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers });
}

const FAST = { retryBaseDelayMs: 0 } as const;

describe('OSV client: honest handling of malformed / partial responses', () => {
  it('warns (never a silent clean result) on HTTP 200 {} from querybatch', async () => {
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0'), npmNode('b', '1.0.0')], {
      fetchImpl: async () => new Response('{}', { status: 200 }),
      ...FAST,
    });
    expect(res.findings).toEqual([]);
    expect(res.warnings.join(' ')).toMatch(/NOT checked/);
  });

  it('warns when querybatch returns fewer results than queries', async () => {
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0'), npmNode('b', '1.0.0')], {
      fetchImpl: async () => json({ results: [{}] }),
      ...FAST,
    });
    expect(res.warnings.join(' ')).toMatch(/1 result\(s\) for 2 queried/);
  });

  it('does not warn for a legitimate empty result per package', async () => {
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
      fetchImpl: async () => json({ results: [{}] }),
      ...FAST,
    });
    expect(res.warnings).toEqual([]);
  });

  it('skips an empty/invalid vulnerability record body with a warning', async () => {
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
      fetchImpl: async (u) =>
        String(u).endsWith('querybatch') ? json({ results: [{ vulns: [{ id: 'GHSA-x' }] }] }) : json({}),
      ...FAST,
    });
    expect(res.findings).toEqual([]);
    expect(res.warnings.join(' ')).toMatch(/GHSA-x.*empty or invalid/);
  });
});

describe('OSV client: retry / Retry-After / worker abort', () => {
  it('retries HTTP 503 then succeeds', async () => {
    let calls = 0;
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
      fetchImpl: async () => {
        calls++;
        return calls < 3 ? new Response('', { status: 503 }) : json({ results: [{}] });
      },
      ...FAST,
    });
    expect(calls).toBe(3);
    expect(res.warnings).toEqual([]);
  });

  it('honours Retry-After on HTTP 429 (capped by maxRetryDelayMs) and gives up after maxRetries', async () => {
    let calls = 0;
    const started = Date.now();
    await expect(
      scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
        fetchImpl: async () => {
          calls++;
          return new Response('', { status: 429, statusText: 'Too Many Requests', headers: { 'retry-after': '120' } });
        },
        maxRetries: 2,
        maxRetryDelayMs: 5, // Retry-After of 120 s must be clamped
      }),
    ).rejects.toThrow(/HTTP 429/);
    expect(calls).toBe(3);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it('does not retry non-retryable HTTP 400', async () => {
    let calls = 0;
    await expect(
      scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
        fetchImpl: async () => {
          calls++;
          return new Response('', { status: 400 });
        },
        ...FAST,
      }),
    ).rejects.toThrow(/HTTP 400/);
    expect(calls).toBe(1);
  });

  it('stops the remaining detail workers after the first unrecoverable failure', async () => {
    const ids = Array.from({ length: 60 }, (_, i) => `GHSA-${String(i).padStart(4, '0')}`);
    let detailCalls = 0;
    await expect(
      scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
        fetchImpl: async (u, init) => {
          if (String(u).endsWith('querybatch')) return json({ results: [{ vulns: ids.map((id) => ({ id })) }] });
          detailCalls++;
          if (String(u).endsWith(ids[0]!)) return new Response('', { status: 500 });
          await new Promise((r) => setTimeout(r, 5));
          if (init?.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
          return json({ id: 'x' });
        },
        maxRetries: 0,
      }),
    ).rejects.toThrow(/HTTP 500/);
    const afterFailure = detailCalls;
    await new Promise((r) => setTimeout(r, 80));
    expect(detailCalls).toBe(afterFailure); // nothing started later
    expect(detailCalls).toBeLessThan(ids.length);
  });
});

describe('OSV client: pagination (next_page_token)', () => {
  it('follows next_page_token and merges advisories from every page', async () => {
    const bodies: Array<{ queries: Array<{ page_token?: string }> }> = [];
    const res = await scanOsvVulnerabilities([npmNode('lodash', '4.17.15')], {
      fetchImpl: async (u, init) => {
        const url = String(u);
        if (url.endsWith('querybatch')) {
          const body = JSON.parse(String(init?.body)) as { queries: Array<{ page_token?: string }> };
          bodies.push(body);
          const token = body.queries[0]?.page_token;
          if (!token) return json({ results: [{ vulns: [{ id: 'GHSA-1' }], next_page_token: 'p2' }] });
          if (token === 'p2') return json({ results: [{ vulns: [{ id: 'GHSA-2' }] }] });
        }
        const id = decodeURIComponent(url.split('/v1/vulns/')[1] ?? '');
        return json({ id, summary: id });
      },
      ...FAST,
    });
    expect(bodies).toHaveLength(2);
    expect(bodies[1]?.queries[0]?.page_token).toBe('p2');
    expect(res.rawRecordCount).toBe(2);
    expect(res.findings.map((f) => f.canonicalId).sort()).toEqual(['GHSA-1', 'GHSA-2']);
  });

  it('caps pagination and still surfaces a warning', async () => {
    let queryCalls = 0;
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.0')], {
      fetchImpl: async () => {
        queryCalls++;
        return json({ results: [{ next_page_token: `t${queryCalls}` }] });
      },
      maxPages: 3,
      ...FAST,
    });
    expect(queryCalls).toBe(3);
    expect(res.warnings.join(' ')).toMatch(/capped at 3 page/);
  });
});

describe('OSV client: fixed versions and queryable packages', () => {
  it('ignores GIT-range commit SHAs, versions <= installed, and sorts by semver', async () => {
    const res = await scanOsvVulnerabilities([npmNode('a', '1.0.5')], {
      fetchImpl: async (u) =>
        String(u).endsWith('querybatch')
          ? json({ results: [{ vulns: [{ id: 'GHSA-x' }] }] })
          : json({
              id: 'GHSA-x',
              affected: [
                {
                  package: { name: 'a', ecosystem: 'npm' },
                  ranges: [
                    { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] },
                    { type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.9.0' }] },
                    { type: 'SEMVER', events: [{ introduced: '1.10.0' }, { fixed: '1.10.5' }] },
                    { type: 'GIT', events: [{ introduced: '0' }, { fixed: 'deadbeefcafebabe1234567890abcdef12345678' }] },
                  ],
                },
              ],
            }),
      ...FAST,
    });
    expect(res.findings[0]?.fixedVersions).toEqual(['1.9.0', '1.10.5']);
  });

  it('never sends local, git-sourced npm or non-crates.io Cargo packages to OSV', async () => {
    const queried: string[] = [];
    const nodes: PackageNode[] = [
      npmNode('registry-pkg', '1.0.0', { resolvedUrl: 'https://registry.npmjs.org/registry-pkg/-/registry-pkg-1.0.0.tgz' }),
      npmNode('private-ws', '0.0.0', { isLocal: true }),
      npmNode('git-dep', '1.0.0', { resolvedUrl: 'git+ssh://git@github.com/x/git-dep.git#abc' }),
      { ...npmNode('crate-private', '1.0.0'), id: 'pkg:cargo/crate-private@1.0.0', ecosystem: 'Cargo', resolvedUrl: 'registry+https://registry.corp.example/index' },
      { ...npmNode('crate-pub', '1.0.0'), id: 'pkg:cargo/crate-pub@1.0.0', ecosystem: 'Cargo', resolvedUrl: 'registry+https://github.com/rust-lang/crates.io-index' },
    ];
    const res = await scanOsvVulnerabilities(nodes, {
      fetchImpl: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { purl: string } }> };
        queried.push(...body.queries.map((q) => q.package.purl));
        return json({ results: body.queries.map(() => ({})) });
      },
      ...FAST,
    });
    expect(queried.sort()).toEqual(['pkg:cargo/crate-pub@1.0.0', 'pkg:npm/registry-pkg@1.0.0']);
    expect(res.queriedPurls).toBe(2);
    expect(res.warnings.join(' ')).toMatch(/local workspace\/path package/);
    expect(res.warnings.join(' ')).toMatch(/git dependency/);
    expect(res.warnings.join(' ')).toMatch(/non-crates\.io source/);
  });

  it('returns without any network call when every package is non-queryable', async () => {
    let calls = 0;
    const res = await scanOsvVulnerabilities([npmNode('ws', '0.0.0', { isLocal: true })], {
      fetchImpl: async () => {
        calls++;
        return json({});
      },
    });
    expect(calls).toBe(0);
    expect(res.queriedPurls).toBe(0);
  });
});

describe('semver helper', () => {
  it('orders versions numerically, not lexicographically', () => {
    expect(compareSemver('1.9.0', '1.10.0')).toBeLessThan(0);
    expect(compareSemver('2.0.0-rc.1', '2.0.0')).toBeLessThan(0);
    expect(compareSemver('not-a-version', '1.0.0')).toBeNull();
  });
});

describe('CVSS v3.1: prototype-key hardening', () => {
  it.each([
    'CVSS:3.1/AV:constructor/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'CVSS:3.1/AV:N/AC:L/PR:toString/UI:N/S:U/C:H/I:H/A:H',
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:__proto__/I:H/A:H',
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/constructor:X',
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/__proto__:X',
  ])('returns undefined (never NaN / throws) for %s', (vector) => {
    expect(calculateCvss31BaseScore(vector)).toBeUndefined();
  });

  it('still scores valid vectors exactly', () => {
    expect(calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')?.baseScore).toBe(9.8);
    expect(calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')?.baseScore).toBe(6.1);
    expect(calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N')?.baseScore).toBe(3.7);
  });
});

describe('parsers', () => {
  it('parses a 20,000-deep npm dependency chain without stack overflow', () => {
    const packages: Record<string, unknown> = { '': { name: 'r', dependencies: { p0: '1' } } };
    const N = 20000;
    for (let i = 0; i < N; i++) {
      packages[`node_modules/p${i}`] = {
        version: '1.0.0',
        dependencies: i < N - 1 ? { [`p${i + 1}`]: '1' } : {},
      };
    }
    const graph = parseLockfile(JSON.stringify({ lockfileVersion: 3, packages }), 'package-lock.json');
    expect(graph.nodes).toHaveLength(N);
    expect(graph.nodes.find((n) => n.id === 'pkg:npm/p19999@1.0.0')?.depth).toBe(N);
  });

  it('still detects cycles with the iterative DFS (including a 3-cycle)', () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'r', dependencies: { a: '1' } },
        'node_modules/a': { version: '1.0.0', dependencies: { b: '1' } },
        'node_modules/b': { version: '1.0.0', dependencies: { c: '1' } },
        'node_modules/c': { version: '1.0.0', dependencies: { a: '1' } },
      },
    });
    const graph = parseLockfile(lock, 'package-lock.json');
    expect(graph.cyclesDetected).toHaveLength(1);
    expect(graph.cyclesDetected[0]).toHaveLength(4);
  });

  it('warns when Cargo.lock lists the same name@version from two sources', () => {
    const cargo = `version = 3
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["dup 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)", "dup 1.0.0 (git+https://github.com/x/dup#abc)"]
[[package]]
name = "dup"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "${'a'.repeat(64)}"
[[package]]
name = "dup"
version = "1.0.0"
source = "git+https://github.com/x/dup#abc"
`;
    const graph = parseLockfile(cargo, 'Cargo.lock');
    expect(graph.parseWarnings.join(' ')).toMatch(/dup@1\.0\.0 more than once/);
  });
});

describe('deps.dev: multiple licenses are not joined with AND', () => {
  it('returns a comma list and the exporter emits one license.id entry each', async () => {
    const node = npmNode('multi', '1.0.0');
    const enrichment = await enrichWithDepsDev([node], {
      fetchImpl: async () => json({ licenses: ['MIT', 'Apache-2.0'], links: [] }),
    });
    expect(enrichment.enrichedLicenses[node.id]).toBe('MIT, Apache-2.0');
    expect(enrichment.enrichedLicenses[node.id]).not.toMatch(/\bAND\b/);

    const graph = baseGraph([{ ...node, license: enrichment.enrichedLicenses[node.id] }]);
    const comp = (exportCycloneDxSbom(graph)['components'] as Array<Record<string, unknown>>)[0]!;
    expect(comp['licenses']).toEqual([{ license: { id: 'MIT' } }, { license: { id: 'Apache-2.0' } }]);
  });
});

function baseGraph(nodes: PackageNode[]): DependencyGraph {
  return {
    rootName: 'root',
    rootVersion: '1.0.0',
    format: 'npm-v3',
    nodes,
    edges: [],
    parseWarnings: [],
    cyclesDetected: [],
  };
}

describe('CycloneDX exporter: licenses, BSI properties, VEX linkage', () => {
  it('exports SPDX expressions as expression and free text as license.name', () => {
    const graph = baseGraph([
      npmNode('a', '1.0.0', { license: '(MIT OR Apache-2.0)' }),
      npmNode('b', '1.0.0', { license: 'SEE LICENSE IN LICENSE.md' }),
      npmNode('c', '1.0.0', { license: 'UNLICENSED' }),
    ]);
    const comps = exportCycloneDxSbom(graph)['components'] as Array<Record<string, unknown>>;
    expect(comps[0]!['licenses']).toEqual([{ expression: '(MIT OR Apache-2.0)' }]);
    expect(comps[1]!['licenses']).toEqual([{ license: { name: 'SEE LICENSE IN LICENSE.md' } }]);
    expect(comps[2]!['licenses']).toEqual([{ license: { name: 'UNLICENSED' } }]);
  });

  it('never fabricates bsi:component:executable / structured and only derives archive when known', () => {
    const graph = baseGraph([
      npmNode('with-url', '1.0.0', { resolvedUrl: 'https://registry.npmjs.org/with-url/-/with-url-1.0.0.tgz', filename: 'with-url-1.0.0.tgz' }),
      npmNode('no-url', '1.0.0'),
      npmNode('local', '0.0.0', { isLocal: true }),
    ]);
    const comps = exportCycloneDxSbom(graph)['components'] as Array<{ properties?: Array<{ name: string; value: string }> }>;
    const props = (i: number) => Object.fromEntries((comps[i]!.properties ?? []).map((p) => [p.name, p.value]));
    // components are sorted by purl: local, no-url, with-url
    expect(props(0)).toEqual({ 'bsi:component:archive': 'no archive' });
    expect(comps[1]!.properties).toBeUndefined();
    expect(props(2)).toEqual({ 'bsi:component:archive': 'archive', 'bsi:component:filename': 'with-url-1.0.0.tgz' });
    for (const c of comps) {
      const names = (c.properties ?? []).map((p) => p.name);
      expect(names).not.toContain('bsi:component:executable');
      expect(names).not.toContain('bsi:component:structured');
    }
  });

  it('links VEX affects[].ref to the SBOM via BOM-Link and attributes aliases by their own ID', () => {
    const graph = baseGraph([npmNode('@scope/pkg', '1.0.0')]);
    const sbom = exportCycloneDxSbom(graph, { serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555' });
    const finding: VulnerabilityFinding = {
      canonicalId: 'CVE-2024-1',
      aliases: ['GHSA-aaaa-bbbb-cccc', 'RUSTSEC-2024-0001'],
      packagePurl: 'pkg:npm/%40scope/pkg@1.0.0',
      summary: 's',
      severity: 'HIGH',
      fixedVersions: [],
      sourceAttribution: 'NVD / CVE',
      sourceUrl: 'https://osv.dev/vulnerability/CVE-2024-1',
    };
    const vex = exportCycloneDxVex(graph, [{ ...finding, packagePurl: graph.nodes[0]!.id }], {
      sbomSerialNumber: String(sbom['serialNumber']),
    });
    const entry = (vex['vulnerabilities'] as Array<Record<string, unknown>>)[0]!;
    const ref = (entry['affects'] as Array<{ ref: string }>)[0]!.ref;
    expect(ref.startsWith('urn:cdx:11111111-2222-4333-8444-555555555555/1#')).toBe(true);
    const decoded = decodeURIComponent(ref.split('#')[1]!);
    const sbomRefs = (sbom['components'] as Array<{ 'bom-ref': string }>).map((c) => c['bom-ref']);
    expect(sbomRefs).toContain(decoded);
    const refs = entry['references'] as Array<{ id: string; source: { name: string } }>;
    expect(refs.find((r) => r.id === 'GHSA-aaaa-bbbb-cccc')?.source.name).toBe('GitHub Security Advisory (GHSA)');
    expect(refs.find((r) => r.id === 'RUSTSEC-2024-0001')?.source.name).toBe('RustSec Advisory Database');
  });

  it('keeps a bare bom-ref when no SBOM serial is supplied', () => {
    const graph = baseGraph([npmNode('a', '1.0.0')]);
    const vex = exportCycloneDxVex(graph, [
      {
        canonicalId: 'X', aliases: [], packagePurl: 'pkg:npm/a@1.0.0', summary: 's', severity: 'LOW',
        fixedVersions: [], sourceAttribution: 'OSV.dev', sourceUrl: 'https://osv.dev/x',
      },
    ]);
    expect(((vex['vulnerabilities'] as Array<{ affects: Array<{ ref: string }> }>)[0]!).affects[0]!.ref).toBe('pkg:npm/a@1.0.0');
  });
});

describe('BSI auditor honesty', () => {
  it('does not count a malformed sha512 value, and audit agrees with the exporter', () => {
    const bogus = npmNode('bogus', '1.0.0', { integritySha512: 'sha512-AAAA' });
    const real = npmNode('real', '1.0.0', {
      integritySha512:
        'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==',
    });
    expect(hasValidSha512(bogus)).toBe(false);
    expect(hasValidSha512(real)).toBe(true);

    const graph = baseGraph([bogus, real]);
    const sha = auditBsiCompliance(graph).checks.find((c) => c.id === 'bsi-sha512')!;
    expect(sha.coveredCount).toBe(1);
    expect(sha.status).toBe('partial');
    const hashed = (exportCycloneDxSbom(graph)['components'] as Array<{ hashes?: unknown[] }>).filter((c) => c.hashes);
    expect(hashed).toHaveLength(sha.coveredCount);
  });

  it('requires an email or URI for the SBOM creator (partial otherwise)', () => {
    const graph = baseGraph([npmNode('a', '1.0.0')]);
    const check = (creator?: string) =>
      auditBsiCompliance(graph, { creator }).checks.find((c) => c.id === 'bsi-sbom-creator')!;
    expect(check('bob').status).toBe('partial');
    expect(check('security@example.org').status).toBe('pass');
    expect(check('https://example.org/security').status).toBe('pass');
    expect(check(undefined).status).toBe('gap');
  });

  it('counts only SPDX-syntax licenses as SPDX coverage', () => {
    const graph = baseGraph([
      npmNode('a', '1.0.0', { license: 'MIT' }),
      npmNode('b', '1.0.0', { license: 'SEE LICENSE IN LICENSE.md' }),
      npmNode('c', '1.0.0', { license: 'MIT, Apache-2.0' }),
    ]);
    const lic = auditBsiCompliance(graph).checks.find((c) => c.id === 'bsi-component-license')!;
    expect(lic.coveredCount).toBe(2);
    expect(lic.details).toMatch(/1 carry non-SPDX/);
  });

  it('reports bsi:component:* as partial/gap and excludes self-attested checks from the score', () => {
    const graph = baseGraph([npmNode('a', '1.0.0')]);
    const report = auditBsiCompliance(graph);
    const props = report.checks.find((c) => c.id === 'bsi-component-properties')!;
    expect(props.status).toBe('gap');
    expect(props.details).toMatch(/not emitted|intentionally not emitted/);

    const scored = report.checks.filter((c) => c.id !== 'bsi-sbom-timestamp' && c.id !== 'bsi-vex-separation');
    const expected = Math.round(scored.reduce((s, c) => s + c.coveragePercent, 0) / scored.length);
    expect(report.overallScore).toBe(expected);
  });

  it('validates SPDX expression syntax', () => {
    expect(isSpdxExpressionSyntax('MIT')).toBe(true);
    expect(isSpdxExpressionSyntax('Apache-2.0 OR (MIT AND BSD-3-Clause)')).toBe(true);
    expect(isSpdxExpressionSyntax('GPL-2.0-only WITH Classpath-exception-2.0')).toBe(true);
    expect(isSpdxExpressionSyntax('SEE LICENSE IN LICENSE.md')).toBe(false);
    expect(isSpdxExpressionSyntax('MIT OR')).toBe(false);
    expect(isSpdxExpressionSyntax('(MIT')).toBe(false);
    expect(isSpdxExpressionSyntax('UNLICENSED')).toBe(false);
    expect(isSpdxLicenseValue('MIT, Apache-2.0')).toBe(true);
  });
});

describe('CLI regressions', () => {
  it('exits 2 for --fail-on without --osv instead of a false green gate', async () => {
    let err = '';
    let out = '';
    const code = await runCli(['audit', path.join(REPO_ROOT, 'package-lock.json'), '--fail-on', 'high'], {
      stdout: (s) => (out += s),
      stderr: (s) => (err += s),
    });
    expect(code).toBe(2);
    expect(err).toMatch(/--fail-on requires --osv/);
    expect(out).not.toMatch(/Gate Result\s*: PASS/);
  });

  it('surfaces OSV warnings on stderr and in the JSON report', async () => {
    let err = '';
    let out = '';
    const code = await runCli(['audit', path.join(REPO_ROOT, 'package-lock.json'), '--osv', '--json'], {
      stdout: (s) => (out += s),
      stderr: (s) => (err += s),
      fetchImpl: async () => new Response('{}', { status: 200 }),
    });
    expect(code).toBe(0);
    expect(err).toMatch(/Warning: .*NOT checked/);
    const report = JSON.parse(out) as { osvWarnings: string[] };
    expect(report.osvWarnings.join(' ')).toMatch(/NOT checked/);
  });

  it('`npm run --silent cli -- ... --json` yields parseable JSON without npm run banner noise', async () => {
    const run = (silent: boolean) =>
      new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
        const args = ['run', ...(silent ? ['--silent'] : []), 'cli', '--', 'audit', 'package-lock.json', '--json'];
        execFile('npm', args, { cwd: REPO_ROOT, maxBuffer: 20 * 1024 * 1024 }, (e, stdout, stderr) =>
          e ? reject(e) : resolve({ stdout, stderr }),
        );
      });
    const silent = await run(true);
    expect(() => JSON.parse(silent.stdout)).not.toThrow();
    const noisy = await run(false);
    // npm <= 11 writes the `> lockprism@...` banner to stdout; npm 12+ writes `npm notice run ...` to stderr.
    expect(() => JSON.parse(`${noisy.stderr}${noisy.stdout}`)).toThrow();
  }, 60000);
});

describe('UI / build hardening', () => {
  it('strips unsafe-inline from script-src only (style-src keeps it)', () => {
    const html = readFileSync(path.join(REPO_ROOT, 'index.html'), 'utf8');
    expect(html).toMatch(/script-src 'self' 'unsafe-inline'/); // dev mode still works
    const prod = stripScriptUnsafeInline(html);
    expect(prod).toMatch(/script-src 'self';/);
    expect(prod).not.toMatch(/script-src[^;]*unsafe-inline/);
    expect(prod).toMatch(/style-src 'self' 'unsafe-inline'/);
    expect(prod).toContain('connect-src');
  });

  it('safeHttpUrl only passes http(s) URLs', () => {
    expect(safeHttpUrl('https://osv.dev/vulnerability/X')).toBe('https://osv.dev/vulnerability/X');
    expect(safeHttpUrl('http://example.org/a')).toBe('http://example.org/a');
    expect(safeHttpUrl('javascript:alert(1)')).toBe('#');
    expect(safeHttpUrl('data:text/html,<script>1</script>')).toBe('#');
    expect(safeHttpUrl('not a url')).toBe('#');
  });

  it('keeps hardcoded mock/placeholder data out of production modules (AGENTS rule 5)', () => {
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = path.join(dir, entry);
        if (statSync(full).isDirectory()) walk(full);
        else if (/\.(ts|tsx)$/.test(entry) && /PLACEHOLDER_SHA512|PLACEHOLDER_/.test(readFileSync(full, 'utf8'))) {
          offenders.push(path.relative(REPO_ROOT, full));
        }
      }
    };
    for (const d of ['core', 'components', 'workers', 'cli']) walk(path.join(REPO_ROOT, 'src', d));
    expect(offenders).toEqual([]);
  });
});
