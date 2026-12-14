import { describe, expect, it } from 'vitest';
import { scanOsvVulnerabilities } from '../src/core/security/osvClient';
import type { PackageNode } from '../src/core/types';

function makePackage(name: string, version: string, ecosystem: 'npm' | 'Cargo' = 'npm'): PackageNode {
  return {
    id: ecosystem === 'Cargo' ? `pkg:cargo/${name}@${version}` : `pkg:npm/${name}@${version}`,
    name,
    version,
    ecosystem,
    isDirect: true,
    isDev: false,
    depth: 1,
  };
}

describe('OSV.dev client', () => {
  it('chunks querybatch requests strictly to <= 1000 PURLs per request (2,050 packages -> 1000, 1000, 50)', async () => {
    const nodes: PackageNode[] = Array.from({ length: 2050 }, (_, i) =>
      makePackage(`pkg-${i}`, '1.0.0'),
    );

    const batchSizes: number[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      expect(url).toBe('https://api.osv.dev/v1/querybatch');
      const parsed = JSON.parse(String(init?.body ?? '{}')) as { queries?: unknown[] };
      const count = parsed.queries?.length ?? 0;
      batchSizes.push(count);
      expect(count).toBeLessThanOrEqual(1000);

      return new Response(
        JSON.stringify({
          results: Array.from({ length: count }, () => ({})),
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    // Even if a caller passes batchSize > 1000, client must strictly clamp to <= 1000
    const result = await scanOsvVulnerabilities(nodes, {
      fetchImpl: mockFetch,
      batchSize: 2500,
    });

    expect(batchSizes).toEqual([1000, 1000, 50]);
    expect(result.findings).toEqual([]);
    expect(result.queriedPurls).toBe(2050);
  });

  it('enforces GET /v1/vulns/{id} concurrency strictly <= 6', async () => {
    const node = makePackage('heavy-vuln-pkg', '1.0.0');
    const vulnIds = Array.from({ length: 20 }, (_, i) => `GHSA-test-0000-${String(i).padStart(4, '0')}`);

    let activeVulnFetches = 0;
    let maxActiveVulnFetches = 0;

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      if (url.endsWith('/v1/querybatch')) {
        return new Response(
          JSON.stringify({
            results: [{ vulns: vulnIds.map((id) => ({ id })) }],
          }),
          { status: 200 },
        );
      }

      if (url.includes('/v1/vulns/')) {
        activeVulnFetches += 1;
        if (activeVulnFetches > maxActiveVulnFetches) {
          maxActiveVulnFetches = activeVulnFetches;
        }
        await new Promise((resolve) => setTimeout(resolve, 15));
        activeVulnFetches -= 1;

        const id = decodeURIComponent(url.split('/v1/vulns/')[1] ?? '');
        return new Response(
          JSON.stringify({
            id,
            summary: `Advisory ${id}`,
            affected: [
              {
                package: { name: 'heavy-vuln-pkg', ecosystem: 'npm' },
                ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
              },
            ],
            severity: [
              { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
            ],
          }),
          { status: 200 },
        );
      }

      return new Response('Not Found', { status: 404 });
    };

    // Even if caller requests maxConcurrency: 20, client must clamp strictly <= 6
    const result = await scanOsvVulnerabilities([node], {
      fetchImpl: mockFetch,
      maxConcurrency: 20,
    });

    expect(maxActiveVulnFetches).toBeLessThanOrEqual(6);
    expect(maxActiveVulnFetches).toBeGreaterThanOrEqual(1);
    expect(result.findings).toHaveLength(20);
  });

  it('deduplicates 10 overlapping CVE/GHSA/RUSTSEC records into 5 equivalence classes via Union-Find before counting', async () => {
    const node = makePackage('crypto-crate', '0.9.0', 'Cargo');

    // 10 raw OSV records forming exactly 5 equivalence classes:
    // Class 1 (3 records transitive chain): RUSTSEC-2024-0001 <-> GHSA-1111-1111-1111 <-> CVE-2024-10001
    // Class 2 (2 records): GHSA-2222-2222-2222 <-> CVE-2024-20002
    // Class 3 (2 records): RUSTSEC-2024-0003 <-> GHSA-3333-3333-3333
    // Class 4 (2 records): OSV-2024-4000 <-> CVE-2024-40004
    // Class 5 (1 standalone record): RUSTSEC-2024-0005
    const records: Record<string, Record<string, unknown>> = {
      'RUSTSEC-2024-0001': {
        id: 'RUSTSEC-2024-0001',
        aliases: ['GHSA-1111-1111-1111'],
        summary: 'Class 1 memory safety bug',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
      },
      'GHSA-1111-1111-1111': {
        id: 'GHSA-1111-1111-1111',
        aliases: ['CVE-2024-10001'],
        summary: 'Class 1 GHSA mirror',
      },
      'CVE-2024-10001': {
        id: 'CVE-2024-10001',
        aliases: ['RUSTSEC-2024-0001'],
        summary: 'Class 1 NVD CVE record',
      },
      'GHSA-2222-2222-2222': {
        id: 'GHSA-2222-2222-2222',
        aliases: ['CVE-2024-20002'],
        summary: 'Class 2 bug',
      },
      'CVE-2024-20002': {
        id: 'CVE-2024-20002',
        aliases: ['GHSA-2222-2222-2222'],
        summary: 'Class 2 CVE',
      },
      'RUSTSEC-2024-0003': {
        id: 'RUSTSEC-2024-0003',
        aliases: ['GHSA-3333-3333-3333'],
        summary: 'Class 3 bug',
      },
      'GHSA-3333-3333-3333': {
        id: 'GHSA-3333-3333-3333',
        aliases: [],
        summary: 'Class 3 GHSA',
      },
      'OSV-2024-4000': {
        id: 'OSV-2024-4000',
        aliases: ['CVE-2024-40004'],
        summary: 'Class 4 bug',
      },
      'CVE-2024-40004': {
        id: 'CVE-2024-40004',
        aliases: [],
        summary: 'Class 4 CVE',
      },
      'RUSTSEC-2024-0005': {
        id: 'RUSTSEC-2024-0005',
        aliases: [],
        summary: 'Class 5 standalone',
      },
    };

    const allIds = Object.keys(records);
    expect(allIds).toHaveLength(10);

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/v1/querybatch')) {
        return new Response(
          JSON.stringify({ results: [{ vulns: allIds.map((id) => ({ id })) }] }),
          { status: 200 },
        );
      }
      const id = decodeURIComponent(url.split('/v1/vulns/')[1] ?? '');
      const rec = records[id];
      return new Response(JSON.stringify(rec), { status: 200 });
    };

    const result = await scanOsvVulnerabilities([node], { fetchImpl: mockFetch });

    expect(result.rawRecordCount).toBe(10);
    expect(result.deduplicatedCount).toBe(5);
    expect(result.findings).toHaveLength(5);

    const canonicalIds = result.findings.map((f) => f.canonicalId).sort();
    expect(canonicalIds).toEqual([
      'CVE-2024-10001',
      'CVE-2024-20002',
      'CVE-2024-40004',
      'GHSA-3333-3333-3333',
      'RUSTSEC-2024-0005',
    ]);

    const class1 = result.findings.find((f) => f.canonicalId === 'CVE-2024-10001');
    expect(class1?.aliases).toEqual(['GHSA-1111-1111-1111', 'RUSTSEC-2024-0001']);
    expect(class1?.cvss31Score).toBe(9.8);
    expect(class1?.severity).toBe('CRITICAL');
  });

  it('extracts fixed versions strictly from affected[] entries matching the exact queried package name', async () => {
    const node = makePackage('lodash', '4.17.15');

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/v1/querybatch')) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-jf85-cpcp-j695' }] }] }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          id: 'GHSA-jf85-cpcp-j695',
          summary: 'Prototype pollution in lodash',
          affected: [
            {
              package: { name: 'lodash-es', ecosystem: 'npm' },
              ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.9.9' }] }],
            },
            {
              package: { name: 'unrelated-pkg', ecosystem: 'npm' },
              ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '8.8.8' }] }],
            },
            {
              package: { name: 'lodash', ecosystem: 'npm' },
              ranges: [
                {
                  type: 'SEMVER',
                  events: [{ introduced: '0' }, { fixed: '4.17.19' }, { fixed: '4.17.21' }],
                },
              ],
            },
          ],
          database_specific: { severity: 'MODERATE' },
          severity: [
            {
              type: 'CVSS_V4',
              score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
            },
          ],
        }),
        { status: 200 },
      );
    };

    const result = await scanOsvVulnerabilities([node], { fetchImpl: mockFetch });
    expect(result.findings).toHaveLength(1);
    const finding = result.findings[0];
    expect(finding?.fixedVersions).toEqual(['4.17.19', '4.17.21']);
    expect(finding?.fixedVersions).not.toContain('9.9.9');
    expect(finding?.fixedVersions).not.toContain('8.8.8');
    // CVSS v4.0 only -> cvss31Score undefined, falls back to MODERATE -> MEDIUM
    expect(finding?.cvss31Score).toBeUndefined();
    expect(finding?.severity).toBe('MEDIUM');
    expect(finding?.sourceAttribution.length).toBeGreaterThan(0);
    expect(finding?.sourceUrl).toContain('http');
  });

  it('handles empty HTTP 200 {} and { results: [{}] } responses honestly without crashing', async () => {
    const node = makePackage('clean-pkg', '1.0.0');

    const emptyObjFetch: typeof fetch = async () => new Response('{}', { status: 200 });
    const res1 = await scanOsvVulnerabilities([node], { fetchImpl: emptyObjFetch });
    expect(res1.findings).toEqual([]);

    const emptyResultFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ results: [{}] }), { status: 200 });
    const res2 = await scanOsvVulnerabilities([node], { fetchImpl: emptyResultFetch });
    expect(res2.findings).toEqual([]);
  });

  it('supports AbortSignal cancellation cleanly', async () => {
    const node = makePackage('slow-pkg', '1.0.0');
    const controller = new AbortController();
    controller.abort();

    let fetchCalls = 0;
    const mockFetch: typeof fetch = async (_input, init) => {
      fetchCalls += 1;
      if (init?.signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }
      return new Response(JSON.stringify({ results: [{}] }), { status: 200 });
    };

    await expect(
      scanOsvVulnerabilities([node], {
        fetchImpl: mockFetch,
        signal: controller.signal,
      }),
    ).rejects.toThrow();
    expect(fetchCalls).toBeLessThanOrEqual(1);
  });
});
