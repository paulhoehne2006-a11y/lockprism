import { describe, expect, it, vi } from 'vitest';
import {
  createTrackedFetch,
  type NetworkAuditEntry,
} from '../src/components/networkTracker';
import {
  buildUpgradeCommand,
  classifySemverBump,
} from '../src/components/uiHelpers';
import type { PackageNode } from '../src/core/types';

function makePackageNode(overrides: Partial<PackageNode> = {}): PackageNode {
  return {
    id: 'pkg:npm/lodash@4.17.15',
    name: 'lodash',
    version: '4.17.15',
    ecosystem: 'npm',
    isDirect: true,
    isDev: false,
    depth: 1,
    ...overrides,
  };
}

describe('createTrackedFetch', () => {
  it('classifies osv-querybatch, computes exact UTF-8 payloadBytesSent, and preserves exact Response', async () => {
    const entries: NetworkAuditEntry[] = [];
    const mockResponse = new Response(JSON.stringify({ results: [{ vulns: [] }] }), {
      status: 200,
      headers: { 'content-type': 'application/json', 'x-custom': 'untouched' },
    });
    const baseFetch = vi.fn<typeof fetch>().mockResolvedValue(mockResponse);
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);

    // Includes multi-byte UTF-8 characters (€ = 3 bytes, ü = 2 bytes) so byte length > string length.
    const body = JSON.stringify({
      queries: [
        { package: { purl: 'pkg:npm/lodash@4.17.15' } },
        { package: { purl: 'pkg:npm/fü-€@1.0.0' } },
      ],
    });
    const expectedBytes = new TextEncoder().encode(body).byteLength;
    expect(expectedBytes).toBeGreaterThan(body.length);

    const response = await trackedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    });

    // Zero mutation of fetch response (exact object reference & headers/body intact).
    expect(response).toBe(mockResponse);
    expect(response.status).toBe(200);
    expect(response.headers.get('x-custom')).toBe('untouched');
    expect(await response.json()).toEqual({ results: [{ vulns: [] }] });

    expect(entries).toHaveLength(1);
    const entry = entries[0]!;
    expect(entry.method).toBe('POST');
    expect(entry.host).toBe('api.osv.dev');
    expect(entry.pathname).toBe('/v1/querybatch');
    expect(entry.purpose).toBe('osv-querybatch');
    expect(entry.payloadBytesSent).toBe(expectedBytes);
    expect(entry.status).toBe(200);
    expect(entry.durationMs).toBeGreaterThanOrEqual(0);
    expect(entry.note).toContain('2 PURLs');
    expect(entry.note).toContain('0 raw lockfile bytes');
  });

  it('classifies osv-vuln, deps-dev, github-raw, and other hosts/paths accurately', async () => {
    const entries: NetworkAuditEntry[] = [];
    const baseFetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const status = url.includes('missing') ? 404 : 200;
      return new Response('{}', { status });
    });
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);

    await trackedFetch('https://api.osv.dev/v1/vulns/GHSA-jf85-cpcp-j695');
    await trackedFetch(new URL('https://api.deps.dev/v3/systems/npm/packages/lodash/versions/4.17.15'));
    await trackedFetch('https://raw.githubusercontent.com/org/repo/main/package-lock.json');
    await trackedFetch('https://raw.githubusercontent.com/org/repo/main/missing.lock');
    await trackedFetch('https://example.org/custom/path');

    expect(entries).toHaveLength(5);

    expect(entries[0]).toMatchObject({
      method: 'GET',
      host: 'api.osv.dev',
      pathname: '/v1/vulns/GHSA-jf85-cpcp-j695',
      purpose: 'osv-vuln',
      status: 200,
      payloadBytesSent: 0,
    });
    expect(entries[0]!.note).toContain('GHSA-jf85-cpcp-j695');

    expect(entries[1]).toMatchObject({
      method: 'GET',
      host: 'api.deps.dev',
      pathname: '/v3/systems/npm/packages/lodash/versions/4.17.15',
      purpose: 'deps-dev',
      status: 200,
      payloadBytesSent: 0,
    });

    expect(entries[2]).toMatchObject({
      method: 'GET',
      host: 'raw.githubusercontent.com',
      pathname: '/org/repo/main/package-lock.json',
      purpose: 'github-raw',
      status: 200,
      payloadBytesSent: 0,
    });
    expect(entries[2]!.note).toContain('package-lock.json');

    expect(entries[3]).toMatchObject({
      host: 'raw.githubusercontent.com',
      purpose: 'github-raw',
      status: 404,
    });

    expect(entries[4]).toMatchObject({
      host: 'example.org',
      pathname: '/custom/path',
      purpose: 'other',
      status: 200,
    });
  });

  it('measures binary ArrayBuffer and Uint8Array payload lengths accurately', async () => {
    const entries: NetworkAuditEntry[] = [];
    const baseFetch = vi.fn<typeof fetch>().mockResolvedValue(new Response('ok', { status: 201 }));
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);

    const bytes = new Uint8Array([1, 2, 3, 4, 5]);
    await trackedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      body: bytes,
    });

    const buf = new ArrayBuffer(12);
    await trackedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      body: buf,
    });

    expect(entries[0]!.payloadBytesSent).toBe(5);
    expect(entries[1]!.payloadBytesSent).toBe(12);
  });

  it('logs status="aborted" when request is aborted via AbortController or AbortError and rethrows', async () => {
    const entries: NetworkAuditEntry[] = [];
    const controller = new AbortController();
    controller.abort();

    const abortErr = new Error('The operation was aborted.');
    abortErr.name = 'AbortError';

    const baseFetch = vi.fn<typeof fetch>().mockRejectedValue(abortErr);
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);

    await expect(
      trackedFetch('https://api.osv.dev/v1/vulns/CVE-2021-23337', {
        signal: controller.signal,
      }),
    ).rejects.toBe(abortErr);

    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      host: 'api.osv.dev',
      pathname: '/v1/vulns/CVE-2021-23337',
      purpose: 'osv-vuln',
      status: 'aborted',
    });
  });

  it('logs status="error" on network failures and rethrows original error', async () => {
    const entries: NetworkAuditEntry[] = [];
    const netErr = new TypeError('Failed to fetch');
    const baseFetch = vi.fn<typeof fetch>().mockRejectedValue(netErr);
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);

    await expect(
      trackedFetch('https://api.deps.dev/v3/systems/cargo/packages/serde/versions/1.0.210'),
    ).rejects.toBe(netErr);

    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      host: 'api.deps.dev',
      purpose: 'deps-dev',
      status: 'error',
    });
  });

  it('isolates telemetry callback exceptions so fetch still succeeds cleanly', async () => {
    const mockResponse = new Response('{"ok":true}', { status: 200 });
    const baseFetch = vi.fn<typeof fetch>().mockResolvedValue(mockResponse);
    const trackedFetch = createTrackedFetch(() => {
      throw new Error('telemetry sink exploded');
    }, baseFetch);

    const response = await trackedFetch('https://api.osv.dev/v1/vulns/OSV-1');
    expect(response).toBe(mockResponse);
  });
});

describe('classifySemverBump', () => {
  it('classifies major, minor, patch, prerelease, and other version transitions', () => {
    expect(classifySemverBump('1.2.3', '2.0.0')).toBe('major');
    expect(classifySemverBump('v1.2.3', 'v2.4.1')).toBe('major');
    expect(classifySemverBump('2.0.0', '1.9.9')).toBe('major');

    expect(classifySemverBump('1.2.3', '1.3.0')).toBe('minor');
    expect(classifySemverBump('1.2.3', '1.3.4')).toBe('minor');

    expect(classifySemverBump('4.17.15', '4.17.21')).toBe('patch');

    expect(classifySemverBump('1.2.3-alpha.1', '1.2.3-beta.1')).toBe('prerelease');
    expect(classifySemverBump('1.2.3', '2.0.0-rc.1')).toBe('prerelease');
    expect(classifySemverBump('1.2.3-rc.1', '1.2.3')).toBe('prerelease');

    expect(classifySemverBump('1.2.3', '1.2.3')).toBe('other');
    expect(classifySemverBump('1.2.3+build.1', '1.2.3+build.2')).toBe('other');
    expect(classifySemverBump('latest', 'next')).toBe('other');
  });
});

describe('buildUpgradeCommand', () => {
  it('generates exact npm upgrade commands for direct prod, direct dev, and transitive packages', () => {
    const directProd = makePackageNode({
      name: 'lodash',
      ecosystem: 'npm',
      isDirect: true,
      isDev: false,
    });
    expect(buildUpgradeCommand(directProd, '4.17.21')).toBe('npm install lodash@4.17.21');
    expect(buildUpgradeCommand(directProd, '')).toBe('npm update lodash');

    const directDev = makePackageNode({
      id: 'pkg:npm/vitest@3.1.3',
      name: 'vitest',
      version: '3.1.3',
      ecosystem: 'npm',
      isDirect: true,
      isDev: true,
    });
    expect(buildUpgradeCommand(directDev, '3.1.5')).toBe('npm install -D vitest@3.1.5');

    const transitive = makePackageNode({
      id: 'pkg:npm/fast-uri@3.1.8',
      name: 'fast-uri',
      version: '3.1.8',
      ecosystem: 'npm',
      isDirect: false,
      isDev: false,
      depth: 3,
    });
    expect(buildUpgradeCommand(transitive, '3.1.9')).toBe(
      'npm update fast-uri # target >= 3.1.9',
    );
    expect(buildUpgradeCommand(transitive, '   ')).toBe('npm update fast-uri');
  });

  it('generates exact Cargo upgrade commands for Rust crates', () => {
    const cargoCrate = makePackageNode({
      id: 'pkg:cargo/serde@1.0.210',
      name: 'serde',
      version: '1.0.210',
      ecosystem: 'Cargo',
      isDirect: true,
      isDev: false,
    });

    expect(buildUpgradeCommand(cargoCrate, '1.0.215')).toBe(
      'cargo update -p serde --precise 1.0.215',
    );
    expect(buildUpgradeCommand(cargoCrate, '')).toBe('cargo update -p serde');
  });
});
