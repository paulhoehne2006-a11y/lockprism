import { describe, expect, it } from 'vitest';
import { auditBsiCompliance } from '../src/core/compliance/bsiAuditor';
import {
  buildComponentBomRef,
  exportCycloneDxSbom,
  exportCycloneDxVex,
} from '../src/core/compliance/cyclonedxExporter';
import { parseNpmLockfile } from '../src/core/parsers/npmParser';
import { parseCargoLockfile } from '../src/core/parsers/cargoParser';
import { DEMO_NPM_VULNERABLE_LOCKFILE } from '../src/fixtures/demoNpmVulnerable';
import { DEMO_CARGO_LOCKFILE } from '../src/fixtures/demoCargo';
import type { VulnerabilityFinding } from '../src/core/types';

function matchingNodeForProps(
  nodes: Array<{ id: string; resolvedUrl?: string }>,
  ref: string,
): { id: string; resolvedUrl?: string } | undefined {
  return nodes.find((n) => n.id === ref);
}

interface CycloneDxProperty {
  name: string;
  value: string;
}

interface CycloneDxComponent {
  'bom-ref': string;
  type: string;
  name: string;
  version: string;
  purl?: string;
  hashes?: Array<{ alg: string; content: string }>;
  properties?: CycloneDxProperty[];
}

interface CycloneDxVexVulnerability {
  id: string;
  affects?: Array<{ ref: string }>;
  source?: { name?: string; url?: string };
  ratings?: Array<{ method?: string; score?: number; severity?: string; vector?: string }>;
  analysis?: { state?: string };
}

describe('CycloneDX 1.6 SBOM & VEX exporter (BSI TR-03183-2 Section 8.1.14)', () => {
  it('exports valid CycloneDX 1.6 SBOM with BSI properties and strictly ZERO vulnerabilities key', () => {
    const graph = parseNpmLockfile(DEMO_NPM_VULNERABLE_LOCKFILE, 'package-lock.json');

    const sbom = exportCycloneDxSbom(graph, {
      creator: 'security@example.org',
      timestampUtc: '2026-12-14T12:00:00.000Z',
      serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
    });

    expect(sbom['bomFormat']).toBe('CycloneDX');
    expect(sbom['specVersion']).toBe('1.6');
    expect(sbom['version']).toBe(1);
    expect(sbom['serialNumber']).toBe('urn:uuid:11111111-2222-4333-8444-555555555555');

    const metadata = sbom['metadata'] as Record<string, unknown> | undefined;
    expect(metadata).toBeDefined();
    expect(metadata?.['timestamp']).toBe('2026-12-14T12:00:00.000Z');

    const components = sbom['components'] as CycloneDxComponent[] | undefined;
    expect(Array.isArray(components)).toBe(true);
    expect(components?.length).toBe(graph.nodes.length);

    const dependencies = sbom['dependencies'] as Array<Record<string, unknown>> | undefined;
    expect(Array.isArray(dependencies)).toBe(true);
    expect((dependencies?.length ?? 0) > 0).toBe(true);

    // Every component has required bsi:component:* properties
    for (const component of components ?? []) {
      const props = new Map((component.properties ?? []).map((p) => [p.name, p.value]));
      // executable / structured are NOT derivable from a lockfile and must never be fabricated
      expect(props.has('bsi:component:executable')).toBe(false);
      expect(props.has('bsi:component:structured')).toBe(false);
      if (matchingNodeForProps(graph.nodes, component['bom-ref'])?.resolvedUrl) {
        expect(props.get('bsi:component:archive')).toBe('archive');
      }

      const matchingNode = graph.nodes.find((n) => buildComponentBomRef(n) === component['bom-ref']);
      expect(matchingNode).toBeDefined();
      if (matchingNode?.filename) {
        expect(props.get('bsi:component:filename')).toBe(matchingNode.filename);
      }
    }

    // Verify SHA-512 SRI hashes decode cleanly to 128-char lowercase hex in SBOM
    const lodashComp = components?.find((c) => c['bom-ref'] === 'pkg:npm/lodash@4.17.15');
    expect(lodashComp).toBeDefined();
    const sha512Hash = lodashComp?.hashes?.find((h) => h.alg === 'SHA-512');
    expect(sha512Hash).toBeDefined();
    expect(sha512Hash?.content).toMatch(/^[a-f0-9]{128}$/);

    // STRICT BSI TR-03183-2 Section 8.1.14 invariant: NO vulnerabilities field anywhere on top-level SBOM
    expect('vulnerabilities' in sbom).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(sbom, 'vulnerabilities')).toBe(false);

    const roundTripped = JSON.parse(JSON.stringify(sbom)) as Record<string, unknown>;
    expect('vulnerabilities' in roundTripped).toBe(false);
  });

  it('exports Cargo.lock SHA-256 checksums strictly as SHA-256 and never fabricates SHA-512 in SBOM', () => {
    const cargoGraph = parseCargoLockfile(DEMO_CARGO_LOCKFILE, 'Cargo.lock');
    const sbom = exportCycloneDxSbom(cargoGraph);
    const components = (sbom['components'] as CycloneDxComponent[] | undefined) ?? [];

    expect(components.length).toBeGreaterThan(0);
    let sawSha256 = false;
    for (const comp of components) {
      for (const h of comp.hashes ?? []) {
        expect(h.alg).not.toBe('SHA-512');
        if (h.alg === 'SHA-256') {
          expect(h.content).toMatch(/^[a-f0-9]{64}$/);
          sawSha256 = true;
        }
      }
    }
    expect(sawSha256).toBe(true);
    expect('vulnerabilities' in sbom).toBe(false);
  });

  it('exports separate CycloneDX 1.6 VEX JSON linking affects[].ref to exact SBOM bom-refs', () => {
    const graph = parseNpmLockfile(DEMO_NPM_VULNERABLE_LOCKFILE, 'package-lock.json');
    const sbom = exportCycloneDxSbom(graph, {
      creator: 'security@example.org',
    });
    const sbomComponents = (sbom['components'] as CycloneDxComponent[] | undefined) ?? [];
    const sbomBomRefs = new Set(sbomComponents.map((c) => c['bom-ref']));

    const findings: VulnerabilityFinding[] = [
      {
        canonicalId: 'CVE-2020-8203',
        aliases: ['GHSA-p6mc-m468-83gw'],
        packagePurl: 'pkg:npm/lodash@4.17.15',
        summary: 'Prototype pollution in lodash',
        cvss31Vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H',
        cvss31Score: 7.4,
        severity: 'HIGH',
        fixedVersions: ['4.17.19'],
        sourceAttribution: 'GitHub Security Advisory (GHSA)',
        sourceUrl: 'https://github.com/advisories/GHSA-p6mc-m468-83gw',
      },
      {
        canonicalId: 'GHSA-fast-uri-0001',
        aliases: [],
        packagePurl: 'pkg:npm/fast-uri@3.1.8',
        summary: 'URI parsing issue in fast-uri',
        severity: 'MEDIUM',
        fixedVersions: ['3.1.9'],
        sourceAttribution: 'OSV.dev',
        sourceUrl: 'https://osv.dev/vulnerability/GHSA-fast-uri-0001',
      },
    ];

    const vex = exportCycloneDxVex(graph, findings, {
      creator: 'security@example.org',
      timestampUtc: '2026-12-14T12:00:00.000Z',
    });

    expect(vex['bomFormat']).toBe('CycloneDX');
    expect(vex['specVersion']).toBe('1.6');

    const vulns = vex['vulnerabilities'] as CycloneDxVexVulnerability[] | undefined;
    expect(Array.isArray(vulns)).toBe(true);
    expect(vulns).toHaveLength(2);

    for (const vuln of vulns ?? []) {
      const ref = vuln.affects?.[0]?.ref;
      expect(ref).toBeDefined();
      expect(sbomBomRefs.has(ref ?? '')).toBe(true);
    }

    // Even when findings exist, SBOM still has zero vulnerabilities key
    expect('vulnerabilities' in sbom).toBe(false);
  });
});

describe('BSI TR-03183-2 v2.1.0 Compliance Auditor', () => {
  it('honestly flags missing SHA-512 on Cargo.lock (never counting SHA-256 as SHA-512) and missing creators', () => {
    const cargoGraph = parseCargoLockfile(DEMO_CARGO_LOCKFILE, 'Cargo.lock');

    const reportWithoutCreator = auditBsiCompliance(cargoGraph);
    expect(reportWithoutCreator.standardVersion).toBe('BSI TR-03183-2 v2.1.0');
    expect(reportWithoutCreator.sbomCreatorConfigured).toBe(false);

    // SHA-512 check must be 'gap' with 0 covered on Cargo.lock
    const sha512Check = reportWithoutCreator.checks.find(
      (c) => /sha-?512/i.test(c.id) || /sha-?512/i.test(c.label),
    );
    expect(sha512Check).toBeDefined();
    expect(sha512Check?.status).toBe('gap');
    expect(sha512Check?.coveredCount).toBe(0);

    // Component creator must be 'gap' (never fabricated)
    const componentCreatorCheck = reportWithoutCreator.checks.find(
      (c) =>
        (c.category === 'component-additional' || c.category === 'component-required') &&
        /creator|supplier/i.test(c.label),
    );
    expect(componentCreatorCheck).toBeDefined();
    expect(componentCreatorCheck?.status).toBe('gap');

    // SBOM creator must be 'gap' when omitted
    const sbomCreatorCheckBefore = reportWithoutCreator.checks.find(
      (c) => c.category === 'sbom-metadata' && /creator/i.test(c.label),
    );
    expect(sbomCreatorCheckBefore).toBeDefined();
    expect(sbomCreatorCheckBefore?.status).toBe('gap');

    // Architecture separation check (8.1.14) must pass
    const sepCheck = reportWithoutCreator.checks.find((c) => c.bsiSection.includes('8.1.14'));
    expect(sepCheck).toBeDefined();
    expect(sepCheck?.status).toBe('pass');

    // Supplying SBOM creator turns SBOM creator check to 'pass' and raises score
    const reportWithCreator = auditBsiCompliance(cargoGraph, {
      creator: 'security@example.org',
    });
    expect(reportWithCreator.sbomCreatorConfigured).toBe(true);
    expect(reportWithCreator.sbomCreatorValue).toBe('security@example.org');

    const sbomCreatorCheckAfter = reportWithCreator.checks.find(
      (c) => c.category === 'sbom-metadata' && /creator/i.test(c.label),
    );
    expect(sbomCreatorCheckAfter?.status).toBe('pass');
    expect(reportWithCreator.overallScore).toBeGreaterThan(reportWithoutCreator.overallScore);
  });
});
