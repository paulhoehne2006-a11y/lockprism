import { describe, expect, it, afterEach } from 'vitest';
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import yaml from 'js-yaml';
import { DEMO_NPM_VULNERABLE_LOCKFILE } from '../src/fixtures/demoNpmVulnerable';

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_ENTRY = path.join(REPO_ROOT, 'src', 'cli', 'index.ts');
const MOCK_OSV_PRELOAD_URL = pathToFileURL(
  path.join(REPO_ROOT, 'tests', 'helpers', 'mockOsvPreload.mjs'),
).href;

interface SpawnResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function runCliSubprocess(args: string[], options?: { mockOsv?: boolean }): Promise<SpawnResult> {
  const nodeArgs = ['--import', 'tsx'];
  if (options?.mockOsv) {
    nodeArgs.push('--import', MOCK_OSV_PRELOAD_URL);
  }
  nodeArgs.push(CLI_ENTRY, ...args);

  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      nodeArgs,
      {
        cwd: REPO_ROOT,
        maxBuffer: 10 * 1024 * 1024,
      },
      (err, stdout, stderr) => {
        if (err && typeof (err as NodeJS.ErrnoException).code === 'string') {
          reject(err);
          return;
        }
        const exitCode =
          err && typeof (err as { code?: unknown }).code === 'number'
            ? ((err as { code: number }).code)
            : err
              ? 1
              : 0;
        resolve({ exitCode, stdout, stderr });
      },
    );
  });
}

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'lockprism-cli-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && existsSync(dir)) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('LockPrism CLI (real subprocess)', () => {
  it('audits the repository own package-lock.json with exit code 0, valid JSON stdout, and separate BSI-compliant SBOM & VEX files', async () => {
    const dir = makeTempDir();
    const outSbom = path.join(dir, 'lockprism.sbom.json');
    const outVex = path.join(dir, 'lockprism.vex.json');

    const res = await runCliSubprocess([
      'audit',
      'package-lock.json',
      '--creator',
      'ci@lockprism.dev',
      '--out-sbom',
      outSbom,
      '--out-vex',
      outVex,
      '--json',
    ]);

    expect(res.exitCode).toBe(0);

    const report = JSON.parse(res.stdout) as Record<string, unknown>;
    expect(report['rootName']).toBe('lockprism');
    expect(report['format']).toBe('npm-v3');
    expect(Number(report['packageCount'])).toBeGreaterThan(0);
    expect(report['osvScanned']).toBe(false);
    expect(report['thresholdExceeded']).toBe(false);

    const bsiAudit = report['bsiAudit'] as Record<string, unknown> | undefined;
    expect(bsiAudit?.['sbomCreatorConfigured']).toBe(true);
    expect(bsiAudit?.['sbomCreatorValue']).toBe('ci@lockprism.dev');

    // Verify separate SBOM file on disk strictly omits `vulnerabilities` (BSI Section 8.1.14)
    expect(existsSync(outSbom)).toBe(true);
    const sbom = JSON.parse(readFileSync(outSbom, 'utf8')) as Record<string, unknown>;
    expect(sbom['bomFormat']).toBe('CycloneDX');
    expect(sbom['specVersion']).toBe('1.6');
    expect('vulnerabilities' in sbom).toBe(false);
    expect(Array.isArray(sbom['components'])).toBe(true);

    // Verify separate VEX file on disk
    expect(existsSync(outVex)).toBe(true);
    const vex = JSON.parse(readFileSync(outVex, 'utf8')) as Record<string, unknown>;
    expect(vex['bomFormat']).toBe('CycloneDX');
    expect(vex['specVersion']).toBe('1.6');
    expect(Array.isArray(vex['vulnerabilities'])).toBe(true);
  }, 20000);

  it('exits with code 1 when --osv --fail-on high threshold is exceeded and writes valid SBOM/VEX with matching bom-refs', async () => {
    const dir = makeTempDir();
    const lockfilePath = path.join(dir, 'package-lock.json');
    const outSbom = path.join(dir, 'vuln.sbom.json');
    const outVex = path.join(dir, 'vuln.vex.json');
    writeFileSync(lockfilePath, DEMO_NPM_VULNERABLE_LOCKFILE, 'utf8');

    const res = await runCliSubprocess(
      [
        'audit',
        lockfilePath,
        '--osv',
        '--fail-on',
        'high',
        '--creator',
        'security@example.org',
        '--out-sbom',
        outSbom,
        '--out-vex',
        outVex,
        '--json',
      ],
      { mockOsv: true },
    );

    expect(res.exitCode).toBe(1);

    const report = JSON.parse(res.stdout) as Record<string, unknown>;
    expect(report['osvScanned']).toBe(true);
    expect(report['thresholdExceeded']).toBe(true);

    const vulns = report['vulnerabilities'] as Array<Record<string, unknown>> | undefined;
    expect(Array.isArray(vulns)).toBe(true);
    expect(vulns?.length).toBeGreaterThanOrEqual(1);
    expect(vulns?.[0]?.['canonicalId']).toBe('CVE-2020-8203');
    expect(vulns?.[0]?.['severity']).toBe('HIGH');

    // Verify SBOM & VEX files were STILL written despite exit code 1
    expect(existsSync(outSbom)).toBe(true);
    expect(existsSync(outVex)).toBe(true);

    const sbom = JSON.parse(readFileSync(outSbom, 'utf8')) as Record<string, unknown>;
    expect('vulnerabilities' in sbom).toBe(false);
    const sbomComponents = (sbom['components'] as Array<{ 'bom-ref': string }> | undefined) ?? [];
    const sbomRefs = new Set(sbomComponents.map((c) => c['bom-ref']));
    const sbomSerial = String(sbom['serialNumber']);

    const vex = JSON.parse(readFileSync(outVex, 'utf8')) as Record<string, unknown>;
    const vexVulns =
      (vex['vulnerabilities'] as Array<{ id: string; affects?: Array<{ ref: string }> }> | undefined) ??
      [];
    expect(vexVulns.length).toBeGreaterThanOrEqual(1);
    for (const v of vexVulns) {
      // BOM-Link: urn:cdx:<sbom serial uuid>/<sbom version>#<percent-encoded bom-ref>
      const ref = v.affects?.[0]?.ref ?? '';
      const match = /^urn:cdx:([^/]+)\/(\d+)#(.+)$/.exec(ref);
      expect(match, `affects ref "${ref}" must be a BOM-Link`).not.toBeNull();
      expect(`urn:uuid:${match?.[1]}`).toBe(sbomSerial);
      expect(sbomRefs.has(decodeURIComponent(match?.[3] ?? ''))).toBe(true);
    }
  }, 20000);

  it('exits with code 0 when findings are strictly below --fail-on threshold (HIGH finding with --fail-on critical)', async () => {
    const dir = makeTempDir();
    const lockfilePath = path.join(dir, 'package-lock.json');
    writeFileSync(lockfilePath, DEMO_NPM_VULNERABLE_LOCKFILE, 'utf8');

    const res = await runCliSubprocess(
      ['audit', lockfilePath, '--osv', '--fail-on', 'critical', '--json'],
      { mockOsv: true },
    );

    expect(res.exitCode).toBe(0);
    const report = JSON.parse(res.stdout) as Record<string, unknown>;
    expect(report['osvScanned']).toBe(true);
    expect(report['thresholdExceeded']).toBe(false);
    expect(Array.isArray(report['vulnerabilities'])).toBe(true);
    expect((report['vulnerabilities'] as unknown[]).length).toBeGreaterThanOrEqual(1);
  }, 20000);

  it('exits non-zero with clear stderr message on missing file', async () => {
    const res = await runCliSubprocess(['audit', '/nonexistent/path/package-lock.json']);
    expect(res.exitCode).not.toBe(0);
    expect(res.stderr.length).toBeGreaterThan(0);
  }, 15000);
});

describe('CI workflows, documentation & ADRs verification', () => {
  it('validates .github/workflows/ci.yml YAML, minimal permissions, and CLI dogfood step', () => {
    const ciPath = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');
    expect(existsSync(ciPath)).toBe(true);

    const raw = readFileSync(ciPath, 'utf8');
    const parsed = yaml.load(raw) as Record<string, unknown>;
    expect(parsed).toBeDefined();
    expect(parsed['permissions']).toEqual({ contents: 'read' });
    expect(raw).toContain('npm run typecheck');
    expect(raw).toContain('npm test');
    expect(raw).toContain('npm run build');
    expect(raw).toContain('npm run --silent cli -- audit package-lock.json');
    expect(raw).not.toMatch(/npm run cli --/);
    expect(raw).not.toMatch(/actions\/(checkout|setup-node)@v4/);
  });

  it('validates .github/workflows/deploy.yml YAML, minimal permissions, and GitHub Pages deployment', () => {
    const deployPath = path.join(REPO_ROOT, '.github', 'workflows', 'deploy.yml');
    expect(existsSync(deployPath)).toBe(true);

    const raw = readFileSync(deployPath, 'utf8');
    const parsed = yaml.load(raw) as Record<string, unknown>;
    expect(parsed).toBeDefined();
    expect(parsed['permissions']).toEqual({
      contents: 'read',
      pages: 'write',
      'id-token': 'write',
    });
    expect(raw).toContain('actions/deploy-pages@v5');
    expect(raw).not.toMatch(/actions\/(checkout|setup-node)@v4/);
    expect(raw).toContain('dist');
  });

  it('verifies README.md, LICENSE, and all 4 ADRs exist in docs/adr/', () => {
    const expectedFiles = [
      'README.md',
      'LICENSE',
      'docs/adr/ADR-001-zero-backend-web-worker.md',
      'docs/adr/ADR-002-sbom-vex-separation-bsi.md',
      'docs/adr/ADR-003-osv-two-phase-and-alias-dedup.md',
      'docs/adr/ADR-004-deterministic-cvss31-roundup.md',
    ];

    for (const relPath of expectedFiles) {
      const fullPath = path.join(REPO_ROOT, relPath);
      expect(existsSync(fullPath), `Expected ${relPath} to exist`).toBe(true);
      expect(readFileSync(fullPath, 'utf8').trim().length).toBeGreaterThan(100);
    }
  });
});
