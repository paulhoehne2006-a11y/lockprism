import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { auditBsiCompliance } from '../core/compliance/bsiAuditor';
import {
  exportCycloneDxSbom,
  exportCycloneDxVex,
} from '../core/compliance/cyclonedxExporter';
import { enrichGraphWithMetrics } from '../core/graph/graphMetrics';
import { parseLockfile } from '../core/parsers/detectAndParse';
import { scanOsvVulnerabilities } from '../core/security/osvClient';
import type {
  BsiAuditReport,
  LockfileFormat,
  SeverityLevel,
  VulnerabilityFinding,
} from '../core/types';

export interface CliIo {
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
  fetchImpl?: typeof fetch;
}

export type FailOnSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface CliJsonReport {
  rootName: string;
  rootVersion: string;
  format: LockfileFormat;
  packageCount: number;
  directCount: number;
  transitiveCount: number;
  maxDepth: number;
  duplicateCount: number;
  cyclesDetected: string[][];
  bsiAudit: BsiAuditReport;
  osvScanned: boolean;
  osvWarnings: string[];
  vulnerabilities: VulnerabilityFinding[];
  thresholdExceeded: boolean;
  outSbomPath: string | null;
  outVexPath: string | null;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  NONE: 0,
  UNKNOWN: 0,
};

const FAIL_ON_RANK: Record<FailOnSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const HELP_TEXT = `LockPrism CLI — Local-First Supply Chain & BSI TR-03183-2 SBOM/VEX Auditor

Usage:
  npm run --silent cli -- audit <lockfile> [options]

Commands:
  audit <lockfile>        Parse lockfile, compute supply chain metrics, audit BSI compliance,
                          and optionally scan OSV.dev and export CycloneDX 1.6 SBOM/VEX files.

Options:
  --osv                   Opt-in live vulnerability scan against https://api.osv.dev
                          (zero network calls are made when omitted)
  --fail-on <level>       Exit with code 1 if any finding has severity >= <level> (requires --osv)
                          Allowed values: critical, high, medium, low
  --creator <email|url>   SBOM creator email or URI for BSI TR-03183-2 Section 5.2.1
  --out-sbom <path>       Write CycloneDX 1.6 SBOM JSON (strictly without vulnerabilities)
  --out-vex <path>        Write separate CycloneDX 1.6 VEX JSON linked by bom-ref
  --json                  Emit structured JSON audit report to stdout
  -h, --help              Show this help message and exit

Exit Codes:
  0  Audit completed and threshold (if configured) was not exceeded
  1  Vulnerability severity threshold (--fail-on) was exceeded
  2  Invalid usage, unreadable lockfile, parse failure, or runtime error
`;

function parseFailOn(raw: string): FailOnSeverity {
  const normalized = raw.trim().toLowerCase();
  if (
    normalized === 'critical' ||
    normalized === 'high' ||
    normalized === 'medium' ||
    normalized === 'low'
  ) {
    return normalized;
  }
  throw new Error(
    `Invalid --fail-on value "${raw}". Expected one of: critical, high, medium, low.`,
  );
}

function severityRank(level: SeverityLevel): number {
  return SEVERITY_RANK[level] ?? 0;
}

function formatTerminalReport(
  report: CliJsonReport,
  attackPathsByNode: Record<string, string[]>,
  failOn: FailOnSeverity | null,
): string {
  const lines: string[] = [];

  lines.push('LockPrism Supply Chain & BSI TR-03183-2 v2.1.0 Audit');
  lines.push('=====================================================');
  lines.push(`Project        : ${report.rootName}@${report.rootVersion}`);
  lines.push(`Format         : ${report.format}`);
  lines.push(
    `Packages       : ${report.packageCount} total (${report.directCount} direct, ${report.transitiveCount} transitive)`,
  );
  lines.push(`Max Depth      : ${report.maxDepth}`);
  lines.push(`Duplicates     : ${report.duplicateCount} package group(s)`);
  lines.push(`Cycles         : ${report.cyclesDetected.length} cycle(s)`);
  lines.push('');

  lines.push('Vulnerability Scan (OSV.dev)');
  lines.push('----------------------------');
  if (!report.osvScanned) {
    lines.push('Status         : Skipped (pass --osv for opt-in live lookup against https://api.osv.dev)');
  } else if (report.vulnerabilities.length === 0) {
    lines.push('Status         : 0 vulnerabilities found across queried PURLs');
    for (const w of report.osvWarnings) lines.push(`Warning        : ${w}`);
  } else {
    for (const w of report.osvWarnings) lines.push(`Warning        : ${w}`);
    const counts: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      NONE: 0,
      UNKNOWN: 0,
    };
    for (const v of report.vulnerabilities) {
      counts[v.severity] += 1;
    }
    lines.push(
      `Findings       : ${report.vulnerabilities.length} total ` +
        `(CRITICAL=${counts.CRITICAL}, HIGH=${counts.HIGH}, MEDIUM=${counts.MEDIUM}, LOW=${counts.LOW}, NONE/UNKNOWN=${counts.NONE + counts.UNKNOWN})`,
    );
    for (const finding of report.vulnerabilities) {
      const scoreText =
        finding.cvss31Score !== undefined ? `CVSS ${finding.cvss31Score.toFixed(1)}` : 'no CVSS3.1';
      const fixedText =
        finding.fixedVersions.length > 0 ? `fixed: ${finding.fixedVersions.join(', ')}` : 'no fix listed';
      const attackPath = attackPathsByNode[finding.packagePurl];
      const pathText = attackPath && attackPath.length > 0 ? attackPath.join(' -> ') : finding.packagePurl;
      lines.push(
        `  - [${finding.severity}] ${finding.canonicalId} (${scoreText}) on ${finding.packagePurl} | ${fixedText}`,
      );
      lines.push(`    Path: ${pathText}`);
    }
  }
  lines.push('');

  const { bsiAudit } = report;
  lines.push(`BSI TR-03183-2 v2.1.0 Compliance (${bsiAudit.overallScore}%)`);
  lines.push('----------------------------------------');
  lines.push(
    `Checks         : ${bsiAudit.passedChecks} pass, ${bsiAudit.partialChecks} partial, ${bsiAudit.gapChecks} gap (${bsiAudit.totalChecks} total)`,
  );
  for (const check of bsiAudit.checks) {
    const tag = check.status.toUpperCase().padEnd(7, ' ');
    const pct = `${check.coveragePercent}%`.padStart(4, ' ');
    lines.push(`  [${tag}] Sec ${check.bsiSection.padEnd(6, ' ')} ${pct}  ${check.label}`);
  }

  if (report.outSbomPath || report.outVexPath) {
    lines.push('');
    lines.push('Exported Artifacts');
    lines.push('------------------');
    if (report.outSbomPath) {
      lines.push(`SBOM (CycloneDX 1.6) : ${report.outSbomPath}`);
    }
    if (report.outVexPath) {
      lines.push(`VEX  (CycloneDX 1.6) : ${report.outVexPath}`);
    }
  }

  lines.push('');
  if (report.thresholdExceeded && failOn) {
    lines.push(`Gate Result    : FAIL (found vulnerability with severity >= ${failOn.toUpperCase()})`);
  } else if (failOn) {
    lines.push(`Gate Result    : PASS (no findings >= ${failOn.toUpperCase()})`);
  } else {
    lines.push('Gate Result    : PASS');
  }

  return lines.join('\n');
}

function writeFormattedJson(filePath: string, data: unknown): string {
  const resolved = resolve(filePath);
  mkdirSync(dirname(resolved), { recursive: true });
  writeFileSync(resolved, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  return resolved;
}

export async function runCli(argv: string[], io?: CliIo): Promise<number> {
  const stdout = io?.stdout ?? ((s: string) => process.stdout.write(s));
  const stderr = io?.stderr ?? ((s: string) => process.stderr.write(s));

  const cliOptions = {
    osv: { type: 'boolean' as const, default: false },
    'fail-on': { type: 'string' as const },
    creator: { type: 'string' as const },
    'out-sbom': { type: 'string' as const },
    'out-vex': { type: 'string' as const },
    json: { type: 'boolean' as const, default: false },
    help: { type: 'boolean' as const, short: 'h' as const, default: false },
  };

  let parsedArgs: ReturnType<typeof parseArgs<{ options: typeof cliOptions; allowPositionals: true; strict: true }>>;

  try {
    parsedArgs = parseArgs({
      args: argv,
      options: cliOptions,
      allowPositionals: true,
      strict: true,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}\n\n${HELP_TEXT}`);
    return 2;
  }

  if (parsedArgs.values.help) {
    stdout(HELP_TEXT);
    return 0;
  }

  const { positionals, values } = parsedArgs;
  if (positionals.length === 0) {
    stderr(`Error: Missing command. Expected "audit <lockfile>".\n\n${HELP_TEXT}`);
    return 2;
  }

  const command = positionals[0];
  if (command !== 'audit') {
    stderr(`Error: Unknown command "${command}". Expected "audit <lockfile>".\n\n${HELP_TEXT}`);
    return 2;
  }

  const rawLockfilePath = positionals[1];
  if (!rawLockfilePath) {
    stderr(`Error: Missing <lockfile> argument for "audit" command.\n\n${HELP_TEXT}`);
    return 2;
  }

  if (positionals.length > 2) {
    stderr(
      `Error: Unexpected extra argument(s): ${positionals.slice(2).join(' ')}.\n\n${HELP_TEXT}`,
    );
    return 2;
  }

  let failOn: FailOnSeverity | null = null;
  if (values['fail-on'] !== undefined) {
    try {
      failOn = parseFailOn(values['fail-on']);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      stderr(`Error: ${msg}\n`);
      return 2;
    }
  }

  if (failOn && !values.osv) {
    stderr(
      'Error: --fail-on requires --osv. Without a vulnerability scan the gate cannot be evaluated, so it is not reported as passing.\n',
    );
    return 2;
  }

  const rawOutSbom = values['out-sbom'];
  if (rawOutSbom !== undefined && rawOutSbom.trim().length === 0) {
    stderr('Error: --out-sbom path cannot be empty.\n');
    return 2;
  }

  const rawOutVex = values['out-vex'];
  if (rawOutVex !== undefined && rawOutVex.trim().length === 0) {
    stderr('Error: --out-vex path cannot be empty.\n');
    return 2;
  }

  const creator = values.creator?.trim() ? values.creator.trim() : undefined;
  const resolvedLockfilePath = resolve(rawLockfilePath);

  let lockfileContent: string;
  try {
    lockfileContent = readFileSync(resolvedLockfilePath, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error reading lockfile "${rawLockfilePath}": ${msg}\n`);
    return 2;
  }

  let parsedGraph;
  try {
    parsedGraph = parseLockfile(lockfileContent, basename(resolvedLockfilePath));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error parsing lockfile "${rawLockfilePath}": ${msg}\n`);
    return 2;
  }

  const timestampUtc = new Date().toISOString();
  const { graph, metrics } = enrichGraphWithMetrics(parsedGraph);
  const bsiAudit = auditBsiCompliance(graph, {
    ...(creator ? { creator } : {}),
    timestampUtc,
  });

  const osvScanned = Boolean(values.osv);
  let findings: VulnerabilityFinding[] = [];
  let osvWarnings: string[] = [];

  if (osvScanned) {
    try {
      const scanResult = await scanOsvVulnerabilities(
        graph.nodes,
        io?.fetchImpl ? { fetchImpl: io.fetchImpl } : undefined,
      );
      findings = scanResult.findings;
      osvWarnings = scanResult.warnings;
      for (const warning of osvWarnings) {
        stderr(`Warning: ${warning}\n`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      stderr(`Error during OSV.dev vulnerability scan: ${msg}\n`);
      return 2;
    }
  }

  const sbomSerialNumber = `urn:uuid:${globalThis.crypto.randomUUID()}`;
  let outSbomPath: string | null = null;
  if (rawOutSbom !== undefined) {
    try {
      const sbom = exportCycloneDxSbom(graph, {
        ...(creator ? { creator } : {}),
        timestampUtc,
        serialNumber: sbomSerialNumber,
      });
      outSbomPath = writeFormattedJson(rawOutSbom, sbom);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      stderr(`Error writing SBOM to "${rawOutSbom}": ${msg}\n`);
      return 2;
    }
  }

  let outVexPath: string | null = null;
  if (rawOutVex !== undefined) {
    try {
      const vex = exportCycloneDxVex(graph, findings, {
        ...(creator ? { creator } : {}),
        timestampUtc,
        sbomSerialNumber,
      });
      outVexPath = writeFormattedJson(rawOutVex, vex);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      stderr(`Error writing VEX to "${rawOutVex}": ${msg}\n`);
      return 2;
    }
  }

  const thresholdRank = failOn ? FAIL_ON_RANK[failOn] : null;
  const thresholdExceeded =
    thresholdRank !== null && findings.some((f) => severityRank(f.severity) >= thresholdRank);

  const directCount = graph.nodes.filter((n) => n.isDirect).length;
  const report: CliJsonReport = {
    rootName: graph.rootName,
    rootVersion: graph.rootVersion,
    format: graph.format,
    packageCount: graph.nodes.length,
    directCount,
    transitiveCount: graph.nodes.length - directCount,
    maxDepth: metrics.maxDepth,
    duplicateCount: metrics.duplicatePackages.length,
    cyclesDetected: metrics.cyclesDetected,
    bsiAudit,
    osvScanned,
    osvWarnings,
    vulnerabilities: findings,
    thresholdExceeded,
    outSbomPath,
    outVexPath,
  };

  if (values.json) {
    stdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    stdout(`${formatTerminalReport(report, metrics.attackPathsByNode, failOn)}\n`);
  }

  return thresholdExceeded ? 1 : 0;
}

function isDirectEntrypoint(): boolean {
  const entryArg = process.argv[1];
  if (!entryArg) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const invokedPath = realpathSync(resolve(entryArg));
    return selfPath === invokedPath;
  } catch {
    return import.meta.url === pathToFileURL(resolve(entryArg)).href;
  }
}

if (isDirectEntrypoint()) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${msg}\n`);
      process.exitCode = 2;
    },
  );
}
