import type {
  PackageNode,
  SeverityLevel,
  VulnerabilityFinding,
} from '../core/types';

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  NONE: 1,
  UNKNOWN: 0,
};

export interface SeverityMetaEntry {
  label: string;
  shortLabel: string;
  hex: string;
  dotClass: string;
  pillClass: string;
  borderClass: string;
  textClass: string;
}

export const SEVERITY_META: Record<SeverityLevel, SeverityMetaEntry> = {
  CRITICAL: {
    label: 'Critical',
    shortLabel: 'CRIT',
    hex: '#f43f5e',
    dotClass: 'bg-[#f43f5e]',
    pillClass: 'bg-[#f43f5e]/12 text-[#fda4af] border-[#f43f5e]/25',
    borderClass: 'border-[#f43f5e]/45',
    textClass: 'text-[#fda4af]',
  },
  HIGH: {
    label: 'High',
    shortLabel: 'HIGH',
    hex: '#f97316',
    dotClass: 'bg-[#f97316]',
    pillClass: 'bg-[#f97316]/12 text-[#fdba74] border-[#f97316]/25',
    borderClass: 'border-[#f97316]/40',
    textClass: 'text-[#fdba74]',
  },
  MEDIUM: {
    label: 'Medium',
    shortLabel: 'MED',
    hex: '#eab308',
    dotClass: 'bg-[#eab308]',
    pillClass: 'bg-[#eab308]/12 text-[#fde047] border-[#eab308]/25',
    borderClass: 'border-[#eab308]/35',
    textClass: 'text-[#fde047]',
  },
  LOW: {
    label: 'Low',
    shortLabel: 'LOW',
    hex: '#38bdf8',
    dotClass: 'bg-[#38bdf8]',
    pillClass: 'bg-[#38bdf8]/12 text-[#7dd3fc] border-[#38bdf8]/25',
    borderClass: 'border-[#38bdf8]/35',
    textClass: 'text-[#7dd3fc]',
  },
  NONE: {
    label: 'Pass',
    shortLabel: 'PASS',
    hex: '#34d399',
    dotClass: 'bg-[#34d399]',
    pillClass: 'bg-[#34d399]/10 text-[#6ee7b7] border-[#34d399]/25',
    borderClass: 'border-[#34d399]/30',
    textClass: 'text-[#6ee7b7]',
  },
  UNKNOWN: {
    label: 'Unknown',
    shortLabel: 'UNK',
    hex: '#9ca3af',
    dotClass: 'bg-[#6b7280]',
    pillClass: 'bg-white/[0.05] text-[#9ca3af] border-white/[0.1]',
    borderClass: 'border-white/[0.12]',
    textClass: 'text-[#9ca3af]',
  },
};

export function getHighestSeverity(
  findings: VulnerabilityFinding[],
): SeverityLevel | null {
  if (findings.length === 0) return null;
  let best: SeverityLevel = 'UNKNOWN';
  let bestRank = -1;
  for (const f of findings) {
    const rank = SEVERITY_RANK[f.severity] ?? 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = f.severity;
    }
  }
  return best;
}

export function getSeverityBadgeClasses(severity: SeverityLevel): string {
  return (SEVERITY_META[severity] ?? SEVERITY_META.UNKNOWN).pillClass;
}

export function getSeverityBorderClass(severity: SeverityLevel | null): string {
  if (!severity) return 'border-white/[0.08]';
  return (SEVERITY_META[severity] ?? SEVERITY_META.UNKNOWN).borderClass;
}

export interface CvssVectorMetric {
  code: string;
  label: string;
  value: string;
  meaning: string;
}

const CVSS_METRIC_LABELS: Record<
  string,
  { label: string; values: Record<string, string> }
> = {
  AV: {
    label: 'Attack Vector',
    values: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
  },
  AC: {
    label: 'Attack Complexity',
    values: { L: 'Low', H: 'High' },
  },
  PR: {
    label: 'Privileges Required',
    values: { N: 'None', L: 'Low', H: 'High' },
  },
  UI: {
    label: 'User Interaction',
    values: { N: 'None', R: 'Required' },
  },
  S: {
    label: 'Scope',
    values: { U: 'Unchanged', C: 'Changed' },
  },
  C: {
    label: 'Confidentiality',
    values: { N: 'None', L: 'Low', H: 'High' },
  },
  I: {
    label: 'Integrity',
    values: { N: 'None', L: 'Low', H: 'High' },
  },
  A: {
    label: 'Availability',
    values: { N: 'None', L: 'Low', H: 'High' },
  },
};

export function parseCvssVectorMetrics(vector: string): CvssVectorMetric[] {
  const parts = vector.split('/');
  const metrics: CvssVectorMetric[] = [];
  for (const part of parts) {
    const colonIdx = part.indexOf(':');
    if (colonIdx === -1) continue;
    const code = part.slice(0, colonIdx);
    const val = part.slice(colonIdx + 1);
    const def = CVSS_METRIC_LABELS[code];
    if (!def) continue;
    metrics.push({
      code,
      label: def.label,
      value: val,
      meaning: def.values[val] ?? val,
    });
  }
  return metrics;
}

export function triggerJsonDownload(filename: string, payload: unknown): void {
  const json = JSON.stringify(payload, null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function sanitizeFilenameSegment(raw: string): string {
  return (
    raw
      .trim()
      .replace(/[^a-zA-Z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'lockprism'
  );
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below
    }
  }
  if (typeof document === 'undefined') return false;
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', 'true');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    textarea.style.pointerEvents = 'none';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1) return '< 1 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string;
}

function parseSemverCore(raw: string): ParsedSemver | null {
  const cleaned = raw.trim().replace(/^v/i, '').split('+')[0] ?? '';
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(cleaned);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? '',
  };
}

export type SemverBumpKind = 'major' | 'minor' | 'patch' | 'prerelease' | 'other';

export function classifySemverBump(
  fromVersion: string,
  toVersion: string,
): SemverBumpKind {
  const from = parseSemverCore(fromVersion);
  const to = parseSemverCore(toVersion);
  if (!from || !to) return 'other';

  if (
    from.major === to.major &&
    from.minor === to.minor &&
    from.patch === to.patch
  ) {
    if (from.prerelease !== to.prerelease) return 'prerelease';
    return 'other';
  }

  if (to.prerelease) return 'prerelease';
  if (from.major !== to.major) return 'major';
  if (from.minor !== to.minor) return 'minor';
  if (from.patch !== to.patch) return 'patch';
  return 'other';
}

export function buildUpgradeCommand(
  node: PackageNode,
  fixedVersion: string,
): string {
  const targetVersion = fixedVersion.trim();
  if (node.ecosystem === 'Cargo') {
    return targetVersion
      ? `cargo update -p ${node.name} --precise ${targetVersion}`
      : `cargo update -p ${node.name}`;
  }

  if (node.isDirect) {
    const devFlag = node.isDev ? '-D ' : '';
    return targetVersion
      ? `npm install ${devFlag}${node.name}@${targetVersion}`
      : `npm update ${node.name}`;
  }

  return targetVersion
    ? `npm update ${node.name} # target >= ${targetVersion}`
    : `npm update ${node.name}`;
}

/** Returns the URL only for http(s); anything else (javascript:, data:, ...) becomes an inert `#`. */
export function safeHttpUrl(raw: string): string {
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '#';
  } catch {
    return '#';
  }
}
