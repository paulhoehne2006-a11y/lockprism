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
    hex: '#dc4c64',
    dotClass: 'bg-[#dc4c64]',
    pillClass: 'bg-[#dc4c64]/10 text-[#f18f9f] border-[#dc4c64]/30',
    borderClass: 'border-[#dc4c64]/45',
    textClass: 'text-[#f18f9f]',
  },
  HIGH: {
    label: 'High',
    shortLabel: 'HIGH',
    hex: '#d96b27',
    dotClass: 'bg-[#d96b27]',
    pillClass: 'bg-[#d96b27]/10 text-[#ee9c68] border-[#d96b27]/30',
    borderClass: 'border-[#d96b27]/40',
    textClass: 'text-[#ee9c68]',
  },
  MEDIUM: {
    label: 'Medium',
    shortLabel: 'MED',
    hex: '#d99b26',
    dotClass: 'bg-[#d99b26]',
    pillClass: 'bg-[#d99b26]/10 text-[#e8be6b] border-[#d99b26]/30',
    borderClass: 'border-[#d99b26]/35',
    textClass: 'text-[#e8be6b]',
  },
  LOW: {
    label: 'Low',
    shortLabel: 'LOW',
    hex: '#64748b',
    dotClass: 'bg-[#717887]',
    pillClass: 'bg-white/[0.06] text-[#cbd5e1] border-white/[0.14]',
    borderClass: 'border-white/[0.18]',
    textClass: 'text-[#cbd5e1]',
  },
  NONE: {
    label: 'Clean',
    shortLabel: 'OK',
    hex: '#26b5a4',
    dotClass: 'bg-[#26b5a4]',
    pillClass: 'bg-[#26b5a4]/10 text-[#62d4c5] border-[#26b5a4]/30',
    borderClass: 'border-[#26b5a4]/30',
    textClass: 'text-[#62d4c5]',
  },
  UNKNOWN: {
    label: 'Unknown',
    shortLabel: 'UNK',
    hex: '#717887',
    dotClass: 'bg-[#717887]',
    pillClass: 'bg-white/[0.04] text-[#9ca3af] border-white/[0.1]',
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
