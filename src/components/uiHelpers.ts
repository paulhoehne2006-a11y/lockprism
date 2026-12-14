import type { SeverityLevel, VulnerabilityFinding } from '../core/types';

export const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  NONE: 1,
  UNKNOWN: 0,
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
  switch (severity) {
    case 'CRITICAL':
      return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    case 'HIGH':
      return 'bg-orange-500/20 text-orange-300 border-orange-500/40';
    case 'MEDIUM':
      return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    case 'LOW':
      return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
    case 'NONE':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'UNKNOWN':
    default:
      return 'bg-slate-700/60 text-slate-300 border-slate-600';
  }
}

export function getSeverityBorderClass(severity: SeverityLevel | null): string {
  switch (severity) {
    case 'CRITICAL':
      return 'border-rose-500/80 shadow-[0_0_20px_-4px_rgba(244,63,94,0.45)]';
    case 'HIGH':
      return 'border-orange-500/80 shadow-[0_0_18px_-4px_rgba(249,115,22,0.4)]';
    case 'MEDIUM':
      return 'border-amber-500/75 shadow-[0_0_16px_-4px_rgba(245,158,11,0.35)]';
    case 'LOW':
      return 'border-cyan-500/70';
    default:
      return 'border-slate-700/90';
  }
}

export interface CvssVectorMetric {
  code: string;
  label: string;
  value: string;
  meaning: string;
}

const CVSS_METRIC_LABELS: Record<string, { label: string; values: Record<string, string> }> = {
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
  return raw
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'lockprism';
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
