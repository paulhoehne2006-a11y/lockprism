import type { SeverityLevel } from '../types';

export interface Cvss31Result {
  vector: string;
  baseScore: number;
  severity: SeverityLevel;
  metrics: Record<string, string>;
}

const AV_WEIGHTS: Record<string, number> = {
  N: 0.85,
  A: 0.62,
  L: 0.55,
  P: 0.2,
};

const AC_WEIGHTS: Record<string, number> = {
  L: 0.77,
  H: 0.44,
};

const PR_WEIGHTS_UNCHANGED: Record<string, number> = {
  N: 0.85,
  L: 0.62,
  H: 0.27,
};

const PR_WEIGHTS_CHANGED: Record<string, number> = {
  N: 0.85,
  L: 0.68,
  H: 0.5,
};

const UI_WEIGHTS: Record<string, number> = {
  N: 0.85,
  R: 0.62,
};

function own<T>(table: Record<string, T>, key: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
}

const SCOPE_VALUES = new Set(['U', 'C']);

const CIA_WEIGHTS: Record<string, number> = {
  H: 0.56,
  L: 0.22,
  N: 0,
};

const OPTIONAL_METRIC_VALUES: Record<string, Set<string>> = {
  E: new Set(['X', 'U', 'P', 'F', 'H']),
  RL: new Set(['X', 'O', 'T', 'W', 'U']),
  RC: new Set(['X', 'U', 'R', 'C']),
  CR: new Set(['X', 'L', 'M', 'H']),
  IR: new Set(['X', 'L', 'M', 'H']),
  AR: new Set(['X', 'L', 'M', 'H']),
  MAV: new Set(['X', 'N', 'A', 'L', 'P']),
  MAC: new Set(['X', 'L', 'H']),
  MPR: new Set(['X', 'N', 'L', 'H']),
  MUI: new Set(['X', 'N', 'R']),
  MS: new Set(['X', 'U', 'C']),
  MC: new Set(['X', 'N', 'L', 'H']),
  MI: new Set(['X', 'N', 'L', 'H']),
  MA: new Set(['X', 'N', 'L', 'H']),
};

/**
 * FIRST CVSS v3.1 Appendix A integer-scaled Roundup function.
 * Multiplies by 100,000 before modulo 10,000 to avoid IEEE-754 floating-point drift.
 */
export function roundUpCvss31(value: number): number {
  const intInput = Math.round(value * 100_000);
  if (intInput % 10_000 === 0) {
    return intInput / 100_000;
  }
  return (Math.floor(intInput / 10_000) + 1) / 10;
}

/**
 * Maps a numeric CVSS v3.1 score (0.0–10.0) to a qualitative severity rating.
 */
export function scoreToSeverity(score: number): SeverityLevel {
  if (!Number.isFinite(score) || score < 0 || score > 10) {
    return 'UNKNOWN';
  }
  if (score === 0) return 'NONE';
  if (score < 4.0) return 'LOW';
  if (score < 7.0) return 'MEDIUM';
  if (score < 9.0) return 'HIGH';
  return 'CRITICAL';
}

/**
 * Parses and evaluates a CVSS v3.1 vector string according to the FIRST CVSS v3.1 specification.
 * Returns `undefined` cleanly for CVSS v4.0, CVSS v3.0, or malformed vectors.
 */
export function calculateCvss31BaseScore(vector: string): Cvss31Result | undefined {
  if (typeof vector !== 'string') {
    return undefined;
  }

  const trimmed = vector.trim();
  if (!trimmed.startsWith('CVSS:3.1/')) {
    return undefined;
  }

  const parts = trimmed.slice('CVSS:3.1/'.length).split('/');
  if (parts.length < 8) {
    return undefined;
  }

  const metrics: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const part of parts) {
    const colonIdx = part.indexOf(':');
    if (colonIdx <= 0 || colonIdx === part.length - 1 || part.indexOf(':', colonIdx + 1) !== -1) {
      return undefined;
    }
    const key = part.slice(0, colonIdx);
    const val = part.slice(colonIdx + 1);
    if (metrics[key] !== undefined) {
      return undefined;
    }

    const isBaseKey =
      key === 'AV' ||
      key === 'AC' ||
      key === 'PR' ||
      key === 'UI' ||
      key === 'S' ||
      key === 'C' ||
      key === 'I' ||
      key === 'A';

    if (!isBaseKey) {
      const allowedOptional = own(OPTIONAL_METRIC_VALUES, key);
      if (!allowedOptional || !allowedOptional.has(val)) {
        return undefined;
      }
    }

    metrics[key] = val;
  }

  const avKey = metrics['AV'];
  const acKey = metrics['AC'];
  const prKey = metrics['PR'];
  const uiKey = metrics['UI'];
  const sKey = metrics['S'];
  const cKey = metrics['C'];
  const iKey = metrics['I'];
  const aKey = metrics['A'];

  if (
    avKey === undefined ||
    acKey === undefined ||
    prKey === undefined ||
    uiKey === undefined ||
    sKey === undefined ||
    cKey === undefined ||
    iKey === undefined ||
    aKey === undefined
  ) {
    return undefined;
  }

  if (!SCOPE_VALUES.has(sKey)) {
    return undefined;
  }

  const av = own(AV_WEIGHTS, avKey);
  const ac = own(AC_WEIGHTS, acKey);
  const pr = own(sKey === 'C' ? PR_WEIGHTS_CHANGED : PR_WEIGHTS_UNCHANGED, prKey);
  const ui = own(UI_WEIGHTS, uiKey);
  const c = own(CIA_WEIGHTS, cKey);
  const i = own(CIA_WEIGHTS, iKey);
  const a = own(CIA_WEIGHTS, aKey);

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return undefined;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    sKey === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore: number;
  if (impact <= 0) {
    baseScore = 0;
  } else if (sKey === 'U') {
    baseScore = roundUpCvss31(Math.min(impact + exploitability, 10));
  } else {
    baseScore = roundUpCvss31(Math.min(1.08 * (impact + exploitability), 10));
  }

  return {
    vector: trimmed,
    baseScore,
    severity: scoreToSeverity(baseScore),
    metrics,
  };
}
