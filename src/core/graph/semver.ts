function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

const SEMVER_RE =
  /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(raw: string): ParsedSemver | null {
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;

  const major = Number.parseInt(match[1] ?? '0', 10);
  const minor = Number.parseInt(match[2] ?? '0', 10);
  const patch = Number.parseInt(match[3] ?? '0', 10);

  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }

  const preRaw = match[4];
  const prerelease = preRaw ? preRaw.split('.') : [];
  return { major, minor, patch, prerelease };
}

function comparePrereleaseIdentifiers(a: string, b: string): number {
  const aIsNum = /^\d+$/.test(a);
  const bIsNum = /^\d+$/.test(b);

  if (aIsNum && bIsNum) {
    const numA = Number.parseInt(a, 10);
    const numB = Number.parseInt(b, 10);
    return numA - numB;
  }
  // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric
  if (aIsNum && !bIsNum) return -1;
  if (!aIsNum && bIsNum) return 1;
  return compareStrings(a, b);
}

/**
 * Compares two version strings using SemVer 2.0.0 precedence.
 * Returns `null` when either version cannot be parsed as SemVer.
 */
export function compareSemver(a: string, b: string): number | null {
  const parsedA = parseSemver(a);
  const parsedB = parseSemver(b);
  if (!parsedA || !parsedB) return null;

  if (parsedA.major !== parsedB.major) return parsedA.major - parsedB.major;
  if (parsedA.minor !== parsedB.minor) return parsedA.minor - parsedB.minor;
  if (parsedA.patch !== parsedB.patch) return parsedA.patch - parsedB.patch;

  const preA = parsedA.prerelease;
  const preB = parsedB.prerelease;

  if (preA.length === 0 && preB.length === 0) return 0;
  // Normal version has higher precedence than a pre-release version
  if (preA.length === 0) return 1;
  if (preB.length === 0) return -1;

  const minLen = Math.min(preA.length, preB.length);
  for (let i = 0; i < minLen; i++) {
    const cmp = comparePrereleaseIdentifiers(preA[i]!, preB[i]!);
    if (cmp !== 0) return cmp;
  }
  return preA.length - preB.length;
}

