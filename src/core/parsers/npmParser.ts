import type { DependencyEdge, DependencyGraph, PackageNode } from '../types';
import {
  classifyIntegrity,
  extractFilenameFromUrl,
  populateBfsDepthsAndDetectCycles,
} from './shared';

interface RawNpmPackageEntry {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  dev?: unknown;
  link?: unknown;
  license?: unknown;
  dependencies?: unknown;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
  peerDependencies?: unknown;
  peerDependenciesMeta?: unknown;
}

interface RawNpmLockfile {
  name?: unknown;
  version?: unknown;
  lockfileVersion?: unknown;
  packages?: unknown;
}

/**
 * Builds a canonical npm Package URL (PURL).
 * Encodes scoped packages as `pkg:npm/%40scope/name@version` and unscoped as `pkg:npm/name@version`.
 */
export function buildNpmPurl(name: string, version: string): string {
  const cleanName = name.trim();
  const cleanVersion = version.trim();

  if (cleanName.startsWith('@')) {
    const slashIdx = cleanName.indexOf('/');
    if (slashIdx !== -1) {
      const scope = cleanName.slice(0, slashIdx);
      const pkgName = cleanName.slice(slashIdx + 1);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkgName)}@${cleanVersion}`;
    }
  }

  return `pkg:npm/${encodeURIComponent(cleanName)}@${cleanVersion}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function extractPackageNameFromPath(packageKey: string): string | undefined {
  const marker = 'node_modules/';
  const idx = packageKey.lastIndexOf(marker);
  if (idx === -1) {
    return undefined;
  }
  const name = packageKey.slice(idx + marker.length);
  return name.length > 0 ? name : undefined;
}

function extractLicense(rawLicense: unknown): string | undefined {
  if (typeof rawLicense === 'string') {
    const trimmed = rawLicense.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (isRecord(rawLicense) && typeof rawLicense.type === 'string') {
    const trimmed = rawLicense.type.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

function extractDepNames(depMap: unknown): string[] {
  if (!isRecord(depMap)) {
    return [];
  }
  return Object.keys(depMap);
}

function isHttpOrArchiveUrl(value: string): boolean {
  return /^(https?:\/\/|git\+|git:\/\/|ssh:\/\/)/i.test(value);
}

function parentNodeModulesContext(packageKey: string): string | null {
  if (packageKey === '') {
    return null;
  }
  const nestedIdx = packageKey.lastIndexOf('/node_modules/');
  if (nestedIdx !== -1) {
    return packageKey.slice(0, nestedIdx);
  }
  if (packageKey.startsWith('node_modules/')) {
    return '';
  }
  const slashIdx = packageKey.lastIndexOf('/');
  if (slashIdx !== -1) {
    return packageKey.slice(0, slashIdx);
  }
  return '';
}

function resolveNpmDependencyKey(
  fromKey: string,
  depName: string,
  packagesMap: Record<string, RawNpmPackageEntry>,
): string | undefined {
  let cursor: string | null = fromKey;
  while (cursor !== null) {
    const candidate =
      cursor === '' ? `node_modules/${depName}` : `${cursor}/node_modules/${depName}`;
    if (Object.prototype.hasOwnProperty.call(packagesMap, candidate)) {
      return candidate;
    }
    cursor = parentNodeModulesContext(cursor);
  }
  return undefined;
}

/**
 * Parses an npm `package-lock.json` (lockfileVersion 2 or 3) into a normalized `DependencyGraph`.
 */
export function parseNpmLockfile(content: string, sourceLabel?: string): DependencyGraph {
  let parsedUnknown: unknown;
  try {
    parsedUnknown = JSON.parse(content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid package-lock.json: malformed JSON (${message}).`);
  }

  if (!isRecord(parsedUnknown)) {
    throw new Error('Invalid package-lock.json: root JSON value must be an object.');
  }

  const parsed = parsedUnknown as RawNpmLockfile;
  const lockfileVersion = parsed.lockfileVersion;

  if (lockfileVersion !== 2 && lockfileVersion !== 3) {
    throw new Error(
      `Unsupported package-lock.json lockfileVersion "${String(lockfileVersion ?? 'missing')}": LockPrism supports lockfileVersion 2 and 3 (requires a "packages" map).`,
    );
  }

  if (!isRecord(parsed.packages)) {
    throw new Error(
      'Invalid package-lock.json: missing "packages" object required for lockfileVersion 2/3.',
    );
  }

  const rawPackages = parsed.packages as Record<string, unknown>;
  const packagesMap: Record<string, RawNpmPackageEntry> = {};
  for (const [key, value] of Object.entries(rawPackages)) {
    if (isRecord(value)) {
      packagesMap[key] = value as RawNpmPackageEntry;
    }
  }

  const rootEntry = packagesMap[''];
  const rootName =
    (typeof rootEntry?.name === 'string' && rootEntry.name.trim()) ||
    (typeof parsed.name === 'string' && parsed.name.trim()) ||
    sourceLabel ||
    'npm-project';
  const rootVersion =
    (typeof rootEntry?.version === 'string' && rootEntry.version.trim()) ||
    (typeof parsed.version === 'string' && parsed.version.trim()) ||
    '0.0.0';

  const format = lockfileVersion === 2 ? 'npm-v2' : 'npm-v3';
  const parseWarnings: string[] = [];

  interface ResolvedEntryInfo {
    key: string;
    purl: string;
    name: string;
    version: string;
    isDev: boolean;
    isLocal: boolean;
    entry: RawNpmPackageEntry;
  }

  const keyToInfo = new Map<string, ResolvedEntryInfo>();
  const nodesByPurl = new Map<string, PackageNode>();
  const missingIntegrityPurls: string[] = [];
  const legacyChecksumPurls: string[] = [];

  for (const [key, rawEntry] of Object.entries(packagesMap)) {
    if (key === '') {
      continue;
    }

    // Only treat node_modules/ entries as installed dependency nodes;
    // workspace target directories (e.g. "packages/foo") are resolved via their `link: true` node_modules entry.
    const pathName = extractPackageNameFromPath(key);
    if (!pathName) {
      continue;
    }

    const isLocal = rawEntry.link === true;
    let effectiveEntry = rawEntry;

    if (isLocal && typeof rawEntry.resolved === 'string') {
      const targetEntry = packagesMap[rawEntry.resolved];
      if (targetEntry) {
        effectiveEntry = {
          ...targetEntry,
          ...rawEntry,
          version: rawEntry.version ?? targetEntry.version,
          name: rawEntry.name ?? targetEntry.name,
          license: rawEntry.license ?? targetEntry.license,
          dependencies: rawEntry.dependencies ?? targetEntry.dependencies,
          optionalDependencies: rawEntry.optionalDependencies ?? targetEntry.optionalDependencies,
          peerDependencies: rawEntry.peerDependencies ?? targetEntry.peerDependencies,
          peerDependenciesMeta: rawEntry.peerDependenciesMeta ?? targetEntry.peerDependenciesMeta,
        };
      } else {
        parseWarnings.push(
          `Local link entry "${key}" points to missing target "${rawEntry.resolved}".`,
        );
      }
    }

    const name =
      typeof effectiveEntry.name === 'string' && effectiveEntry.name.trim().length > 0
        ? effectiveEntry.name.trim()
        : pathName;

    let version: string;
    if (typeof effectiveEntry.version === 'string' && effectiveEntry.version.trim().length > 0) {
      version = effectiveEntry.version.trim();
    } else if (isLocal) {
      version = '0.0.0';
      parseWarnings.push(
        `Local link package "${name}" (${key}) is missing a version; defaulting to "0.0.0".`,
      );
    } else {
      parseWarnings.push(`Skipped package entry "${key}" because it has no resolved version.`);
      continue;
    }

    const purl = buildNpmPurl(name, version);
    const isDev = effectiveEntry.dev === true;
    const { integritySha512, checksumOther } = isLocal
      ? {}
      : classifyIntegrity(effectiveEntry.integrity);

    const rawResolved = typeof effectiveEntry.resolved === 'string' ? effectiveEntry.resolved.trim() : '';
    const resolvedUrl =
      !isLocal && rawResolved.length > 0 && isHttpOrArchiveUrl(rawResolved)
        ? rawResolved
        : undefined;
    const filename = resolvedUrl ? extractFilenameFromUrl(resolvedUrl) : undefined;
    const license = extractLicense(effectiveEntry.license);

    if (!isLocal) {
      if (!integritySha512 && !checksumOther) {
        missingIntegrityPurls.push(purl);
      } else if (!integritySha512 && checksumOther) {
        legacyChecksumPurls.push(purl);
      }
    }

    keyToInfo.set(key, {
      key,
      purl,
      name,
      version,
      isDev,
      isLocal,
      entry: effectiveEntry,
    });

    const existing = nodesByPurl.get(purl);
    if (existing) {
      existing.isDev = existing.isDev && isDev;
      existing.isLocal = Boolean(existing.isLocal || isLocal);
      existing.integritySha512 = existing.integritySha512 ?? integritySha512;
      existing.checksumOther = existing.checksumOther ?? checksumOther;
      existing.license = existing.license ?? license;
      existing.resolvedUrl = existing.resolvedUrl ?? resolvedUrl;
      existing.filename = existing.filename ?? filename;
    } else {
      nodesByPurl.set(purl, {
        id: purl,
        name,
        version,
        ecosystem: 'npm',
        isDirect: false,
        isDev,
        integritySha512,
        checksumOther,
        license,
        resolvedUrl,
        filename,
        depth: -1,
        isLocal: isLocal ? true : undefined,
      });
    }
  }

  // Mark direct dependencies from root packages[""]
  if (rootEntry) {
    const directProdNames = new Set<string>([
      ...extractDepNames(rootEntry.dependencies),
      ...extractDepNames(rootEntry.optionalDependencies),
      ...extractDepNames(rootEntry.peerDependencies),
    ]);
    const directDevNames = new Set<string>(extractDepNames(rootEntry.devDependencies));
    const allDirectNames = new Set<string>([...directProdNames, ...directDevNames]);

    for (const depName of allDirectNames) {
      const targetKey = resolveNpmDependencyKey('', depName, packagesMap);
      if (!targetKey) {
        if (extractDepNames(rootEntry.dependencies).includes(depName)) {
          parseWarnings.push(
            `Direct dependency "${depName}" listed in root package was not found in "packages".`,
          );
        }
        continue;
      }
      const targetInfo = keyToInfo.get(targetKey);
      if (!targetInfo) {
        continue;
      }
      const node = nodesByPurl.get(targetInfo.purl);
      if (node) {
        node.isDirect = true;
        if (directProdNames.has(depName)) {
          node.isDev = false;
        }
      }
    }
  } else {
    parseWarnings.push('Root entry "" is missing from "packages"; direct dependencies could not be identified.');
  }

  // Build deduplicated directed dependency edges
  const edgeMap = new Map<string, DependencyEdge>();

  for (const info of keyToInfo.values()) {
    const requiredDeps = extractDepNames(info.entry.dependencies);
    const optionalDeps = extractDepNames(info.entry.optionalDependencies);
    const peerDeps = extractDepNames(info.entry.peerDependencies);
    const peerMeta = isRecord(info.entry.peerDependenciesMeta)
      ? info.entry.peerDependenciesMeta
      : undefined;

    const allDeps = new Set<string>([...requiredDeps, ...optionalDeps, ...peerDeps]);
    const requiredSet = new Set<string>(requiredDeps);

    for (const depName of allDeps) {
      const targetKey = resolveNpmDependencyKey(info.key, depName, packagesMap);
      if (!targetKey) {
        const isOptionalPeer =
          peerMeta && isRecord(peerMeta[depName]) && peerMeta[depName].optional === true;
        if (requiredSet.has(depName) && !isOptionalPeer) {
          parseWarnings.push(
            `Dependency "${depName}" of "${info.name}@${info.version}" could not be resolved in node_modules.`,
          );
        }
        continue;
      }

      const targetInfo = keyToInfo.get(targetKey);
      if (!targetInfo || targetInfo.purl === info.purl) {
        continue;
      }

      const edgeIsDev = info.isDev || targetInfo.isDev;
      const edgeKey = `${info.purl}\0${targetInfo.purl}`;
      const existingEdge = edgeMap.get(edgeKey);
      if (existingEdge) {
        existingEdge.isDev = existingEdge.isDev && edgeIsDev;
      } else {
        edgeMap.set(edgeKey, {
          from: info.purl,
          to: targetInfo.purl,
          isDev: edgeIsDev,
        });
      }
    }
  }

  if (missingIntegrityPurls.length > 0) {
    const uniqueMissing = [...new Set(missingIntegrityPurls)];
    const preview = uniqueMissing.slice(0, 5).join(', ');
    const suffix = uniqueMissing.length > 5 ? `, and ${uniqueMissing.length - 5} more` : '';
    parseWarnings.push(
      `${uniqueMissing.length} package(s) missing integrity digest: ${preview}${suffix}.`,
    );
  }

  if (legacyChecksumPurls.length > 0) {
    const uniqueLegacy = [...new Set(legacyChecksumPurls)];
    const preview = uniqueLegacy.slice(0, 5).join(', ');
    const suffix = uniqueLegacy.length > 5 ? `, and ${uniqueLegacy.length - 5} more` : '';
    parseWarnings.push(
      `${uniqueLegacy.length} package(s) use non-SHA-512 checksum(s) stored in checksumOther: ${preview}${suffix}.`,
    );
  }

  const nodes = Array.from(nodesByPurl.values());
  const edges = Array.from(edgeMap.values());
  const cyclesDetected = populateBfsDepthsAndDetectCycles(nodes, edges);

  return {
    rootName,
    rootVersion,
    format,
    nodes,
    edges,
    parseWarnings,
    cyclesDetected,
  };
}
