import yaml from 'js-yaml';
import type { DependencyEdge, DependencyGraph, PackageNode } from '../types';
import { buildNpmPurl } from './npmParser';
import {
  classifyIntegrity,
  extractFilenameFromUrl,
  populateBfsDepthsAndDetectCycles,
} from './shared';

interface RawPnpmResolution {
  integrity?: unknown;
  tarball?: unknown;
  type?: unknown;
}

interface RawPnpmPackageEntry {
  resolution?: unknown;
  version?: unknown;
  dev?: unknown;
  optional?: unknown;
  license?: unknown;
}

interface RawPnpmSnapshotEntry {
  dependencies?: unknown;
  optionalDependencies?: unknown;
}

interface RawPnpmImporterEntry {
  name?: unknown;
  version?: unknown;
  dependencies?: unknown;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
}

interface RawPnpmLockfile {
  lockfileVersion?: unknown;
  importers?: unknown;
  packages?: unknown;
  snapshots?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Strips leading slash (if any) and trailing peer-dependency suffixes such as
 * `@scope/pkg@1.0.0(react@19.0.0)(@types/node@22.15.0)` into canonical name & version.
 */
function parsePnpmKey(rawKey: string): { name: string; version: string; baseKey: string } | null {
  const key = rawKey.startsWith('/') ? rawKey.slice(1) : rawKey;
  if (!key) return null;

  let atIdx = -1;
  if (key.startsWith('@')) {
    const slashIdx = key.indexOf('/');
    if (slashIdx === -1) return null;
    atIdx = key.indexOf('@', slashIdx + 1);
  } else {
    atIdx = key.indexOf('@');
  }

  if (atIdx <= 0) {
    return null;
  }

  const name = key.slice(0, atIdx).trim();
  const rest = key.slice(atIdx + 1).trim();
  if (!name || !rest) {
    return null;
  }

  const parenIdx = rest.indexOf('(');
  const version = (parenIdx !== -1 ? rest.slice(0, parenIdx) : rest).trim();
  if (!version) {
    return null;
  }

  return {
    name,
    version,
    baseKey: `${name}@${version}`,
  };
}

function resolvePnpmDependencyRef(
  depName: string,
  rawRef: string,
  packagesMap: Record<string, RawPnpmPackageEntry>,
  snapshotsMap: Record<string, RawPnpmSnapshotEntry>,
): { kind: 'link'; target: string } | { kind: 'package'; snapKey: string } {
  const trimmed = rawRef.trim();
  if (trimmed.startsWith('link:')) {
    return { kind: 'link', target: trimmed.slice(5) };
  }
  if (trimmed.startsWith('npm:')) {
    return { kind: 'package', snapKey: trimmed.slice(4) };
  }
  if (
    Object.prototype.hasOwnProperty.call(snapshotsMap, trimmed) ||
    Object.prototype.hasOwnProperty.call(packagesMap, trimmed)
  ) {
    return { kind: 'package', snapKey: trimmed };
  }
  return { kind: 'package', snapKey: `${depName}@${trimmed}` };
}

function extractImporterDeps(depSection: unknown): Array<{ name: string; versionRef: string }> {
  if (!isRecord(depSection)) {
    return [];
  }
  const result: Array<{ name: string; versionRef: string }> = [];
  for (const [depName, value] of Object.entries(depSection)) {
    if (typeof value === 'string') {
      result.push({ name: depName, versionRef: value });
    } else if (isRecord(value) && typeof value.version === 'string') {
      result.push({ name: depName, versionRef: value.version });
    }
  }
  return result;
}

function extractSnapshotDeps(depSection: unknown): Array<{ name: string; versionRef: string }> {
  if (!isRecord(depSection)) {
    return [];
  }
  const result: Array<{ name: string; versionRef: string }> = [];
  for (const [depName, value] of Object.entries(depSection)) {
    if (typeof value === 'string') {
      result.push({ name: depName, versionRef: value });
    }
  }
  return result;
}

/**
 * Parses a `pnpm-lock.yaml` v9 lockfile into a normalized `DependencyGraph`.
 * Rejects pnpm v13 experimental lockfiles and non-v9 formats with clear errors.
 */
export function parsePnpmLockfile(content: string, sourceLabel?: string): DependencyGraph {
  let loaded: unknown;
  try {
    loaded = yaml.load(content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid pnpm-lock.yaml: malformed YAML (${message}).`);
  }

  if (!isRecord(loaded)) {
    throw new Error('Invalid pnpm-lock.yaml: root YAML value must be a mapping object.');
  }

  const doc = loaded as RawPnpmLockfile;
  const rawLockfileVersion = doc.lockfileVersion;

  if (rawLockfileVersion === undefined || rawLockfileVersion === null) {
    throw new Error('Invalid pnpm-lock.yaml: missing "lockfileVersion" field.');
  }

  const versionStr = String(rawLockfileVersion).trim();
  const majorToken = versionStr.split('.')[0] ?? '';
  const majorNum = Number.parseInt(majorToken, 10);

  if (versionStr.startsWith('13') || (!Number.isNaN(majorNum) && majorNum >= 13)) {
    throw new Error(
      `Unsupported pnpm lockfileVersion "${versionStr}": pnpm v13 experimental lockfiles are not yet supported. Please use a pnpm v9 lockfile (lockfileVersion: '9.0').`,
    );
  }

  if (majorNum !== 9) {
    throw new Error(
      `Unsupported pnpm lockfileVersion "${versionStr}": LockPrism only supports pnpm v9 lockfiles (lockfileVersion: '9.0').`,
    );
  }

  if (
    doc.importers !== undefined &&
    !isRecord(doc.importers)
  ) {
    throw new Error('Invalid pnpm-lock.yaml: "importers" must be an object.');
  }
  if (
    doc.packages !== undefined &&
    !isRecord(doc.packages)
  ) {
    throw new Error('Invalid pnpm-lock.yaml: "packages" must be an object.');
  }
  if (
    doc.snapshots !== undefined &&
    !isRecord(doc.snapshots)
  ) {
    throw new Error('Invalid pnpm-lock.yaml: "snapshots" must be an object.');
  }
  if (!doc.importers && !doc.packages && !doc.snapshots) {
    throw new Error(
      'Invalid pnpm-lock.yaml: missing "importers", "packages", and "snapshots" sections.',
    );
  }

  const importersMap: Record<string, RawPnpmImporterEntry> = {};
  if (isRecord(doc.importers)) {
    for (const [k, v] of Object.entries(doc.importers)) {
      if (isRecord(v)) {
        importersMap[k] = v as RawPnpmImporterEntry;
      }
    }
  }

  const packagesMap: Record<string, RawPnpmPackageEntry> = {};
  if (isRecord(doc.packages)) {
    for (const [k, v] of Object.entries(doc.packages)) {
      if (isRecord(v)) {
        packagesMap[k] = v as RawPnpmPackageEntry;
      }
    }
  }

  const snapshotsMap: Record<string, RawPnpmSnapshotEntry> = {};
  if (isRecord(doc.snapshots)) {
    for (const [k, v] of Object.entries(doc.snapshots)) {
      if (isRecord(v)) {
        snapshotsMap[k] = v as RawPnpmSnapshotEntry;
      }
    }
  }

  const rootImporter = importersMap['.'] ?? Object.values(importersMap)[0];
  const rootName =
    (typeof rootImporter?.name === 'string' && rootImporter.name.trim()) ||
    sourceLabel ||
    'pnpm-project';
  const rootVersion =
    (typeof rootImporter?.version === 'string' && rootImporter.version.trim()) || '0.0.0';

  const parseWarnings: string[] = [];
  const nodesByPurl = new Map<string, PackageNode>();
  const explicitDevFlagByPurl = new Map<string, boolean | undefined>();
  const missingIntegrityPurls: string[] = [];
  const legacyChecksumPurls: string[] = [];

  const ensurePackageNode = (
    name: string,
    version: string,
    pkgEntry?: RawPnpmPackageEntry,
    isLocalOverride?: boolean,
  ): PackageNode => {
    const resolvedVersion =
      typeof pkgEntry?.version === 'string' && pkgEntry.version.trim().length > 0
        ? pkgEntry.version.trim()
        : version;
    const purl = buildNpmPurl(name, resolvedVersion);

    const resolution = isRecord(pkgEntry?.resolution)
      ? (pkgEntry.resolution as RawPnpmResolution)
      : undefined;
    const isLocal = Boolean(isLocalOverride || resolution?.type === 'directory');
    const { integritySha512, checksumOther } = isLocal
      ? {}
      : classifyIntegrity(resolution?.integrity);
    const resolvedUrl =
      !isLocal && typeof resolution?.tarball === 'string' && resolution.tarball.trim().length > 0
        ? resolution.tarball.trim()
        : undefined;
    const filename = resolvedUrl ? extractFilenameFromUrl(resolvedUrl) : undefined;
    const license =
      typeof pkgEntry?.license === 'string' && pkgEntry.license.trim().length > 0
        ? pkgEntry.license.trim()
        : undefined;
    const explicitDev = typeof pkgEntry?.dev === 'boolean' ? pkgEntry.dev : undefined;

    if (!isLocal && pkgEntry) {
      if (!integritySha512 && !checksumOther) {
        missingIntegrityPurls.push(purl);
      } else if (!integritySha512 && checksumOther) {
        legacyChecksumPurls.push(purl);
      }
    }

    const existing = nodesByPurl.get(purl);
    if (existing) {
      existing.isLocal = Boolean(existing.isLocal || isLocal) || undefined;
      existing.integritySha512 = existing.integritySha512 ?? integritySha512;
      existing.checksumOther = existing.checksumOther ?? checksumOther;
      existing.resolvedUrl = existing.resolvedUrl ?? resolvedUrl;
      existing.filename = existing.filename ?? filename;
      existing.license = existing.license ?? license;
      const prevDev = explicitDevFlagByPurl.get(purl);
      if (prevDev === undefined && explicitDev !== undefined) {
        explicitDevFlagByPurl.set(purl, explicitDev);
      } else if (prevDev === true && explicitDev === false) {
        explicitDevFlagByPurl.set(purl, false);
      }
      return existing;
    }

    const node: PackageNode = {
      id: purl,
      name,
      version: resolvedVersion,
      ecosystem: 'npm',
      isDirect: false,
      isDev: explicitDev === true,
      integritySha512,
      checksumOther,
      license,
      resolvedUrl,
      filename,
      depth: -1,
      isLocal: isLocal ? true : undefined,
    };
    nodesByPurl.set(purl, node);
    explicitDevFlagByPurl.set(purl, explicitDev);
    return node;
  };

  // Register all entries from `packages`
  for (const [pkgKey, pkgEntry] of Object.entries(packagesMap)) {
    const parsedKey = parsePnpmKey(pkgKey);
    if (!parsedKey) {
      parseWarnings.push(`Skipped unparseable pnpm package key "${pkgKey}".`);
      continue;
    }
    ensurePackageNode(parsedKey.name, parsedKey.version, pkgEntry);
  }

  // Register direct dependencies from importers
  const directProdPurls = new Set<string>();
  const directDevPurls = new Set<string>();

  for (const importer of Object.values(importersMap)) {
    const prodDeps = [
      ...extractImporterDeps(importer.dependencies),
      ...extractImporterDeps(importer.optionalDependencies),
    ];
    const devDeps = extractImporterDeps(importer.devDependencies);

    const processDirectList = (
      deps: Array<{ name: string; versionRef: string }>,
      isDevDep: boolean,
    ): void => {
      for (const dep of deps) {
        const ref = resolvePnpmDependencyRef(dep.name, dep.versionRef, packagesMap, snapshotsMap);
        let node: PackageNode;
        if (ref.kind === 'link') {
          node = ensurePackageNode(dep.name, '0.0.0', undefined, true);
        } else {
          const parsedSnap = parsePnpmKey(ref.snapKey);
          if (!parsedSnap) {
            parseWarnings.push(
              `Skipped unparseable direct dependency "${dep.name}@${dep.versionRef}".`,
            );
            continue;
          }
          const pkgEntry = packagesMap[parsedSnap.baseKey];
          node = ensurePackageNode(parsedSnap.name, parsedSnap.version, pkgEntry);
        }

        node.isDirect = true;
        if (isDevDep) {
          directDevPurls.add(node.id);
        } else {
          directProdPurls.add(node.id);
        }
      }
    };

    processDirectList(prodDeps, false);
    processDirectList(devDeps, true);
  }

  // Build directed dependency edges from `snapshots`
  const edgePairs = new Map<string, { from: string; to: string }>();
  const adjacency = new Map<string, string[]>();

  for (const [snapKey, snapEntry] of Object.entries(snapshotsMap)) {
    const parsedParent = parsePnpmKey(snapKey);
    if (!parsedParent) {
      parseWarnings.push(`Skipped unparseable pnpm snapshot key "${snapKey}".`);
      continue;
    }

    const parentPkgEntry = packagesMap[parsedParent.baseKey];
    const parentNode = ensurePackageNode(parsedParent.name, parsedParent.version, parentPkgEntry);

    const childRefs = [
      ...extractSnapshotDeps(snapEntry.dependencies),
      ...extractSnapshotDeps(snapEntry.optionalDependencies),
    ];

    for (const childRef of childRefs) {
      const ref = resolvePnpmDependencyRef(
        childRef.name,
        childRef.versionRef,
        packagesMap,
        snapshotsMap,
      );

      let childNode: PackageNode;
      if (ref.kind === 'link') {
        childNode = ensurePackageNode(childRef.name, '0.0.0', undefined, true);
      } else {
        const parsedChild = parsePnpmKey(ref.snapKey);
        if (!parsedChild) {
          parseWarnings.push(
            `Skipped unparseable transitive dependency "${childRef.name}@${childRef.versionRef}" from "${snapKey}".`,
          );
          continue;
        }
        const childPkgEntry = packagesMap[parsedChild.baseKey];
        childNode = ensurePackageNode(parsedChild.name, parsedChild.version, childPkgEntry);
      }

      if (parentNode.id === childNode.id) {
        continue;
      }

      const pairKey = `${parentNode.id}\0${childNode.id}`;
      if (!edgePairs.has(pairKey)) {
        edgePairs.set(pairKey, { from: parentNode.id, to: childNode.id });
        const list = adjacency.get(parentNode.id);
        if (list) {
          list.push(childNode.id);
        } else {
          adjacency.set(parentNode.id, [childNode.id]);
        }
      }
    }
  }

  // Propagate prod vs dev reachability so packages without explicit `dev: true` still classify accurately
  const reachableFromProd = new Set<string>();
  const prodQueue = [...directProdPurls];
  for (const id of prodQueue) {
    reachableFromProd.add(id);
  }
  for (let i = 0; i < prodQueue.length; i++) {
    const cur = prodQueue[i];
    if (!cur) continue;
    for (const next of adjacency.get(cur) ?? []) {
      if (!reachableFromProd.has(next)) {
        reachableFromProd.add(next);
        prodQueue.push(next);
      }
    }
  }

  const reachableFromDev = new Set<string>();
  const devQueue = [...directDevPurls];
  for (const id of devQueue) {
    reachableFromDev.add(id);
  }
  for (let i = 0; i < devQueue.length; i++) {
    const cur = devQueue[i];
    if (!cur) continue;
    for (const next of adjacency.get(cur) ?? []) {
      if (!reachableFromDev.has(next)) {
        reachableFromDev.add(next);
        devQueue.push(next);
      }
    }
  }

  for (const node of nodesByPurl.values()) {
    const explicitDev = explicitDevFlagByPurl.get(node.id);
    if (reachableFromProd.has(node.id)) {
      node.isDev = false;
    } else if (explicitDev === true || reachableFromDev.has(node.id)) {
      node.isDev = true;
    } else if (explicitDev === false) {
      node.isDev = false;
    } else {
      node.isDev = false;
    }
  }

  const edges: DependencyEdge[] = [];
  for (const pair of edgePairs.values()) {
    const fromNode = nodesByPurl.get(pair.from);
    const toNode = nodesByPurl.get(pair.to);
    edges.push({
      from: pair.from,
      to: pair.to,
      isDev: Boolean(fromNode?.isDev || toNode?.isDev),
    });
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
  const cyclesDetected = populateBfsDepthsAndDetectCycles(nodes, edges);

  return {
    rootName,
    rootVersion,
    format: 'pnpm-v9',
    nodes,
    edges,
    parseWarnings,
    cyclesDetected,
  };
}
