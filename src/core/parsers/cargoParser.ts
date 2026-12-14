import { parse as parseToml } from 'smol-toml';
import type { DependencyEdge, DependencyGraph, PackageNode } from '../types';
import { populateBfsDepthsAndDetectCycles } from './shared';

interface RawCargoPackage {
  name?: unknown;
  version?: unknown;
  source?: unknown;
  checksum?: unknown;
  dependencies?: unknown;
}

interface ParsedCargoPackage {
  name: string;
  version: string;
  purl: string;
  source?: string;
  checksum?: string;
  isLocal: boolean;
  dependencies: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Builds a canonical Cargo Package URL (PURL): `pkg:cargo/<name>@<version>`.
 */
export function buildCargoPurl(name: string, version: string): string {
  return `pkg:cargo/${name.trim()}@${version.trim()}`;
}

interface CargoDepSpec {
  name: string;
  version?: string;
  source?: string;
}

function parseCargoDepSpec(rawDep: string): CargoDepSpec | null {
  const trimmed = rawDep.trim();
  if (!trimmed) {
    return null;
  }

  // Formats in Cargo.lock:
  // - "serde"
  // - "syn 1.0.109"
  // - "syn 1.0.109 (registry+https://github.com/rust-lang/crates.io-index)"
  let mainPart = trimmed;
  let source: string | undefined;

  const parenStart = trimmed.indexOf('(');
  if (parenStart !== -1 && trimmed.endsWith(')')) {
    mainPart = trimmed.slice(0, parenStart).trim();
    source = trimmed.slice(parenStart + 1, -1).trim();
  }

  const parts = mainPart.split(/\s+/).filter((p) => p.length > 0);
  const name = parts[0];
  if (!name) {
    return null;
  }
  const version = parts[1];

  return { name, version, source };
}

function resolveCargoDepTarget(
  spec: CargoDepSpec,
  byName: Map<string, ParsedCargoPackage[]>,
  parseWarnings: string[],
  parentLabel: string,
): ParsedCargoPackage | undefined {
  const candidates = byName.get(spec.name);
  if (!candidates || candidates.length === 0) {
    parseWarnings.push(
      `Dependency "${spec.name}${spec.version ? ` ${spec.version}` : ''}" of "${parentLabel}" was not found in [[package]] entries.`,
    );
    return undefined;
  }

  if (spec.version) {
    const versionMatches = candidates.filter((c) => c.version === spec.version);
    if (versionMatches.length === 1) {
      return versionMatches[0];
    }
    if (versionMatches.length > 1 && spec.source) {
      const sourceMatch = versionMatches.find((c) => c.source === spec.source);
      if (sourceMatch) return sourceMatch;
    }
    if (versionMatches.length > 0) {
      return versionMatches[0];
    }
    parseWarnings.push(
      `Dependency "${spec.name} ${spec.version}" of "${parentLabel}" did not match any locked version.`,
    );
    return undefined;
  }

  if (candidates.length === 1) {
    return candidates[0];
  }

  if (spec.source) {
    const sourceMatches = candidates.filter((c) => c.source === spec.source);
    if (sourceMatches.length === 1) {
      return sourceMatches[0];
    }
  }

  parseWarnings.push(
    `Ambiguous unversioned Cargo dependency "${spec.name}" in "${parentLabel}" matched ${candidates.length} locked versions; using "${candidates[0]?.version ?? 'unknown'}".`,
  );
  return candidates[0];
}

/**
 * Parses a Rust `Cargo.lock` TOML file into a normalized `DependencyGraph`.
 */
export function parseCargoLockfile(content: string, sourceLabel?: string): DependencyGraph {
  let parsedUnknown: unknown;
  try {
    parsedUnknown = parseToml(content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid Cargo.lock: malformed TOML (${message}).`);
  }

  if (!isRecord(parsedUnknown)) {
    throw new Error('Invalid Cargo.lock: root TOML document must be a table.');
  }

  const rawPackages = parsedUnknown.package;
  if (!Array.isArray(rawPackages)) {
    throw new Error('Invalid Cargo.lock: missing [[package]] array.');
  }

  const parseWarnings: string[] = [];
  const packages: ParsedCargoPackage[] = [];
  const byName = new Map<string, ParsedCargoPackage[]>();
  const byPurl = new Map<string, ParsedCargoPackage>();

  for (let i = 0; i < rawPackages.length; i++) {
    const item = rawPackages[i];
    if (!isRecord(item)) {
      continue;
    }
    const rawPkg = item as RawCargoPackage;
    const name = typeof rawPkg.name === 'string' ? rawPkg.name.trim() : '';
    const version = typeof rawPkg.version === 'string' ? rawPkg.version.trim() : '';
    if (!name || !version) {
      parseWarnings.push(`Skipped Cargo [[package]] entry at index ${i} due to missing name or version.`);
      continue;
    }

    const source =
      typeof rawPkg.source === 'string' && rawPkg.source.trim().length > 0
        ? rawPkg.source.trim()
        : undefined;
    const checksum =
      typeof rawPkg.checksum === 'string' && rawPkg.checksum.trim().length > 0
        ? rawPkg.checksum.trim()
        : undefined;
    const dependencies = Array.isArray(rawPkg.dependencies)
      ? rawPkg.dependencies.filter((d): d is string => typeof d === 'string')
      : [];

    const purl = buildCargoPurl(name, version);
    const pkg: ParsedCargoPackage = {
      name,
      version,
      purl,
      source,
      checksum,
      isLocal: !source,
      dependencies,
    };

    const duplicate = byPurl.get(purl);
    if (duplicate) {
      parseWarnings.push(
        `Cargo.lock lists ${name}@${version} more than once with different sources (${duplicate.source ?? 'local path'} and ${source ?? 'local path'}); only the first entry is represented because both share the same Package URL.`,
      );
    } else {
      byPurl.set(purl, pkg);
      packages.push(pkg);
      const list = byName.get(name);
      if (list) {
        list.push(pkg);
      } else {
        byName.set(name, [pkg]);
      }
    }
  }

  // Resolve all raw package-to-package dependency links to determine in-degrees
  const incomingCount = new Map<string, number>();
  for (const pkg of packages) {
    incomingCount.set(pkg.purl, 0);
  }

  const resolvedDepsByPurl = new Map<string, ParsedCargoPackage[]>();
  for (const pkg of packages) {
    const targets: ParsedCargoPackage[] = [];
    for (const rawDep of pkg.dependencies) {
      const spec = parseCargoDepSpec(rawDep);
      if (!spec) continue;
      const target = resolveCargoDepTarget(
        spec,
        byName,
        parseWarnings,
        `${pkg.name}@${pkg.version}`,
      );
      if (target && target.purl !== pkg.purl) {
        targets.push(target);
        incomingCount.set(target.purl, (incomingCount.get(target.purl) ?? 0) + 1);
      }
    }
    resolvedDepsByPurl.set(pkg.purl, targets);
  }

  // Identify root crate(s): local packages (no `source`) with zero incoming edges
  const localZeroIn = packages.filter(
    (p) => p.isLocal && (incomingCount.get(p.purl) ?? 0) === 0,
  );

  let rootName: string;
  let rootVersion: string;
  const excludedRootPurls = new Set<string>();
  const directDepPurls = new Set<string>();

  if (localZeroIn.length === 1) {
    const rootPkg = localZeroIn[0]!;
    rootName = rootPkg.name;
    rootVersion = rootPkg.version;
    excludedRootPurls.add(rootPkg.purl);
    for (const dep of resolvedDepsByPurl.get(rootPkg.purl) ?? []) {
      directDepPurls.add(dep.purl);
    }
  } else if (localZeroIn.length > 1) {
    // Virtual / multi-crate workspace: keep workspace members as direct local nodes
    rootName = sourceLabel || 'cargo-workspace';
    rootVersion = '0.0.0';
    for (const member of localZeroIn) {
      directDepPurls.add(member.purl);
    }
  } else {
    // Fallback if every crate has `source` or root is part of a cycle
    rootName = sourceLabel || 'cargo-project';
    rootVersion = '0.0.0';
    for (const pkg of packages) {
      if ((incomingCount.get(pkg.purl) ?? 0) === 0) {
        directDepPurls.add(pkg.purl);
      }
    }
  }

  let hasSha256Checksums = false;
  const localPathDeps: string[] = [];
  const nodes: PackageNode[] = [];

  for (const pkg of packages) {
    if (excludedRootPurls.has(pkg.purl)) {
      continue;
    }

    let checksumOther: string | undefined;
    if (!pkg.isLocal && pkg.checksum) {
      hasSha256Checksums = true;
      checksumOther = pkg.checksum.includes(':') ? pkg.checksum : `sha256:${pkg.checksum}`;
    }

    if (pkg.isLocal) {
      localPathDeps.push(pkg.purl);
    }

    nodes.push({
      id: pkg.purl,
      name: pkg.name,
      version: pkg.version,
      ecosystem: 'Cargo',
      isDirect: directDepPurls.has(pkg.purl),
      isDev: false,
      integritySha512: undefined,
      checksumOther,
      resolvedUrl: pkg.isLocal ? undefined : pkg.source,
      depth: -1,
      isLocal: pkg.isLocal ? true : undefined,
    });
  }

  const edgeMap = new Map<string, DependencyEdge>();
  for (const pkg of packages) {
    if (excludedRootPurls.has(pkg.purl)) {
      continue;
    }
    for (const target of resolvedDepsByPurl.get(pkg.purl) ?? []) {
      if (excludedRootPurls.has(target.purl)) {
        continue;
      }
      const key = `${pkg.purl}\0${target.purl}`;
      if (!edgeMap.has(key)) {
        edgeMap.set(key, {
          from: pkg.purl,
          to: target.purl,
          isDev: false,
        });
      }
    }
  }

  if (hasSha256Checksums) {
    parseWarnings.push(
      'Cargo.lock provides SHA-256 checksums (stored in checksumOther) rather than BSI TR-03183-2 required SHA-512 digests (integritySha512).',
    );
  }

  if (localPathDeps.length > 0) {
    parseWarnings.push(
      `${localPathDeps.length} local path/workspace crate(s) have no remote source or checksum: ${localPathDeps.slice(0, 5).join(', ')}${localPathDeps.length > 5 ? `, and ${localPathDeps.length - 5} more` : ''}.`,
    );
  }

  const edges = Array.from(edgeMap.values());
  const cyclesDetected = populateBfsDepthsAndDetectCycles(nodes, edges);

  return {
    rootName,
    rootVersion,
    format: 'cargo-lock',
    nodes,
    edges,
    parseWarnings,
    cyclesDetected,
  };
}
