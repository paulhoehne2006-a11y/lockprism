import yaml from 'js-yaml';
import { parse as parseToml } from 'smol-toml';
import type { DependencyGraph, LockfileFormat } from '../types';
import { parseCargoLockfile } from './cargoParser';
import { parseNpmLockfile } from './npmParser';
import { parsePnpmLockfile } from './pnpmParser';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function detectNpmFormatFromJson(content: string): LockfileFormat {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid package-lock.json: malformed JSON (${message}).`);
  }

  if (!isRecord(parsed)) {
    throw new Error('Invalid package-lock.json: root JSON value must be an object.');
  }

  if (parsed.lockfileVersion === 2 && isRecord(parsed.packages)) {
    return 'npm-v2';
  }
  if (parsed.lockfileVersion === 3 && isRecord(parsed.packages)) {
    return 'npm-v3';
  }
  if (parsed.lockfileVersion === 1) {
    throw new Error(
      'Unsupported package-lock.json lockfileVersion 1: LockPrism requires lockfileVersion 2 or 3 (with a "packages" map).',
    );
  }
  if ((parsed.lockfileVersion === 2 || parsed.lockfileVersion === 3) && !isRecord(parsed.packages)) {
    throw new Error(
      'Invalid package-lock.json: missing "packages" object required for lockfileVersion 2/3.',
    );
  }

  throw new Error(
    `Unrecognized JSON lockfile format (lockfileVersion: ${String(parsed.lockfileVersion ?? 'missing')}). Expected npm package-lock.json lockfileVersion 2 or 3.`,
  );
}

function detectPnpmFormatFromYaml(content: string): LockfileFormat {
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

  const rawVersion = loaded.lockfileVersion;
  if (rawVersion === undefined || rawVersion === null) {
    throw new Error('Invalid pnpm-lock.yaml: missing "lockfileVersion" field.');
  }

  const versionStr = String(rawVersion).trim();
  const majorToken = versionStr.split('.')[0] ?? '';
  const majorNum = Number.parseInt(majorToken, 10);

  if (versionStr.startsWith('13') || (!Number.isNaN(majorNum) && majorNum >= 13)) {
    throw new Error(
      `Unsupported pnpm lockfileVersion "${versionStr}": pnpm v13 experimental lockfiles are not yet supported. Please use a pnpm v9 lockfile (lockfileVersion: '9.0').`,
    );
  }

  if (majorNum === 9) {
    return 'pnpm-v9';
  }

  throw new Error(
    `Unsupported pnpm lockfileVersion "${versionStr}": LockPrism only supports pnpm v9 lockfiles (lockfileVersion: '9.0').`,
  );
}

function detectCargoFormatFromToml(content: string): LockfileFormat {
  let parsed: unknown;
  try {
    parsed = parseToml(content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid Cargo.lock: malformed TOML (${message}).`);
  }

  if (!isRecord(parsed) || !Array.isArray(parsed.package)) {
    throw new Error('Invalid Cargo.lock: missing [[package]] array.');
  }

  return 'cargo-lock';
}

/**
 * Detects the lockfile format from an optional filename hint and content sniffing.
 * Throws a clear, actionable Error on unrecognized or unsupported lockfile formats.
 */
export function detectLockfileFormat(content: string, filename?: string): LockfileFormat {
  const trimmed = content.trim();
  if (!trimmed) {
    throw new Error('Lockfile content is empty.');
  }

  const basename = filename?.split(/[\\/]/).pop()?.toLowerCase();

  if (basename === 'package-lock.json' || basename === 'npm-shrinkwrap.json') {
    return detectNpmFormatFromJson(trimmed);
  }
  if (basename === 'pnpm-lock.yaml' || basename === 'pnpm-lock.yml') {
    return detectPnpmFormatFromYaml(trimmed);
  }
  if (basename === 'cargo.lock') {
    return detectCargoFormatFromToml(trimmed);
  }

  // Secondary extension hints
  if (basename?.endsWith('.json') || trimmed.startsWith('{')) {
    return detectNpmFormatFromJson(trimmed);
  }

  if (basename?.endsWith('.yaml') || basename?.endsWith('.yml')) {
    return detectPnpmFormatFromYaml(trimmed);
  }

  if (basename?.endsWith('.lock') || /^\s*\[\[package\]\]/m.test(trimmed)) {
    return detectCargoFormatFromToml(trimmed);
  }

  // Content sniffing fallback for YAML vs TOML without filename hints
  if (/^\s*lockfileVersion\s*:/m.test(trimmed) || /^\s*(importers|snapshots)\s*:/m.test(trimmed)) {
    return detectPnpmFormatFromYaml(trimmed);
  }

  // Try TOML if it looks like key = value or [[package]]
  if (/^\s*(version\s*=|\[\[package\]\])/m.test(trimmed)) {
    return detectCargoFormatFromToml(trimmed);
  }

  throw new Error(
    `Unable to detect lockfile format${filename ? ` for "${filename}"` : ''}. Supported formats: npm package-lock.json (v2/v3), pnpm-lock.yaml (v9), and Cargo.lock.`,
  );
}

/**
 * Auto-detects the lockfile format and parses it into a normalized `DependencyGraph`.
 */
export function parseLockfile(content: string, filename?: string): DependencyGraph {
  const format = detectLockfileFormat(content, filename);
  switch (format) {
    case 'npm-v2':
    case 'npm-v3':
      return parseNpmLockfile(content, filename);
    case 'pnpm-v9':
      return parsePnpmLockfile(content, filename);
    case 'cargo-lock':
      return parseCargoLockfile(content, filename);
  }
}
