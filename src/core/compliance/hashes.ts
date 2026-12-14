import type { PackageNode } from '../types';

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Pure TypeScript Base64-to-lowercase-hex decoder (works identically in Browser Web Workers & Node CLI).
 * Returns `undefined` if the input is not valid Base64 or does not match `expectedBytes` (if specified).
 */
export function base64ToHex(input: string, expectedBytes?: number): string | undefined {
  const clean = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length === 0 || clean.length % 4 === 1) {
    return undefined;
  }

  let padLen = 0;
  if (clean.endsWith('==')) padLen = 2;
  else if (clean.endsWith('=')) padLen = 1;

  const padded =
    clean.length % 4 === 0 ? clean : clean + '='.repeat(4 - (clean.length % 4));
  const effectivePad =
    padded.endsWith('==') ? 2 : padded.endsWith('=') ? 1 : padLen;
  const byteLength = (padded.length / 4) * 3 - effectivePad;

  if (expectedBytes !== undefined && byteLength !== expectedBytes) {
    return undefined;
  }

  const out: string[] = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = padded.charCodeAt(i);
    const c1 = padded.charCodeAt(i + 1);
    const c2 = padded.charCodeAt(i + 2);
    const c3 = padded.charCodeAt(i + 3);

    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) return undefined;
    const v0 = BASE64_LOOKUP[c0]!;
    const v1 = BASE64_LOOKUP[c1]!;
    const v2 = padded[i + 2] === '=' ? 0 : BASE64_LOOKUP[c2]!;
    const v3 = padded[i + 3] === '=' ? 0 : BASE64_LOOKUP[c3]!;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return undefined;
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out.push(((triple >> 16) & 0xff).toString(16).padStart(2, '0'));
    if (padded[i + 2] !== '=') {
      out.push(((triple >> 8) & 0xff).toString(16).padStart(2, '0'));
    }
    if (padded[i + 3] !== '=') {
      out.push((triple & 0xff).toString(16).padStart(2, '0'));
    }
  }

  const hex = out.join('');
  if (expectedBytes !== undefined && hex.length !== expectedBytes * 2) {
    return undefined;
  }
  return hex;
}

export interface CycloneDxHash {
  alg: 'SHA-512' | 'SHA-256' | 'SHA-1';
  content: string;
}

export function parseHashes(node: PackageNode): CycloneDxHash[] {
  const hashes: CycloneDxHash[] = [];

  if (node.integritySha512) {
    const raw = node.integritySha512.trim();
    if (raw.startsWith('sha512-')) {
      const hex = base64ToHex(raw.slice('sha512-'.length), 64);
      if (hex) {
        hashes.push({ alg: 'SHA-512', content: hex });
      }
    } else if (/^[a-fA-F0-9]{128}$/.test(raw)) {
      hashes.push({ alg: 'SHA-512', content: raw.toLowerCase() });
    }
  }

  if (node.checksumOther) {
    const raw = node.checksumOther.trim();
    if (raw.startsWith('sha256-')) {
      const hex = base64ToHex(raw.slice('sha256-'.length), 32);
      if (hex) {
        hashes.push({ alg: 'SHA-256', content: hex });
      }
    } else if (/^sha256:[a-fA-F0-9]{64}$/i.test(raw)) {
      hashes.push({ alg: 'SHA-256', content: raw.slice('sha256:'.length).toLowerCase() });
    } else if (/^[a-fA-F0-9]{64}$/.test(raw)) {
      hashes.push({ alg: 'SHA-256', content: raw.toLowerCase() });
    } else if (raw.startsWith('sha1-')) {
      const hex = base64ToHex(raw.slice('sha1-'.length), 20);
      if (hex) {
        hashes.push({ alg: 'SHA-1', content: hex });
      }
    } else if (/^sha1:[a-fA-F0-9]{40}$/i.test(raw)) {
      hashes.push({ alg: 'SHA-1', content: raw.slice('sha1:'.length).toLowerCase() });
    } else if (/^[a-fA-F0-9]{40}$/.test(raw)) {
      hashes.push({ alg: 'SHA-1', content: raw.toLowerCase() });
    }
  }

  return hashes;
}


/**
 * Single source of truth for "does this component carry a usable SHA-512 digest".
 * Audit and exporter both use it, so a hash counted as covered is always exported.
 */
export function hasValidSha512(node: PackageNode): boolean {
  return parseHashes(node).some((h) => h.alg === 'SHA-512');
}
