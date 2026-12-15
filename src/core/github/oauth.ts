export const GITHUB_OAUTH_AUTHORIZE_URL = 'https://github.com/login/oauth/authorize';
export const PKCE_VERIFIER_LENGTH = 64;

const STATE_BYTE_LENGTH = 24; // 32 base64url characters (192 bits of entropy)
const PKCE_VERIFIER_BYTES = 48; // 64 base64url characters (384 bits of entropy, RFC 7636)
const PKCE_CHARSET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const STATE_RE = /^[A-Za-z0-9._~-]{16,256}$/;
const CODE_RE = /^[A-Za-z0-9._~-]{1,256}$/;
const SLUG_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
const CONTROL_CHARS_RE = /[\0\r\n]/;
const BASE64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const REDACTED = '[REDACTED]';

export interface CryptoDigestLike {
  digest(algorithm: 'SHA-256', data: BufferSource): Promise<ArrayBuffer>;
}

export interface CryptoLike {
  getRandomValues<T extends ArrayBufferView>(array: T): T;
  subtle: CryptoDigestLike;
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface BuildAuthorizeUrlParams {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri: string;
}

export interface OAuthTokenResponse {
  accessToken: string;
  expiresIn: number | null;
  tokenType: string;
}

export interface GitHubAppConfig {
  clientId: string;
  slug: string;
  workerUrl: string;
  workerOrigin: string;
  workerHost: string;
}

export type GitHubOAuthErrorKind =
  | 'invalid_config'
  | 'exchange_failed'
  | 'invalid_response'
  | 'network';

export class GitHubOAuthError extends Error {
  kind: GitHubOAuthErrorKind;
  status: number;

  constructor(message: string, kind: GitHubOAuthErrorKind, status = 0) {
    super(message);
    this.name = 'GitHubOAuthError';
    this.kind = kind;
    this.status = status;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function redactAll(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    if (secret) {
      result = result.split(secret).join(REDACTED);
    }
  }
  return result;
}

function makeOAuthError(
  message: string,
  kind: GitHubOAuthErrorKind,
  status: number,
  secrets: readonly string[],
): GitHubOAuthError {
  const err = new GitHubOAuthError(redactAll(message, secrets), kind, status);
  if (typeof err.stack === 'string') {
    err.stack = redactAll(err.stack, secrets);
  }
  return err;
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError'
  );
}

function makeAbortError(secrets: readonly string[]): Error {
  const err = new Error('GitHub OAuth request was aborted.');
  err.name = 'AbortError';
  if (typeof err.stack === 'string') {
    err.stack = redactAll(err.stack, secrets);
  }
  return err;
}

function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1';
}

function resolveCrypto(cryptoImpl?: CryptoLike): CryptoLike {
  const resolved = cryptoImpl ?? (globalThis.crypto as CryptoLike | undefined);
  if (
    !resolved ||
    typeof resolved.getRandomValues !== 'function' ||
    !resolved.subtle ||
    typeof resolved.subtle.digest !== 'function'
  ) {
    throw new GitHubOAuthError(
      'Web Crypto API is required for GitHub OAuth sign-in.',
      'invalid_config',
    );
  }
  return resolved;
}

/** Pure RFC 4648 base64url encoder (no padding, no `btoa`/`Buffer` dependency). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const n = bytes[i]! << 16;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (remaining === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

/**
 * Generates an RFC 7636 PKCE code_verifier (default: 64 unreserved characters).
 */
export function generateCodeVerifier(
  cryptoImpl?: Pick<CryptoLike, 'getRandomValues'>,
  length: number = PKCE_VERIFIER_LENGTH,
): string {
  if (!Number.isInteger(length) || length < 43 || length > 128) {
    throw new GitHubOAuthError(
      'PKCE code_verifier length must be between 43 and 128.',
      'invalid_config',
    );
  }
  const rng =
    cryptoImpl ??
    (globalThis.crypto as Pick<CryptoLike, 'getRandomValues'> | undefined);
  if (!rng || typeof rng.getRandomValues !== 'function') {
    throw new GitHubOAuthError(
      'Web Crypto API is required to generate a PKCE verifier.',
      'invalid_config',
    );
  }

  if (length === PKCE_VERIFIER_LENGTH) {
    const bytes = new Uint8Array(PKCE_VERIFIER_BYTES);
    rng.getRandomValues(bytes);
    return base64UrlEncode(bytes);
  }

  // Rejection sampling avoids modulo bias for arbitrary RFC 7636 lengths.
  const limit = 256 - (256 % PKCE_CHARSET.length);
  const chars: string[] = [];
  const buf = new Uint8Array(length);
  while (chars.length < length) {
    rng.getRandomValues(buf);
    for (const byte of buf) {
      if (byte < limit) {
        chars.push(PKCE_CHARSET[byte % PKCE_CHARSET.length]!);
        if (chars.length === length) break;
      }
    }
  }
  return chars.join('');
}

export async function computeCodeChallenge(
  codeVerifier: string,
  cryptoImpl?: CryptoLike,
): Promise<string> {
  if (!PKCE_VERIFIER_RE.test(codeVerifier)) {
    throw makeOAuthError('Invalid PKCE code_verifier.', 'invalid_config', 0, [
      codeVerifier,
    ]);
  }
  const crypto = resolveCrypto(cryptoImpl);
  const encoded = new TextEncoder().encode(codeVerifier);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return base64UrlEncode(new Uint8Array(digest));
}

export async function generatePkcePair(cryptoImpl?: CryptoLike): Promise<PkcePair> {
  const crypto = resolveCrypto(cryptoImpl);
  const codeVerifier = generateCodeVerifier(crypto, PKCE_VERIFIER_LENGTH);
  const codeChallenge = await computeCodeChallenge(codeVerifier, crypto);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

export function generateState(
  cryptoImpl?: Pick<CryptoLike, 'getRandomValues'>,
): string {
  const rng =
    cryptoImpl ??
    (globalThis.crypto as Pick<CryptoLike, 'getRandomValues'> | undefined);
  if (!rng || typeof rng.getRandomValues !== 'function') {
    throw new GitHubOAuthError(
      'Web Crypto API is required to generate an OAuth state value.',
      'invalid_config',
    );
  }
  const bytes = new Uint8Array(STATE_BYTE_LENGTH);
  rng.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Constant-time equality check for non-empty OAuth `state` parameters. */
export function validateState(
  expected: string | null | undefined,
  actual: string | null | undefined,
): boolean {
  if (typeof expected !== 'string' || typeof actual !== 'string') return false;
  if (!STATE_RE.test(expected) || !STATE_RE.test(actual)) return false;
  if (expected.length !== actual.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
  }
  return diff === 0;
}

function validateRedirectUri(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    throw new GitHubOAuthError('Invalid OAuth redirect_uri.', 'invalid_config');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GitHubOAuthError('Invalid OAuth redirect_uri.', 'invalid_config');
  }
  const protocolOk =
    parsed.protocol === 'https:' ||
    (parsed.protocol === 'http:' && isLocalHostname(parsed.hostname));
  if (
    !protocolOk ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new GitHubOAuthError('Invalid OAuth redirect_uri.', 'invalid_config');
  }
  return parsed.toString();
}

export function resolveExchangeEndpoint(workerUrl: string): {
  endpoint: string;
  origin: string;
  host: string;
} {
  const trimmed = workerUrl.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    throw new GitHubOAuthError('Invalid auth worker URL.', 'invalid_config');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GitHubOAuthError('Invalid auth worker URL.', 'invalid_config');
  }
  const protocolOk =
    parsed.protocol === 'https:' ||
    (parsed.protocol === 'http:' && isLocalHostname(parsed.hostname));
  if (
    !protocolOk ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new GitHubOAuthError('Invalid auth worker URL.', 'invalid_config');
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname =
    normalizedPath === '' ? '/exchange' : normalizedPath === '/exchange' ? '/exchange' : `${normalizedPath}/exchange`;
  return {
    endpoint: parsed.toString(),
    origin: parsed.origin,
    host: parsed.host.toLowerCase(),
  };
}

export function parseGitHubAppConfig(env: {
  clientId?: string;
  slug?: string;
  workerUrl?: string;
}): GitHubAppConfig | null {
  const clientId = typeof env.clientId === 'string' ? env.clientId.trim() : '';
  const slug = typeof env.slug === 'string' ? env.slug.trim() : '';
  const workerUrl = typeof env.workerUrl === 'string' ? env.workerUrl.trim() : '';
  if (!clientId || !slug || !workerUrl) return null;
  if (CONTROL_CHARS_RE.test(clientId) || /\s/.test(clientId)) return null;
  if (!SLUG_RE.test(slug)) return null;
  try {
    const resolved = resolveExchangeEndpoint(workerUrl);
    return {
      clientId,
      slug,
      workerUrl: resolved.endpoint,
      workerOrigin: resolved.origin,
      workerHost: resolved.host,
    };
  } catch {
    return null;
  }
}

export function buildGitHubAppInstallUrl(slug: string): string | null {
  const trimmed = slug.trim();
  if (!SLUG_RE.test(trimmed)) return null;
  return `https://github.com/apps/${encodeURIComponent(trimmed)}/installations/new`;
}

export function buildAuthorizeUrl(params: BuildAuthorizeUrlParams): string {
  const clientId = params.clientId.trim();
  if (!clientId || CONTROL_CHARS_RE.test(clientId) || /\s/.test(clientId)) {
    throw new GitHubOAuthError('Invalid GitHub App client_id.', 'invalid_config');
  }
  const redirectUri = validateRedirectUri(params.redirectUri);
  if (!STATE_RE.test(params.state)) {
    throw new GitHubOAuthError('Invalid OAuth state parameter.', 'invalid_config');
  }
  if (!PKCE_VERIFIER_RE.test(params.codeChallenge)) {
    throw new GitHubOAuthError('Invalid PKCE code_challenge.', 'invalid_config');
  }

  const url = new URL(GITHUB_OAUTH_AUTHORIZE_URL);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

export async function exchangeCode(
  workerUrl: string,
  params: ExchangeCodeParams,
  fetchImpl?: typeof fetch,
  signal?: AbortSignal,
): Promise<OAuthTokenResponse> {
  const secrets = [params.code, params.codeVerifier].filter((s) => s.length > 0);
  const { endpoint, origin } = resolveExchangeEndpoint(workerUrl);

  if (!CODE_RE.test(params.code)) {
    throw makeOAuthError('Invalid authorization code.', 'invalid_config', 0, secrets);
  }
  if (!PKCE_VERIFIER_RE.test(params.codeVerifier)) {
    throw makeOAuthError('Invalid PKCE code_verifier.', 'invalid_config', 0, secrets);
  }
  const redirectUri = validateRedirectUri(params.redirectUri);

  const fetchFn =
    fetchImpl ??
    (typeof globalThis.fetch === 'function'
      ? (input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, init)
      : undefined);
  if (!fetchFn) {
    throw makeOAuthError('No fetch implementation available.', 'network', 0, secrets);
  }
  if (signal?.aborted) {
    throw makeAbortError(secrets);
  }

  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        code: params.code,
        code_verifier: params.codeVerifier,
        redirect_uri: redirectUri,
      }),
      signal,
    });
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw makeAbortError(secrets);
    }
    throw makeOAuthError(
      'Network error while exchanging GitHub authorization code.',
      'network',
      0,
      secrets,
    );
  }

  if (response.url) {
    try {
      if (new URL(response.url).origin !== origin) {
        throw makeOAuthError(
          'Unexpected auth worker response origin.',
          'invalid_response',
          response.status,
          secrets,
        );
      }
    } catch (err) {
      if (err instanceof GitHubOAuthError) throw err;
      throw makeOAuthError(
        'Invalid auth worker response URL.',
        'invalid_response',
        response.status,
        secrets,
      );
    }
  }

  if (!response.ok) {
    throw makeOAuthError(
      `GitHub login code exchange failed (${response.status}).`,
      'exchange_failed',
      response.status,
      secrets,
    );
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw makeAbortError(secrets);
    }
    throw makeOAuthError(
      'Auth worker returned invalid JSON.',
      'invalid_response',
      response.status,
      secrets,
    );
  }

  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw makeOAuthError(
      'Auth worker returned an unexpected response.',
      'invalid_response',
      response.status,
      secrets,
    );
  }

  const obj = body as Record<string, unknown>;
  if (typeof obj.access_token !== 'string' || obj.access_token.trim().length === 0) {
    throw makeOAuthError(
      'Auth worker response did not include an access token.',
      'invalid_response',
      response.status,
      secrets,
    );
  }

  const expiresIn =
    typeof obj.expires_in === 'number' && Number.isFinite(obj.expires_in)
      ? obj.expires_in
      : null;
  const tokenType =
    typeof obj.token_type === 'string' && obj.token_type.length > 0
      ? obj.token_type
      : 'bearer';

  return {
    accessToken: obj.access_token,
    expiresIn,
    tokenType,
  };
}
