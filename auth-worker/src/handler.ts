export interface Env {
  ALLOWED_ORIGINS: string;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
}

const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token';
const EXCHANGE_PATH = '/exchange';
const MAX_BODY_BYTES = 4096;
const MAX_REDIRECT_URI_LENGTH = 1024;
const CODE_RE = /^[A-Za-z0-9._~-]{1,256}$/;
// RFC 7636 Section 4.1: 43..128 unreserved characters
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const CONTROL_CHARS_RE = /[\0\r\n]/;

const CLIENT_ERROR_CODES = new Set([
  'bad_verification_code',
  'expired_token',
  'redirect_uri_mismatch',
  'access_denied',
  'invalid_grant',
  'invalid_request',
  'unverified_user_email',
  'incorrect_device_code',
]);

function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1';
}

function parseBareOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const protocolOk =
    parsed.protocol === 'https:' ||
    (parsed.protocol === 'http:' && isLocalHostname(parsed.hostname));
  if (!protocolOk) return null;
  if (parsed.username !== '' || parsed.password !== '') return null;
  if (parsed.origin !== trimmed) return null;
  return parsed.origin;
}

function parseAllowedOrigins(raw: string | undefined): Set<string> {
  const set = new Set<string>();
  if (typeof raw !== 'string') return set;
  for (const part of raw.split(',')) {
    const origin = parseBareOrigin(part);
    if (origin) set.add(origin);
  }
  return set;
}

function buildBaseHeaders(allowedOrigin: string | null, isPreflight = false): Headers {
  const headers = new Headers({
    'Cache-Control': 'no-store',
    Vary: 'Origin',
    'X-Content-Type-Options': 'nosniff',
  });
  if (allowedOrigin !== null) {
    headers.set('Access-Control-Allow-Origin', allowedOrigin);
    headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Content-Type');
    if (isPreflight) {
      headers.set('Access-Control-Max-Age', '600');
    }
  }
  return headers;
}

function jsonResponse(
  body: unknown,
  status: number,
  allowedOrigin: string | null,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = buildBaseHeaders(allowedOrigin);
  headers.set('Content-Type', 'application/json; charset=utf-8');
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

type BodyReadResult =
  | { ok: true; text: string }
  | { ok: false; status: 400 | 413; error: string };

async function readBoundedUtf8Body(req: Request): Promise<BodyReadResult> {
  const contentLengthHeader = req.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!/^\d+$/.test(trimmed)) {
      return { ok: false, status: 400, error: 'Invalid Content-Length header' };
    }
    if (Number(trimmed) > MAX_BODY_BYTES) {
      return { ok: false, status: 413, error: 'Request body too large' };
    }
  }

  if (!req.body) {
    return { ok: false, status: 400, error: 'Request body is required' };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, status: 413, error: 'Request body too large' };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: 'Unable to read request body' };
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return { ok: false, status: 400, error: 'Request body is required' };
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(combined);
    return { ok: true, text };
  } catch {
    return { ok: false, status: 400, error: 'Request body must be valid UTF-8' };
  }
}

interface ExchangePayload {
  code: string;
  codeVerifier: string;
  redirectUri: string;
}

function validateRedirectUri(raw: unknown, allowedOrigins: ReadonlySet<string>): string | null {
  if (
    typeof raw !== 'string' ||
    raw.length === 0 ||
    raw.length > MAX_REDIRECT_URI_LENGTH ||
    CONTROL_CHARS_RE.test(raw) ||
    raw.includes('\\')
  ) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') return null;
  if (parsed.search !== '' || parsed.hash !== '') return null;
  // Compare parsed origin (not string prefix) to prevent sibling-domain spoofing.
  if (!allowedOrigins.has(parsed.origin)) return null;
  return parsed.toString();
}

function parseExchangePayload(
  rawText: string,
  allowedOrigins: ReadonlySet<string>,
): ExchangePayload | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const obj = parsed as Record<string, unknown>;
  const code = obj.code;
  const codeVerifier = obj.code_verifier;
  const redirectUriRaw = obj.redirect_uri;

  if (typeof code !== 'string' || !CODE_RE.test(code)) {
    return null;
  }
  if (typeof codeVerifier !== 'string' || !PKCE_VERIFIER_RE.test(codeVerifier)) {
    return null;
  }
  const redirectUri = validateRedirectUri(redirectUriRaw, allowedOrigins);
  if (redirectUri === null) {
    return null;
  }

  return { code, codeVerifier, redirectUri };
}

/**
 * Stateless OAuth code-exchange handler for LockPrism's GitHub App.
 * Stores nothing, logs nothing, and accepts requests only from configured origins.
 */
export async function handleRequest(
  req: Request,
  env: Env,
  fetchImpl: typeof fetch = fetch,
): Promise<Response> {
  let pathname: string;
  try {
    pathname = new URL(req.url).pathname;
  } catch {
    return jsonResponse({ error: 'Invalid request URL' }, 400, null);
  }

  if (pathname !== EXCHANGE_PATH) {
    return jsonResponse({ error: 'Not found' }, 404, null);
  }

  const method = req.method.toUpperCase();
  if (method !== 'POST' && method !== 'OPTIONS') {
    return jsonResponse({ error: 'Method not allowed' }, 405, null, {
      Allow: 'POST, OPTIONS',
    });
  }

  const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);
  const requestOrigin = req.headers.get('origin');
  const normalizedOrigin =
    requestOrigin !== null && allowedOrigins.has(requestOrigin)
      ? requestOrigin
      : null;

  if (normalizedOrigin === null) {
    return jsonResponse({ error: 'Origin not allowed' }, 403, null);
  }

  if (method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: buildBaseHeaders(normalizedOrigin, true),
    });
  }

  const contentType = req.headers.get('content-type') ?? '';
  const mediaType = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (mediaType !== 'application/json') {
    return jsonResponse(
      { error: 'Content-Type must be application/json' },
      400,
      normalizedOrigin,
    );
  }

  const bodyResult = await readBoundedUtf8Body(req);
  if (!bodyResult.ok) {
    return jsonResponse({ error: bodyResult.error }, bodyResult.status, normalizedOrigin);
  }

  const payload = parseExchangePayload(bodyResult.text, allowedOrigins);
  if (!payload) {
    return jsonResponse({ error: 'Invalid request payload' }, 400, normalizedOrigin);
  }

  const clientId = typeof env.GITHUB_CLIENT_ID === 'string' ? env.GITHUB_CLIENT_ID.trim() : '';
  const clientSecret =
    typeof env.GITHUB_CLIENT_SECRET === 'string' ? env.GITHUB_CLIENT_SECRET.trim() : '';
  if (!clientId || !clientSecret) {
    return jsonResponse(
      { error: 'Authentication service is not configured' },
      500,
      normalizedOrigin,
    );
  }

  let upstream: Response;
  try {
    upstream = await fetchImpl(GITHUB_TOKEN_URL, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'lockprism-auth-worker',
      },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        code: payload.code,
        redirect_uri: payload.redirectUri,
        code_verifier: payload.codeVerifier,
      }),
    });
  } catch {
    return jsonResponse(
      { error: 'Unable to reach GitHub authentication service' },
      502,
      normalizedOrigin,
    );
  }

  if (upstream.url && upstream.url !== GITHUB_TOKEN_URL) {
    return jsonResponse(
      { error: 'Unexpected upstream response origin' },
      502,
      normalizedOrigin,
    );
  }

  if (!upstream.ok) {
    if (upstream.status >= 400 && upstream.status < 500 && upstream.status !== 429) {
      return jsonResponse({ error: 'Token exchange failed' }, 400, normalizedOrigin);
    }
    return jsonResponse(
      { error: 'GitHub authentication service error' },
      502,
      normalizedOrigin,
    );
  }

  let upstreamJson: unknown;
  try {
    upstreamJson = await upstream.json();
  } catch {
    return jsonResponse(
      { error: 'Invalid response from GitHub authentication service' },
      502,
      normalizedOrigin,
    );
  }

  if (
    typeof upstreamJson !== 'object' ||
    upstreamJson === null ||
    Array.isArray(upstreamJson)
  ) {
    return jsonResponse(
      { error: 'Invalid response from GitHub authentication service' },
      502,
      normalizedOrigin,
    );
  }

  const data = upstreamJson as Record<string, unknown>;
  if (typeof data.error === 'string' && data.error.length > 0) {
    if (CLIENT_ERROR_CODES.has(data.error)) {
      return jsonResponse(
        { error: 'Authorization code could not be exchanged' },
        400,
        normalizedOrigin,
      );
    }
    return jsonResponse(
      { error: 'GitHub authentication service error' },
      502,
      normalizedOrigin,
    );
  }

  if (typeof data.access_token !== 'string' || data.access_token.length === 0) {
    return jsonResponse(
      { error: 'Invalid response from GitHub authentication service' },
      502,
      normalizedOrigin,
    );
  }

  const expiresIn =
    typeof data.expires_in === 'number' && Number.isFinite(data.expires_in)
      ? data.expires_in
      : null;
  const tokenType =
    typeof data.token_type === 'string' && data.token_type.length > 0
      ? data.token_type
      : 'bearer';

  // Intentionally return only these three fields (drop refresh_token, etc.).
  return jsonResponse(
    {
      access_token: data.access_token,
      expires_in: expiresIn,
      token_type: tokenType,
    },
    200,
    normalizedOrigin,
  );
}
