import { describe, expect, it, vi } from 'vitest';
import { handleRequest, type Env } from '../auth-worker/src/handler';

const ALLOWED_ORIGIN = 'https://paulhoehne2006-a11y.github.io';
const LOCAL_ORIGIN = 'http://localhost:5173';
const WORKER_URL = 'https://lockprism-auth.example.workers.dev/exchange';
const TEST_CLIENT_ID = 'Iv23liTestClientId0001';
const TEST_CLIENT_SECRET = 'ghs_super_secret_client_value_998877';
const TEST_CODE = 'abcdef0123456789abcd';
const TEST_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy_123456';
const TEST_ACCESS_TOKEN = 'ghu_issued_access_token_xyz123';
const TEST_REFRESH_TOKEN = 'ghr_must_be_dropped_refresh_999';

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    ALLOWED_ORIGINS: `${ALLOWED_ORIGIN},${LOCAL_ORIGIN}`,
    GITHUB_CLIENT_ID: TEST_CLIENT_ID,
    GITHUB_CLIENT_SECRET: TEST_CLIENT_SECRET,
    ...overrides,
  };
}

function makeExchangeRequest(
  body: unknown,
  opts: { origin?: string | null; contentType?: string; method?: string; url?: string } = {},
): Request {
  const headers = new Headers();
  if (opts.origin !== null) {
    headers.set('Origin', opts.origin ?? ALLOWED_ORIGIN);
  }
  headers.set('Content-Type', opts.contentType ?? 'application/json');
  return new Request(opts.url ?? WORKER_URL, {
    method: opts.method ?? 'POST',
    headers,
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function validBody() {
  return {
    code: TEST_CODE,
    code_verifier: TEST_VERIFIER,
    redirect_uri: `${ALLOWED_ORIGIN}/lockprism/`,
  };
}

describe('auth-worker handleRequest', () => {
  it('returns 404 for any path other than /exchange', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    for (const path of ['/', '/health', '/exchange/extra', '/v1/exchange']) {
      const req = new Request(`https://lockprism-auth.example.workers.dev${path}`, {
        method: 'POST',
        headers: { Origin: ALLOWED_ORIGIN },
      });
      const res = await handleRequest(req, makeEnv(), fetchImpl);
      expect(res.status, path).toBe(404);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('vary')).toBe('Origin');
      expect(res.headers.get('access-control-allow-origin')).toBeNull();
    }
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('returns 405 for unsupported methods on /exchange', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const req = new Request(WORKER_URL, {
      method: 'GET',
      headers: { Origin: ALLOWED_ORIGIN },
    });
    const res = await handleRequest(req, makeEnv(), fetchImpl);
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toContain('POST');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('rejects missing, disallowed, and prefix-spoofed origins with 403 and no CORS header', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const badOrigins: Array<string | null> = [
      null,
      'https://evil.example',
      `${ALLOWED_ORIGIN}.evil.com`,
      'http://paulhoehne2006-a11y.github.io',
      `${ALLOWED_ORIGIN}:8443`,
      'null',
    ];

    for (const origin of badOrigins) {
      const res = await handleRequest(makeExchangeRequest(validBody(), { origin }), makeEnv(), fetchImpl);
      expect(res.status, String(origin)).toBe(403);
      expect(res.headers.get('access-control-allow-origin')).toBeNull();
      expect(res.headers.get('vary')).toBe('Origin');
      expect(res.headers.get('cache-control')).toBe('no-store');
    }
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('handles OPTIONS preflight for allowed origins and rejects disallowed preflight', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    for (const origin of [ALLOWED_ORIGIN, LOCAL_ORIGIN]) {
      const req = new Request(WORKER_URL, { method: 'OPTIONS', headers: { Origin: origin } });
      const res = await handleRequest(req, makeEnv(), fetchImpl);
      expect(res.status).toBe(204);
      expect(res.headers.get('access-control-allow-origin')).toBe(origin);
      expect(res.headers.get('access-control-allow-methods')).toContain('POST');
      expect(res.headers.get('access-control-allow-headers')).toContain('Content-Type');
      expect(res.headers.get('vary')).toBe('Origin');
      expect(res.headers.get('cache-control')).toBe('no-store');
    }

    const denied = await handleRequest(
      new Request(WORKER_URL, { method: 'OPTIONS', headers: { Origin: 'https://evil.example' } }),
      makeEnv(),
      fetchImpl,
    );
    expect(denied.status).toBe(403);
    expect(denied.headers.get('access-control-allow-origin')).toBeNull();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('rejects malformed payloads, invalid Content-Type, bad redirect_uri, and oversized bodies', async () => {
    const fetchImpl = vi.fn<typeof fetch>();

    const wrongCt = await handleRequest(
      makeExchangeRequest(validBody(), { contentType: 'text/plain' }),
      makeEnv(),
      fetchImpl,
    );
    expect(wrongCt.status).toBe(400);

    const badPayloads: unknown[] = [
      '{not-json',
      '[]',
      'null',
      {},
      { ...validBody(), code: '' },
      { ...validBody(), code: 'has space' },
      { ...validBody(), code: 'a'.repeat(257) },
      { ...validBody(), code_verifier: 'too-short' },
      { ...validBody(), code_verifier: 'a'.repeat(129) },
      { ...validBody(), code_verifier: 'a'.repeat(43) + '!' },
      { ...validBody(), redirect_uri: 'https://evil.example/cb' },
      { ...validBody(), redirect_uri: `${ALLOWED_ORIGIN}.evil.com/lockprism/` },
      { ...validBody(), redirect_uri: `${ALLOWED_ORIGIN}/lockprism/?foo=bar` },
      { ...validBody(), redirect_uri: `${ALLOWED_ORIGIN}/lockprism/#frag` },
      { ...validBody(), redirect_uri: `https://user:pass@paulhoehne2006-a11y.github.io/` },
      { ...validBody(), redirect_uri: 'javascript:alert(1)' },
    ];

    for (const payload of badPayloads) {
      const res = await handleRequest(makeExchangeRequest(payload), makeEnv(), fetchImpl);
      expect(res.status, JSON.stringify(payload).slice(0, 60)).toBe(400);
      expect(res.headers.get('access-control-allow-origin')).toBe(ALLOWED_ORIGIN);
    }

    // Oversized body (> 4 KB) without explicit Content-Length
    const huge = JSON.stringify({ ...validBody(), pad: 'x'.repeat(5000) });
    const streamReq = new Request(WORKER_URL, {
      method: 'POST',
      headers: { Origin: ALLOWED_ORIGIN, 'Content-Type': 'application/json' },
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(huge));
          controller.close();
        },
      }),
      // @ts-expect-error Node undici requires duplex on streaming Request bodies
      duplex: 'half',
    });
    const tooBig = await handleRequest(streamReq, makeEnv(), fetchImpl);
    expect(tooBig.status).toBe(413);

    // Oversized Content-Length header
    const clReq = new Request(WORKER_URL, {
      method: 'POST',
      headers: {
        Origin: ALLOWED_ORIGIN,
        'Content-Type': 'application/json',
        'Content-Length': '99999',
      },
      body: JSON.stringify(validBody()),
    });
    const tooBigCl = await handleRequest(clReq, makeEnv(), fetchImpl);
    expect(tooBigCl.status).toBe(413);

    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('exchanges code via github.com only and strips refresh_token and extra fields', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: TEST_ACCESS_TOKEN,
          expires_in: 28800,
          refresh_token: TEST_REFRESH_TOKEN,
          refresh_token_expires_in: 15897600,
          token_type: 'bearer',
          scope: '',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    const res = await handleRequest(
      makeExchangeRequest(validBody(), { origin: ALLOWED_ORIGIN }),
      makeEnv(),
      fetchImpl,
    );

    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe('https://github.com/login/oauth/access_token');
    expect(init?.method).toBe('POST');
    expect(init?.redirect).toBe('error');
    const upstreamHeaders = new Headers(init?.headers);
    expect(upstreamHeaders.get('accept')).toBe('application/json');
    expect(JSON.parse(String(init?.body))).toEqual({
      client_id: TEST_CLIENT_ID,
      client_secret: TEST_CLIENT_SECRET,
      code: TEST_CODE,
      redirect_uri: `${ALLOWED_ORIGIN}/lockprism/`,
      code_verifier: TEST_VERIFIER,
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('access-control-allow-origin')).toBe(ALLOWED_ORIGIN);
    expect(res.headers.get('vary')).toBe('Origin');
    expect(res.headers.get('cache-control')).toBe('no-store');

    const json = (await res.json()) as Record<string, unknown>;
    expect(json).toEqual({
      access_token: TEST_ACCESS_TOKEN,
      expires_in: 28800,
      token_type: 'bearer',
    });
    expect(Object.keys(json).sort()).toEqual(['access_token', 'expires_in', 'token_type']);
    expect(JSON.stringify(json)).not.toContain(TEST_REFRESH_TOKEN);
    expect(JSON.stringify(json)).not.toContain(TEST_CLIENT_SECRET);
  });

  it('maps GitHub errors to generic 400/502 and never leaks secrets or tokens in error bodies', async () => {
    const cases: Array<{ name: string; mock: () => Promise<Response>; expectedStatus: number }> = [
      {
        name: 'bad_verification_code',
        mock: async () =>
          new Response(
            JSON.stringify({
              error: 'bad_verification_code',
              error_description: `The code ${TEST_CODE} / ${TEST_CLIENT_SECRET} is invalid`,
            }),
            { status: 200 },
          ),
        expectedStatus: 400,
      },
      {
        name: 'incorrect_client_credentials',
        mock: async () =>
          new Response(
            JSON.stringify({
              error: 'incorrect_client_credentials',
              error_description: `Secret ${TEST_CLIENT_SECRET} rejected`,
            }),
            { status: 200 },
          ),
        expectedStatus: 502,
      },
      {
        name: 'upstream 400',
        mock: async () => new Response(`bad ${TEST_VERIFIER}`, { status: 400 }),
        expectedStatus: 400,
      },
      {
        name: 'upstream 500',
        mock: async () => new Response(`err ${TEST_CLIENT_SECRET}`, { status: 500 }),
        expectedStatus: 502,
      },
      {
        name: 'upstream invalid JSON',
        mock: async () => new Response(`<html>${TEST_ACCESS_TOKEN}</html>`, { status: 200 }),
        expectedStatus: 502,
      },
      {
        name: 'missing access_token',
        mock: async () =>
          new Response(JSON.stringify({ token_type: 'bearer', refresh_token: TEST_REFRESH_TOKEN }), {
            status: 200,
          }),
        expectedStatus: 502,
      },
      {
        name: 'network error',
        mock: async () => {
          throw new TypeError(`fetch failed for ${TEST_CLIENT_SECRET}`);
        },
        expectedStatus: 502,
      },
    ];

    for (const c of cases) {
      const fetchImpl = vi.fn<typeof fetch>().mockImplementation(c.mock);
      const res = await handleRequest(makeExchangeRequest(validBody()), makeEnv(), fetchImpl);
      expect(res.status, c.name).toBe(c.expectedStatus);
      expect(res.headers.get('cache-control')).toBe('no-store');
      const text = await res.text();
      for (const secret of [
        TEST_CLIENT_SECRET,
        TEST_CODE,
        TEST_VERIFIER,
        TEST_ACCESS_TOKEN,
        TEST_REFRESH_TOKEN,
      ]) {
        expect(text, `${c.name} leaked secret`).not.toContain(secret);
      }
      expect(text).not.toContain('incorrect_client_credentials');
    }

    // Missing worker config returns 500 without leaking anything
    const unconfigured = await handleRequest(
      makeExchangeRequest(validBody()),
      makeEnv({ GITHUB_CLIENT_SECRET: '' }),
      vi.fn<typeof fetch>(),
    );
    expect(unconfigured.status).toBe(500);
    expect(await unconfigured.text()).not.toContain('GITHUB_CLIENT_SECRET');
  });
});
