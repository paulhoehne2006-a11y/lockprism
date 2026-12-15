import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  buildAuthorizeUrl,
  buildGitHubAppInstallUrl,
  computeCodeChallenge,
  exchangeCode,
  generateCodeVerifier,
  generatePkcePair,
  generateState,
  GitHubOAuthError,
  parseGitHubAppConfig,
  PKCE_VERIFIER_LENGTH,
  resolveExchangeEndpoint,
  validateState,
  type CryptoLike,
} from '../src/core/github';
import {
  createTrackedFetch,
  type NetworkAuditEntry,
} from '../src/components/networkTracker';
import {
  injectAuthWorkerCspOrigin,
  validateAuthWorkerOrigin,
} from '../vite.config';

const nodeWebCrypto = webcrypto as unknown as CryptoLike;
const WORKER_ORIGIN = 'https://lockprism-auth.example.workers.dev';
const REDIRECT_URI = 'https://paulhoehne2006-a11y.github.io/lockprism/';
const VALID_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const VALID_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

async function catchError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error('Expected promise to reject, but it resolved.');
}

function assertNoSecrets(err: unknown, secrets: readonly string[]): void {
  expect(err).toBeInstanceOf(Error);
  const error = err as Error;
  for (const secret of secrets) {
    expect(error.message).not.toContain(secret);
    expect(error.stack ?? '').not.toContain(secret);
    expect(String(error)).not.toContain(secret);
    expect(JSON.stringify(error)).not.toContain(secret);
  }
}

describe('GitHub OAuth PKCE & state helpers', () => {
  it('generates a 64-character RFC 7636 verifier and valid S256 challenge', async () => {
    const verifier = generateCodeVerifier(nodeWebCrypto);
    expect(verifier).toHaveLength(PKCE_VERIFIER_LENGTH);
    expect(verifier).toMatch(/^[A-Za-z0-9._~-]{64}$/);

    const custom = generateCodeVerifier(nodeWebCrypto, 80);
    expect(custom).toHaveLength(80);
    expect(custom).toMatch(/^[A-Za-z0-9._~-]{80}$/);

    const pair = await generatePkcePair(nodeWebCrypto);
    expect(pair.codeVerifier).toHaveLength(64);
    expect(pair.codeChallengeMethod).toBe('S256');
    expect(pair.codeChallenge).toBe(
      await computeCodeChallenge(pair.codeVerifier, nodeWebCrypto),
    );
  });

  it('matches the RFC 7636 Appendix B S256 test vector', async () => {
    await expect(computeCodeChallenge(VALID_VERIFIER, nodeWebCrypto)).resolves.toBe(
      VALID_CHALLENGE,
    );
  });

  it('rejects out-of-range verifier lengths and invalid verifiers', async () => {
    expect(() => generateCodeVerifier(nodeWebCrypto, 42)).toThrow(GitHubOAuthError);
    expect(() => generateCodeVerifier(nodeWebCrypto, 129)).toThrow(GitHubOAuthError);
    await expect(computeCodeChallenge('too-short', nodeWebCrypto)).rejects.toBeInstanceOf(
      GitHubOAuthError,
    );
  });

  it('generates and validates OAuth state in constant time', () => {
    const state = generateState(nodeWebCrypto);
    expect(state).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(validateState(state, state)).toBe(true);
    expect(validateState(state, `${state.slice(0, -1)}x`)).toBe(false);
    expect(validateState(state, `${state}a`)).toBe(false);
    expect(validateState(state, '')).toBe(false);
    expect(validateState('', '')).toBe(false);
    expect(validateState(state, null)).toBe(false);
    expect(validateState(undefined, state)).toBe(false);
    expect(validateState('short', 'short')).toBe(false);
  });
});

describe('buildAuthorizeUrl & config parsing', () => {
  it('builds the GitHub authorize URL with PKCE S256 parameters', () => {
    const state = 'state_token_1234567890abcdef';
    const raw = buildAuthorizeUrl({
      clientId: 'Iv23liExampleClient',
      redirectUri: REDIRECT_URI,
      state,
      codeChallenge: VALID_CHALLENGE,
    });
    const parsed = new URL(raw);
    expect(parsed.origin + parsed.pathname).toBe('https://github.com/login/oauth/authorize');
    expect(parsed.searchParams.get('client_id')).toBe('Iv23liExampleClient');
    expect(parsed.searchParams.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(parsed.searchParams.get('state')).toBe(state);
    expect(parsed.searchParams.get('code_challenge')).toBe(VALID_CHALLENGE);
    expect(parsed.searchParams.get('code_challenge_method')).toBe('S256');
  });

  it('rejects unsafe redirect_uri values', () => {
    for (const bad of [
      'http://example.com/callback',
      'https://example.com/callback?foo=1',
      'https://example.com/callback#frag',
      'https://user:pass@example.com/callback',
      'javascript:alert(1)',
    ]) {
      expect(() =>
        buildAuthorizeUrl({
          clientId: 'Iv23liExampleClient',
          redirectUri: bad,
          state: 'state_token_1234567890abcdef',
          codeChallenge: VALID_CHALLENGE,
        }),
      ).toThrow(GitHubOAuthError);
    }
  });

  it('parses valid GitHub App config and returns null when incomplete or invalid', () => {
    expect(
      parseGitHubAppConfig({
        clientId: 'Iv23liTest',
        slug: 'lockprism-app',
        workerUrl: `${WORKER_ORIGIN}/`,
      }),
    ).toEqual({
      clientId: 'Iv23liTest',
      slug: 'lockprism-app',
      workerUrl: `${WORKER_ORIGIN}/exchange`,
      workerOrigin: WORKER_ORIGIN,
      workerHost: 'lockprism-auth.example.workers.dev',
    });

    expect(resolveExchangeEndpoint(`${WORKER_ORIGIN}/exchange`).endpoint).toBe(
      `${WORKER_ORIGIN}/exchange`,
    );
    expect(buildGitHubAppInstallUrl('lockprism-app')).toBe(
      'https://github.com/apps/lockprism-app/installations/new',
    );
    expect(buildGitHubAppInstallUrl('../evil')).toBeNull();

    expect(parseGitHubAppConfig({})).toBeNull();
    expect(parseGitHubAppConfig({ clientId: 'Iv23', slug: 'app' })).toBeNull();
    expect(parseGitHubAppConfig({ clientId: 'Iv23', workerUrl: WORKER_ORIGIN })).toBeNull();
    expect(parseGitHubAppConfig({ slug: 'app', workerUrl: WORKER_ORIGIN })).toBeNull();
    expect(
      parseGitHubAppConfig({
        clientId: 'Iv23',
        slug: 'bad slug',
        workerUrl: WORKER_ORIGIN,
      }),
    ).toBeNull();
    expect(
      parseGitHubAppConfig({
        clientId: 'Iv23',
        slug: 'app',
        workerUrl: 'http://insecure.example.com',
      }),
    ).toBeNull();
  });
});

describe('exchangeCode', () => {
  const SECRET_CODE = 'oauth_code_super_secret_777';
  const SECRET_TOKEN = 'ghu_returned_access_token_999';

  it('POSTs JSON to /exchange and parses access_token, expires_in, token_type', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: SECRET_TOKEN,
          expires_in: 28800,
          token_type: 'bearer',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    const res = await exchangeCode(
      `${WORKER_ORIGIN}/`,
      {
        code: SECRET_CODE,
        codeVerifier: VALID_VERIFIER,
        redirectUri: REDIRECT_URI,
      },
      fetchImpl,
    );

    expect(res).toEqual({
      accessToken: SECRET_TOKEN,
      expiresIn: 28800,
      tokenType: 'bearer',
    });

    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe(`${WORKER_ORIGIN}/exchange`);
    expect(init?.method).toBe('POST');
    expect(init?.redirect).toBe('error');
    expect(JSON.parse(String(init?.body))).toEqual({
      code: SECRET_CODE,
      code_verifier: VALID_VERIFIER,
      redirect_uri: REDIRECT_URI,
    });
  });

  it('maps exchange failures, network errors, and invalid responses without leaking secrets', async () => {
    const httpErrFetch = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          error: `failed for ${SECRET_CODE} ${VALID_VERIFIER} ${SECRET_TOKEN}`,
        }),
        { status: 400 },
      ),
    );
    const httpErr = await catchError(
      exchangeCode(
        `${WORKER_ORIGIN}/exchange`,
        { code: SECRET_CODE, codeVerifier: VALID_VERIFIER, redirectUri: REDIRECT_URI },
        httpErrFetch,
      ),
    );
    expect(httpErr).toBeInstanceOf(GitHubOAuthError);
    expect((httpErr as GitHubOAuthError).kind).toBe('exchange_failed');
    expect((httpErr as GitHubOAuthError).status).toBe(400);
    assertNoSecrets(httpErr, [SECRET_CODE, VALID_VERIFIER, SECRET_TOKEN]);

    const netFetch = vi
      .fn<typeof fetch>()
      .mockRejectedValue(new TypeError(`network failed ${SECRET_CODE} ${VALID_VERIFIER}`));
    const netErr = await catchError(
      exchangeCode(
        WORKER_ORIGIN,
        { code: SECRET_CODE, codeVerifier: VALID_VERIFIER, redirectUri: REDIRECT_URI },
        netFetch,
      ),
    );
    expect(netErr).toBeInstanceOf(GitHubOAuthError);
    expect((netErr as GitHubOAuthError).kind).toBe('network');
    assertNoSecrets(netErr, [SECRET_CODE, VALID_VERIFIER]);

    const badJsonFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response('not-json', { status: 200 }));
    const badJsonErr = await catchError(
      exchangeCode(
        WORKER_ORIGIN,
        { code: SECRET_CODE, codeVerifier: VALID_VERIFIER, redirectUri: REDIRECT_URI },
        badJsonFetch,
      ),
    );
    expect(badJsonErr).toBeInstanceOf(GitHubOAuthError);
    expect((badJsonErr as GitHubOAuthError).kind).toBe('invalid_response');
    assertNoSecrets(badJsonErr, [SECRET_CODE, VALID_VERIFIER]);
  });
});

describe('createTrackedFetch with authWorkerOrigin', () => {
  it('classifies auth worker requests as github-auth without storing request body secrets or matching other ports', async () => {
    const entries: NetworkAuditEntry[] = [];
    const baseFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response('{"access_token":"ghu_abc"}', { status: 200 }));
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch, {
      authWorkerOrigin: 'http://localhost:8787',
    });

    await trackedFetch('http://localhost:8787/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: 'secret_code_xyz',
        code_verifier: VALID_VERIFIER,
      }),
    });
    await trackedFetch('http://localhost:5173/exchange', { method: 'POST' });

    expect(entries).toHaveLength(2);
    expect(entries[0]).toMatchObject({
      method: 'POST',
      url: 'http://localhost:8787/exchange',
      host: 'localhost',
      pathname: '/exchange',
      purpose: 'github-auth',
      status: 200,
      note: 'GitHub login code exchange',
    });
    const serialized = JSON.stringify(entries[0]);
    expect(serialized).not.toContain('secret_code_xyz');
    expect(serialized).not.toContain(VALID_VERIFIER);

    expect(entries[1]!.purpose).toBe('other');
  });
});

describe('CSP auth worker origin injection', () => {
  it('strips placeholder when unset and injects valid bare origins cleanly', () => {
    const indexHtml = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
    expect(validateAuthWorkerOrigin(undefined)).toBe('');
    expect(validateAuthWorkerOrigin('   ')).toBe('');
    expect(validateAuthWorkerOrigin(WORKER_ORIGIN)).toBe(WORKER_ORIGIN);
    expect(validateAuthWorkerOrigin('http://localhost:8787')).toBe('http://localhost:8787');

    const withoutOrigin = injectAuthWorkerCspOrigin(indexHtml, '');
    expect(withoutOrigin).not.toContain('%VITE_AUTH_WORKER_ORIGIN%');
    expect(withoutOrigin).not.toMatch(/https:\/\/api\.github\.com\s+;/);

    const withOrigin = injectAuthWorkerCspOrigin(indexHtml, WORKER_ORIGIN);
    expect(withOrigin).not.toContain('%VITE_AUTH_WORKER_ORIGIN%');
    expect(withOrigin).toContain(`https://api.github.com ${WORKER_ORIGIN}`);
  });

  it('rejects origins containing paths, whitespace, quotes, semicolons, or trailing slashes', () => {
    for (const bad of [
      `${WORKER_ORIGIN}/`,
      `${WORKER_ORIGIN}/exchange`,
      `${WORKER_ORIGIN}?a=1`,
      `${WORKER_ORIGIN}; script-src 'unsafe-inline'`,
      `${WORKER_ORIGIN} https://evil.example`,
      `${WORKER_ORIGIN}'`,
      `${WORKER_ORIGIN}"`,
      `${WORKER_ORIGIN}\\`,
      'http://lockprism-auth.example.workers.dev',
      'https://user@lockprism-auth.example.workers.dev',
    ]) {
      expect(() => validateAuthWorkerOrigin(bad), bad).toThrow();
    }
  });
});
