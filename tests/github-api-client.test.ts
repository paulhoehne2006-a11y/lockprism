import { describe, expect, it, vi } from 'vitest';
import {
  createTrackedFetch,
  type NetworkAuditEntry,
} from '../src/components/networkTracker';
import {
  createGitHubClient,
  GitHubApiError,
  isGitHubAppUserToken,
} from '../src/core/github';

const TEST_TOKEN = 'test-token-secret-9f8e7d6c5b+abc';

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function makeRawRepo(owner: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    full_name: `${owner}/${name}`,
    owner: { login: owner },
    name,
    private: false,
    default_branch: 'main',
    description: `${name} description`,
    pushed_at: '2026-01-15T12:00:00Z',
    html_url: `https://github.com/${owner}/${name}`,
    ...overrides,
  };
}

async function catchError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error('Expected promise to reject, but it resolved.');
}

function assertTokenAbsent(err: unknown, token: string): void {
  expect(err).toBeInstanceOf(Error);
  const error = err as Error;
  expect(error.message).not.toContain(token);
  expect(error.stack ?? '').not.toContain(token);
  expect(String(error)).not.toContain(token);
  expect(JSON.stringify(error)).not.toContain(token);
  for (const key of Object.getOwnPropertyNames(error)) {
    const val = (error as unknown as Record<string, unknown>)[key];
    if (typeof val === 'string') {
      expect(val).not.toContain(token);
    } else if (val !== undefined) {
      expect(JSON.stringify(val)).not.toContain(token);
    }
  }
}

describe('createGitHubClient', () => {
  it('sends required headers, trims token, and sets GET with redirect=error', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        login: 'octocat',
        avatar_url: 'https://avatars.githubusercontent.com/u/1',
        name: 'The Octocat',
      }),
    );

    const client = createGitHubClient({ token: `  ${TEST_TOKEN}  `, fetchImpl });
    const user = await client.getViewer();

    expect(user).toEqual({
      login: 'octocat',
      avatarUrl: 'https://avatars.githubusercontent.com/u/1',
      name: 'The Octocat',
    });

    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe('https://api.github.com/user');
    expect(init?.method).toBe('GET');
    expect(init?.redirect).toBe('error');

    const headers = new Headers(init?.headers);
    expect(headers.get('authorization')).toBe(`Bearer ${TEST_TOKEN}`);
    expect(headers.get('accept')).toBe('application/vnd.github+json');
    expect(headers.get('x-github-api-version')).toBe('2022-11-28');
  });

  it('normalizes nullable viewer fields', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({ login: 'octocat', name: null }),
    );
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    await expect(client.getViewer()).resolves.toEqual({
      login: 'octocat',
      avatarUrl: '',
      name: null,
    });
  });

  it('rejects empty, whitespace, or newline-containing tokens without calling fetch', async () => {
    for (const badToken of ['', '   ', 'tok\ninjected', 'tok\rinjected', 'tok\0injected']) {
      const fetchImpl = vi.fn<typeof fetch>();
      const client = createGitHubClient({ token: badToken, fetchImpl });
      const err = await catchError(client.getViewer());
      expect(err).toBeInstanceOf(GitHubApiError);
      const apiErr = err as GitHubApiError;
      expect(apiErr.status).toBe(0);
      expect(apiErr.kind).toBe('unauthorized');
      if (badToken.trim()) {
        assertTokenAbsent(apiErr, badToken.trim());
      }
      expect(fetchImpl).not.toHaveBeenCalled();
    }
  });

  it('paginates listViewerRepos via Link rel="next" and respects maxPages cap', async () => {
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse([makeRawRepo('octo', 'one', { private: true })], 200, {
          link: '<https://api.github.com/user/repos?per_page=100&affiliation=owner,collaborator&page=2>; rel="next", <https://api.github.com/user/repos?page=3>; rel="last"',
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse([makeRawRepo('octo', 'two', { description: null })], 200, {
          link: '<https://api.github.com/user/repos?page=1>; rel="prev", <https://api.github.com/user/repos?page=3>; rel="next"',
        }),
      )
      .mockResolvedValueOnce(jsonResponse([makeRawRepo('octo', 'three')], 200));

    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });
    const repos = await client.listViewerRepos({ maxPages: 2 });

    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(fetchImpl.mock.calls[0]![0]).toBe(
      'https://api.github.com/user/repos?per_page=100&sort=pushed&affiliation=owner,collaborator,organization_member',
    );
    expect(fetchImpl.mock.calls[1]![0]).toBe(
      'https://api.github.com/user/repos?per_page=100&affiliation=owner,collaborator&page=2',
    );
    expect(repos).toEqual([
      {
        fullName: 'octo/one',
        owner: 'octo',
        name: 'one',
        private: true,
        defaultBranch: 'main',
        description: 'one description',
        pushedAt: '2026-01-15T12:00:00Z',
        htmlUrl: 'https://github.com/octo/one',
      },
      {
        fullName: 'octo/two',
        owner: 'octo',
        name: 'two',
        private: false,
        defaultBranch: 'main',
        description: null,
        pushedAt: '2026-01-15T12:00:00Z',
        htmlUrl: 'https://github.com/octo/two',
      },
    ]);
  });

  it('clamps maxPages below 1 to 1 and stops when Link has no rel="next"', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse([makeRawRepo('octo', 'solo')], 200, {
        link: '<https://api.github.com/user/repos?page=2>; rel="next"',
      }),
    );
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    const repos = await client.listViewerRepos({ maxPages: 0 });
    expect(repos).toHaveLength(1);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    const prevOnlyFetch = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse([makeRawRepo('octo', 'last')], 200, {
        link: '<https://api.github.com/user/repos?page=1>; rel="prev", <https://api.github.com/user/repos?page=1>; rel="first"',
      }),
    );
    const prevOnlyClient = createGitHubClient({ token: TEST_TOKEN, fetchImpl: prevOnlyFetch });
    const prevOnlyRepos = await prevOnlyClient.listViewerRepos();
    expect(prevOnlyRepos).toHaveLength(1);
    expect(prevOnlyFetch).toHaveBeenCalledTimes(1);
  });

  it('rejects non-api.github.com Link rel="next" URLs without sending the token there', async () => {
    const badLinks = [
      '<https://evil.example/user/repos?page=2>; rel="next"',
      '<http://api.github.com/user/repos?page=2>; rel="next"',
      '<https://api.github.com.evil.example/user/repos?page=2>; rel="next"',
      '<https://api.github.com:8443/user/repos?page=2>; rel="next"',
    ];

    for (const link of badLinks) {
      const fetchImpl = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(jsonResponse([makeRawRepo('octo', 'one')], 200, { link }));
      const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

      const err = await catchError(client.listViewerRepos());
      expect(err).toBeInstanceOf(GitHubApiError);
      expect((err as GitHubApiError).kind).toBe('other');
      expect((err as GitHubApiError).status).toBe(0);
      expect(fetchImpl).toHaveBeenCalledTimes(1);
    }
  });

  it('rejects responses whose final response.url is not https://api.github.com', async () => {
    const spoofed = jsonResponse({ login: 'octocat' });
    Object.defineProperty(spoofed, 'url', { value: 'https://evil.example/user' });
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(spoofed);
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    const err = await catchError(client.getViewer());
    expect(err).toBeInstanceOf(GitHubApiError);
    expect((err as GitHubApiError).kind).toBe('other');
    expect((err as GitHubApiError).status).toBe(0);
  });

  it('handles searchRepos for public, mine, and empty queries', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({ items: [makeRawRepo('lockprism', 'demo')] }),
    );
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    expect(await client.searchRepos('lockprism', { scope: 'mine' })).toEqual([]);
    expect(await client.searchRepos('   ', { scope: 'public' })).toEqual([]);
    expect(await client.searchRepos('')).toEqual([]);
    expect(fetchImpl).not.toHaveBeenCalled();

    const results = await client.searchRepos('  sbom auditor  ', { scope: 'public' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0]![0]).toBe(
      'https://api.github.com/search/repositories?q=sbom%20auditor&per_page=20',
    );
    expect(results).toHaveLength(1);
    expect(results[0]!.fullName).toBe('lockprism/demo');
  });

  it('filters, sorts root-first, and caps findLockfiles at 20 hits', async () => {
    const extraNested = Array.from({ length: 25 }, (_, i) => ({
      path: `packages/pkg-${String(i).padStart(2, '0')}/package-lock.json`,
      type: 'blob',
    }));

    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        tree: [
          { path: 'node_modules/foo/package-lock.json', type: 'blob' },
          { path: 'apps/web/node_modules/bar/pnpm-lock.yaml', type: 'blob' },
          { path: 'vendor/crate/Cargo.lock', type: 'blob' },
          { path: 'target/debug/Cargo.lock', type: 'blob' },
          { path: 'package-lock.json', type: 'tree' },
          { path: 'yarn.lock', type: 'blob' },
          { path: 'package.json', type: 'blob' },
          { path: 'Cargo.lock', type: 'blob' },
          { path: 'pnpm-lock.yaml', type: 'blob' },
          { path: 'package-lock.json', type: 'blob' },
          { path: 'z-app/package-lock.json', type: 'blob' },
          { path: 'a-app/Cargo.lock', type: 'blob' },
          { path: 'a-app/package-lock.json', type: 'blob' },
          { path: 'a-app/pnpm-lock.yaml', type: 'blob' },
          ...extraNested,
        ],
      }),
    );

    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });
    const hits = await client.findLockfiles('octo/monorepo', 'feature/v2');

    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0]![0]).toBe(
      'https://api.github.com/repos/octo/monorepo/git/trees/feature/v2?recursive=1',
    );
    expect(hits).toHaveLength(20);
    expect(hits.slice(0, 7)).toEqual([
      { path: 'package-lock.json', filename: 'package-lock.json' },
      { path: 'pnpm-lock.yaml', filename: 'pnpm-lock.yaml' },
      { path: 'Cargo.lock', filename: 'Cargo.lock' },
      { path: 'a-app/package-lock.json', filename: 'package-lock.json' },
      { path: 'z-app/package-lock.json', filename: 'package-lock.json' },
      { path: 'a-app/pnpm-lock.yaml', filename: 'pnpm-lock.yaml' },
      { path: 'a-app/Cargo.lock', filename: 'Cargo.lock' },
    ]);
    expect(hits[7]).toEqual({
      path: 'packages/pkg-00/package-lock.json',
      filename: 'package-lock.json',
    });
    expect(hits.some((h) => h.path.includes('node_modules'))).toBe(false);
    expect(hits.some((h) => h.path.includes('vendor'))).toBe(false);
    expect(hits.some((h) => h.path.includes('target'))).toBe(false);
  });

  it('fetches raw lockfile content with raw Accept header and parses ETag sha', async () => {
    const rawBody = '{"name":"demo","lockfileVersion":3}';
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(rawBody, {
          status: 200,
          headers: { etag: 'W/"deadbeef1234"' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(rawBody, {
          status: 200,
          headers: { etag: '"cafebabe5678"' },
        }),
      )
      .mockResolvedValueOnce(new Response(rawBody, { status: 200 }));

    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    const first = await client.fetchLockfile(
      'octo/repo',
      'apps/my app/package-lock.json',
      'feature/a+b',
    );
    expect(first).toEqual({
      content: rawBody,
      filename: 'package-lock.json',
      sha: 'deadbeef1234',
    });

    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe(
      'https://api.github.com/repos/octo/repo/contents/apps/my%20app/package-lock.json?ref=feature%2Fa%2Bb',
    );
    const headers = new Headers(init?.headers);
    expect(headers.get('accept')).toBe('application/vnd.github.raw+json');
    expect(headers.get('authorization')).toBe(`Bearer ${TEST_TOKEN}`);
    expect(headers.get('x-github-api-version')).toBe('2022-11-28');

    const second = await client.fetchLockfile('octo/repo', 'package-lock.json', 'main');
    expect(second.sha).toBe('cafebabe5678');

    const third = await client.fetchLockfile('octo/repo', 'package-lock.json', 'main');
    expect(third.sha).toBe('');
  });

  it('maps HTTP statuses, rate-limit headers, and network failures accurately', async () => {
    const resetEpoch = 1700000000;
    const resetIso = new Date(resetEpoch * 1000).toISOString();

    const cases: Array<{
      name: string;
      response: Response;
      expectedKind: GitHubApiError['kind'];
      expectedStatus: number;
      expectedReset?: string;
    }> = [
      {
        name: '401 unauthorized',
        response: jsonResponse({ message: 'Bad credentials' }, 401),
        expectedKind: 'unauthorized',
        expectedStatus: 401,
      },
      {
        name: '403 forbidden',
        response: jsonResponse(
          { message: 'Resource not accessible by token' },
          403,
          { 'x-ratelimit-remaining': '42' },
        ),
        expectedKind: 'forbidden',
        expectedStatus: 403,
      },
      {
        name: '403 primary rate limit',
        response: jsonResponse(
          { message: 'API rate limit exceeded' },
          403,
          {
            'x-ratelimit-remaining': '0',
            'x-ratelimit-reset': String(resetEpoch),
          },
        ),
        expectedKind: 'rate_limited',
        expectedStatus: 403,
        expectedReset: resetIso,
      },
      {
        name: '403 secondary rate limit via message',
        response: jsonResponse(
          { message: 'You have exceeded a secondary rate limit.' },
          403,
          { 'x-ratelimit-remaining': '100' },
        ),
        expectedKind: 'rate_limited',
        expectedStatus: 403,
      },
      {
        name: '404 not found',
        response: jsonResponse({ message: 'Not Found' }, 404),
        expectedKind: 'not_found',
        expectedStatus: 404,
      },
      {
        name: '429 rate limited',
        response: jsonResponse(
          { message: 'Too Many Requests' },
          429,
          { 'x-ratelimit-reset': String(resetEpoch) },
        ),
        expectedKind: 'rate_limited',
        expectedStatus: 429,
        expectedReset: resetIso,
      },
      {
        name: '500 other',
        response: jsonResponse({ message: 'Internal error' }, 500),
        expectedKind: 'other',
        expectedStatus: 500,
      },
    ];

    for (const tc of cases) {
      const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(tc.response);
      const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });
      const err = await catchError(client.getViewer());
      expect(err, tc.name).toBeInstanceOf(GitHubApiError);
      const apiErr = err as GitHubApiError;
      expect(apiErr.kind, tc.name).toBe(tc.expectedKind);
      expect(apiErr.status, tc.name).toBe(tc.expectedStatus);
      expect(apiErr.rateLimitResetAt, tc.name).toBe(tc.expectedReset);
    }

    const netFetch = vi.fn<typeof fetch>().mockRejectedValue(new TypeError('Failed to fetch'));
    const netClient = createGitHubClient({ token: TEST_TOKEN, fetchImpl: netFetch });
    const netErr = await catchError(netClient.getViewer());
    expect(netErr).toBeInstanceOf(GitHubApiError);
    expect((netErr as GitHubApiError).kind).toBe('network');
    expect((netErr as GitHubApiError).status).toBe(0);
  });

  it('scrubs the token from thrown errors, stacks, response bodies, and abort errors', async () => {
    const encodedToken = encodeURIComponent(TEST_TOKEN);

    const scenarios: Array<() => Promise<Response>> = [
      async () => {
        const boom = new Error(`Connection failed with Bearer ${TEST_TOKEN} and ${encodedToken}`);
        boom.stack = `Error: ${TEST_TOKEN}\n    at fake (${encodedToken}:1:1)`;
        throw boom;
      },
      async () =>
        jsonResponse({ message: `Rejected credential ${TEST_TOKEN} (${encodedToken})` }, 401),
      async () =>
        new Response(`Plain text echo ${TEST_TOKEN}`, {
          status: 502,
          statusText: `Bad Gateway ${TEST_TOKEN}`,
        }),
      async () => {
        const abortErr = new Error(`Aborted carrying ${TEST_TOKEN}`);
        abortErr.name = 'AbortError';
        throw abortErr;
      },
    ];

    for (const impl of scenarios) {
      const fetchImpl = vi.fn<typeof fetch>().mockImplementation(impl);
      const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

      for (const key of Object.getOwnPropertyNames(client)) {
        const val = (client as unknown as Record<string, unknown>)[key];
        expect(String(val)).not.toContain(TEST_TOKEN);
      }

      const err = await catchError(client.getViewer());
      assertTokenAbsent(err, TEST_TOKEN);
      assertTokenAbsent(err, encodedToken);
    }

    const controller = new AbortController();
    controller.abort();
    const fetchImpl = vi.fn<typeof fetch>();
    const abortedClient = createGitHubClient({
      token: TEST_TOKEN,
      fetchImpl,
      signal: controller.signal,
    });
    const abortErr = await catchError(abortedClient.getViewer());
    expect(abortErr).toBeInstanceOf(Error);
    expect((abortErr as Error).name).toBe('AbortError');
    assertTokenAbsent(abortErr, TEST_TOKEN);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('validates owner/repo, ref, and path inputs without calling fetch', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl });

    const invalidFullNames = [
      '',
      'noslash',
      'a/b/c',
      '/repo',
      'owner/',
      '../repo',
      'owner/..',
      './repo',
      'owner/.',
      'bad owner/repo',
      'owner/repo$name',
      'owner\\repo',
    ];
    for (const fullName of invalidFullNames) {
      const err = await catchError(client.findLockfiles(fullName, 'main'));
      expect(err, `fullName=${fullName}`).toBeInstanceOf(GitHubApiError);
      expect((err as GitHubApiError).status).toBe(0);
      expect((err as GitHubApiError).kind).toBe('other');
    }

    const invalidRefs = ['', '   ', '../main', 'a/../b', './main', 'a//b', '/main', 'main/', 'a\\b', 'main\nx', 'main\0'];
    for (const ref of invalidRefs) {
      const err = await catchError(client.findLockfiles('octo/repo', ref));
      expect(err, `ref=${ref}`).toBeInstanceOf(GitHubApiError);
      expect((err as GitHubApiError).status).toBe(0);
      expect((err as GitHubApiError).kind).toBe('other');
    }

    const invalidPaths = [
      '',
      '../package-lock.json',
      'apps/../package-lock.json',
      './package-lock.json',
      '/package-lock.json',
      'apps//package-lock.json',
      'apps/',
      'apps\\package-lock.json',
      'package-lock.json\n',
      'package-lock.json\0',
    ];
    for (const filePath of invalidPaths) {
      const err = await catchError(client.fetchLockfile('octo/repo', filePath, 'main'));
      expect(err, `path=${filePath}`).toBeInstanceOf(GitHubApiError);
      expect((err as GitHubApiError).status).toBe(0);
      expect((err as GitHubApiError).kind).toBe('other');
    }

    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe('createTrackedFetch with api.github.com', () => {
  it('classifies https://api.github.com/user as github-api without leaking Authorization', async () => {
    const entries: NetworkAuditEntry[] = [];
    const baseFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse({ login: 'octocat', avatar_url: '', name: null }));
    const trackedFetch = createTrackedFetch((entry) => entries.push(entry), baseFetch);
    const client = createGitHubClient({ token: TEST_TOKEN, fetchImpl: trackedFetch });

    await client.getViewer();

    expect(entries).toHaveLength(1);
    const entry = entries[0]!;
    expect(entry).toMatchObject({
      method: 'GET',
      host: 'api.github.com',
      pathname: '/user',
      purpose: 'github-api',
      status: 200,
      payloadBytesSent: 0,
      note: 'GitHub API (token, read-only)',
    });
    const serialized = JSON.stringify(entry);
    expect(serialized).not.toContain(TEST_TOKEN);
    expect(serialized).not.toContain('Bearer');
    expect(serialized.toLowerCase()).not.toContain('authorization');
  });
});

describe('GitHub App user-to-server tokens (ghu_)', () => {
  const APP_TOKEN = 'ghu_test_app_token_secret_1234567890';

  it('identifies ghu_ prefixed tokens with isGitHubAppUserToken', () => {
    expect(isGitHubAppUserToken(APP_TOKEN)).toBe(true);
    expect(isGitHubAppUserToken(`  ${APP_TOKEN}  `)).toBe(true);
    expect(isGitHubAppUserToken('github_pat_abc')).toBe(false);
    expect(isGitHubAppUserToken('ghp_abc')).toBe(false);
    expect(isGitHubAppUserToken('')).toBe(false);
  });

  it('lists repos via paginated /user/installations and /repositories, deduplicates, and sorts by pushedAt desc', async () => {
    const fetchImpl = vi
      .fn<typeof fetch>()
      // Installations page 1
      .mockResolvedValueOnce(
        jsonResponse(
          { installations: [{ id: 10 }, { id: 'bad' }, { id: -1 }, { id: 10 }] },
          200,
          { link: '<https://api.github.com/user/installations?per_page=100&page=2>; rel="next"' },
        ),
      )
      // Installations page 2
      .mockResolvedValueOnce(jsonResponse({ installations: [{ id: 20 }] }))
      // Installation 10 repos page 1
      .mockResolvedValueOnce(
        jsonResponse(
          {
            repositories: [
              makeRawRepo('acme', 'older', { pushed_at: '2026-01-01T00:00:00Z' }),
              makeRawRepo('Acme', 'shared', { pushed_at: '2026-03-01T00:00:00Z', private: true }),
            ],
          },
          200,
          {
            link: '<https://api.github.com/user/installations/10/repositories?per_page=100&page=2>; rel="next"',
          },
        ),
      )
      // Installation 10 repos page 2
      .mockResolvedValueOnce(
        jsonResponse({
          repositories: [makeRawRepo('acme', 'newest', { pushed_at: '2026-05-10T12:00:00Z' })],
        }),
      )
      // Installation 20 repos (includes duplicate with different case)
      .mockResolvedValueOnce(
        jsonResponse({
          repositories: [
            makeRawRepo('acme', 'shared', { pushed_at: '2026-03-01T00:00:00Z' }),
            makeRawRepo('other', 'mid', { pushed_at: '2026-02-15T08:00:00Z' }),
          ],
        }),
      );

    const client = createGitHubClient({ token: APP_TOKEN, fetchImpl });
    const repos = await client.listViewerRepos();

    const calledUrls = fetchImpl.mock.calls.map((call) => String(call[0]));
    expect(calledUrls).toEqual([
      'https://api.github.com/user/installations?per_page=100',
      'https://api.github.com/user/installations?per_page=100&page=2',
      'https://api.github.com/user/installations/10/repositories?per_page=100',
      'https://api.github.com/user/installations/10/repositories?per_page=100&page=2',
      'https://api.github.com/user/installations/20/repositories?per_page=100',
    ]);
    expect(calledUrls.some((url) => url.includes('/user/repos'))).toBe(false);

    expect(repos.map((r) => r.fullName)).toEqual([
      'acme/newest',
      'Acme/shared',
      'other/mid',
      'acme/older',
    ]);
  });

  it('returns an empty list when the user has zero installations or empty installation repos', async () => {
    const noInstFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({ installations: [] }),
    );
    const noInstClient = createGitHubClient({ token: APP_TOKEN, fetchImpl: noInstFetch });
    await expect(noInstClient.listViewerRepos()).resolves.toEqual([]);
    expect(noInstFetch).toHaveBeenCalledTimes(1);

    const emptyRepoFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ installations: [{ id: 42 }] }))
      .mockResolvedValueOnce(jsonResponse({ repositories: [] }));
    const emptyRepoClient = createGitHubClient({ token: APP_TOKEN, fetchImpl: emptyRepoFetch });
    await expect(emptyRepoClient.listViewerRepos()).resolves.toEqual([]);
    expect(emptyRepoFetch).toHaveBeenCalledTimes(2);
  });
});
