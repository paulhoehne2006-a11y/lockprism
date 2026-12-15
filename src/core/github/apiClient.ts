export interface GitHubUser {
  login: string;
  avatarUrl: string;
  name: string | null;
}

export interface GitHubRepoSummary {
  fullName: string;
  owner: string;
  name: string;
  private: boolean;
  defaultBranch: string;
  description: string | null;
  pushedAt: string;
  htmlUrl: string;
}

export interface GitHubLockfileHit {
  path: string;
  filename: 'package-lock.json' | 'pnpm-lock.yaml' | 'Cargo.lock';
}

export interface GitHubClientOptions {
  token: string;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export type GitHubApiErrorKind =
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'rate_limited'
  | 'network'
  | 'other';

export class GitHubApiError extends Error {
  status: number;
  kind: GitHubApiErrorKind;
  rateLimitResetAt?: string;

  constructor(
    message: string,
    status: number,
    kind: GitHubApiErrorKind,
    rateLimitResetAt?: string,
  ) {
    super(message);
    this.name = 'GitHubApiError';
    this.status = status;
    this.kind = kind;
    if (rateLimitResetAt !== undefined) {
      this.rateLimitResetAt = rateLimitResetAt;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface GitHubClient {
  getViewer(): Promise<GitHubUser>;
  listViewerRepos(opts?: { maxPages?: number }): Promise<GitHubRepoSummary[]>;
  searchRepos(query: string, opts?: { scope?: 'mine' | 'public' }): Promise<GitHubRepoSummary[]>;
  findLockfiles(fullName: string, ref: string): Promise<GitHubLockfileHit[]>;
  fetchLockfile(
    fullName: string,
    path: string,
    ref: string,
  ): Promise<{ content: string; filename: string; sha: string }>;
}

const GITHUB_API_ORIGIN = 'https://api.github.com';
const GITHUB_API_HOST = 'api.github.com';
const GITHUB_API_VERSION = '2022-11-28';
const ACCEPT_JSON = 'application/vnd.github+json';
const ACCEPT_RAW = 'application/vnd.github.raw+json';
const DEFAULT_MAX_PAGES = 5;
const REPOS_PER_PAGE = 100;
const SEARCH_PER_PAGE = 20;
const MAX_LOCKFILE_HITS = 20;
const MAX_ERROR_BODY_CHARS = 500;
const REDACTED = '[REDACTED]';

const VALID_REPO_SEGMENT = /^[A-Za-z0-9_.-]+$/;
const CONTROL_CHARS = /[\0\r\n]/;

const IGNORED_PATH_SEGMENTS = new Set(['node_modules', 'vendor', 'target']);

const LOCKFILE_PRIORITY: Record<GitHubLockfileHit['filename'], number> = {
  'package-lock.json': 0,
  'pnpm-lock.yaml': 1,
  'Cargo.lock': 2,
};

interface RawGitHubUser {
  login?: unknown;
  avatar_url?: unknown;
  name?: unknown;
}

interface RawGitHubRepo {
  full_name?: unknown;
  owner?: { login?: unknown } | null;
  name?: unknown;
  private?: unknown;
  default_branch?: unknown;
  description?: unknown;
  pushed_at?: unknown;
  html_url?: unknown;
}

interface RawGitHubTreeEntry {
  path?: unknown;
  type?: unknown;
}

function redactToken(text: string, token: string): string {
  if (!token || !text) return text;
  return text.split(token).join(REDACTED);
}

function buildSecretList(rawToken: string, trimmedToken: string): string[] {
  if (!trimmedToken) return [];
  const candidates = new Set<string>([trimmedToken]);
  if (rawToken !== trimmedToken) {
    candidates.add(rawToken);
  }
  const encoded = encodeURIComponent(trimmedToken);
  if (encoded !== trimmedToken) {
    candidates.add(encoded);
  }
  return Array.from(candidates).sort((a, b) => b.length - a.length);
}

function redactAll(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    result = redactToken(result, secret);
  }
  return result;
}

function makeApiError(
  message: string,
  status: number,
  kind: GitHubApiErrorKind,
  secrets: readonly string[],
  rateLimitResetAt?: string,
): GitHubApiError {
  const err = new GitHubApiError(
    redactAll(message, secrets),
    status,
    kind,
    rateLimitResetAt,
  );
  if (typeof err.stack === 'string') {
    err.stack = redactAll(err.stack, secrets);
  }
  return err;
}

function makeAbortError(secrets: readonly string[]): Error {
  const err = new Error('GitHub API request was aborted.');
  err.name = 'AbortError';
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

function isAllowedGitHubApiUrl(parsed: URL): boolean {
  return (
    parsed.protocol === 'https:' &&
    parsed.hostname.toLowerCase() === GITHUB_API_HOST &&
    parsed.port === '' &&
    parsed.username === '' &&
    parsed.password === ''
  );
}

function assertGitHubApiUrl(rawUrl: string, secrets: readonly string[]): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw makeApiError('Invalid GitHub API request URL.', 0, 'other', secrets);
  }
  if (!isAllowedGitHubApiUrl(parsed)) {
    throw makeApiError(
      'Refused to send GitHub API request to a disallowed origin.',
      0,
      'other',
      secrets,
    );
  }
  return parsed.toString();
}

function validateFullName(
  fullName: string,
  secrets: readonly string[],
): { owner: string; repo: string } {
  if (typeof fullName !== 'string') {
    throw makeApiError('Invalid GitHub repository name: expected "owner/repo".', 0, 'other', secrets);
  }
  const parts = fullName.split('/');
  if (parts.length !== 2) {
    throw makeApiError('Invalid GitHub repository name: expected "owner/repo".', 0, 'other', secrets);
  }
  const owner = parts[0]!;
  const repo = parts[1]!;
  if (
    !VALID_REPO_SEGMENT.test(owner) ||
    owner === '.' ||
    owner === '..' ||
    !VALID_REPO_SEGMENT.test(repo) ||
    repo === '.' ||
    repo === '..'
  ) {
    throw makeApiError('Invalid GitHub repository owner or name.', 0, 'other', secrets);
  }
  return { owner, repo };
}

function validateRef(ref: string, secrets: readonly string[]): string[] {
  if (
    typeof ref !== 'string' ||
    ref.trim().length === 0 ||
    CONTROL_CHARS.test(ref) ||
    ref.includes('\\')
  ) {
    throw makeApiError('Invalid Git reference.', 0, 'other', secrets);
  }
  const segments = ref.split('/');
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw makeApiError('Invalid Git reference.', 0, 'other', secrets);
    }
  }
  return segments;
}

function validatePath(filePath: string, secrets: readonly string[]): string[] {
  if (
    typeof filePath !== 'string' ||
    filePath.length === 0 ||
    CONTROL_CHARS.test(filePath) ||
    filePath.includes('\\')
  ) {
    throw makeApiError('Invalid repository file path.', 0, 'other', secrets);
  }
  const segments = filePath.split('/');
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw makeApiError('Invalid repository file path.', 0, 'other', secrets);
    }
  }
  return segments;
}

function parseRateLimitReset(headers: Headers): string | undefined {
  const raw = headers.get('x-ratelimit-reset');
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const epochSeconds = Number(trimmed);
  if (!Number.isSafeInteger(epochSeconds)) return undefined;
  const date = new Date(epochSeconds * 1000);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function parseNextLinkUrl(linkHeader: string | null): string | null {
  if (!linkHeader) return null;
  const pattern = /<([^>]+)>([^<]*)/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(linkHeader)) !== null) {
    const candidateUrl = match[1]!.trim();
    const params = match[2] ?? '';
    const relMatch = /;\s*rel\s*=\s*(?:"([^"]*)"|([^;\s,]+))/i.exec(params);
    if (!relMatch) continue;
    const relValue = (relMatch[1] ?? relMatch[2] ?? '').trim().toLowerCase();
    const relTokens = relValue.split(/\s+/).filter(Boolean);
    if (relTokens.includes('next')) {
      return candidateUrl;
    }
  }
  return null;
}

function extractShaFromEtag(etag: string | null): string {
  if (!etag) return '';
  let value = etag.trim();
  if (value.startsWith('W/') || value.startsWith('w/')) {
    value = value.slice(2).trim();
  }
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    value = value.slice(1, -1);
  }
  return value.trim();
}

function toSupportedLockfile(basename: string): GitHubLockfileHit['filename'] | null {
  switch (basename) {
    case 'package-lock.json':
    case 'pnpm-lock.yaml':
    case 'Cargo.lock':
      return basename;
    default:
      return null;
  }
}

function mapRepoSummary(raw: unknown): GitHubRepoSummary | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const item = raw as RawGitHubRepo;
  const owner = typeof item.owner?.login === 'string' ? item.owner.login : '';
  const name = typeof item.name === 'string' ? item.name : '';
  const fullName =
    typeof item.full_name === 'string' && item.full_name.length > 0
      ? item.full_name
      : owner && name
        ? `${owner}/${name}`
        : '';
  if (!fullName) return null;
  const [fallbackOwner = '', fallbackName = ''] = fullName.split('/');
  return {
    fullName,
    owner: owner || fallbackOwner,
    name: name || fallbackName,
    private: Boolean(item.private),
    defaultBranch: typeof item.default_branch === 'string' ? item.default_branch : '',
    description: typeof item.description === 'string' ? item.description : null,
    pushedAt: typeof item.pushed_at === 'string' ? item.pushed_at : '',
    htmlUrl: typeof item.html_url === 'string' ? item.html_url : '',
  };
}

function classifyHttpError(
  status: number,
  headers: Headers,
  message: string,
): GitHubApiErrorKind {
  if (status === 401) return 'unauthorized';
  if (status === 429) return 'rate_limited';
  if (status === 403) {
    const remaining = headers.get('x-ratelimit-remaining')?.trim();
    if (remaining === '0' || /rate\s*limit/i.test(message)) {
      return 'rate_limited';
    }
    return 'forbidden';
  }
  if (status === 404) return 'not_found';
  return 'other';
}

async function readErrorBodyMessage(
  response: Response,
  signal: AbortSignal | undefined,
  secrets: readonly string[],
): Promise<string> {
  let rawText = '';
  try {
    rawText = await response.text();
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw makeAbortError(secrets);
    }
    return '';
  }

  let extracted = rawText.trim();
  if (extracted) {
    try {
      const parsed = JSON.parse(extracted) as { message?: unknown };
      if (typeof parsed === 'object' && parsed !== null && typeof parsed.message === 'string') {
        extracted = parsed.message.trim();
      }
    } catch {
      // Keep plain-text error body
    }
  }

  const scrubbed = redactAll(extracted, secrets);
  if (scrubbed.length > MAX_ERROR_BODY_CHARS) {
    return `${scrubbed.slice(0, MAX_ERROR_BODY_CHARS)}...`;
  }
  return scrubbed;
}

async function readJsonBody(
  response: Response,
  signal: AbortSignal | undefined,
  secrets: readonly string[],
): Promise<unknown> {
  try {
    return await response.json();
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw makeAbortError(secrets);
    }
    if (err instanceof SyntaxError) {
      throw makeApiError('GitHub API returned invalid JSON.', response.status, 'other', secrets);
    }
    const detail = err instanceof Error ? err.message : String(err);
    const msg = detail
      ? `Failed to read GitHub API response: ${detail}`
      : 'Failed to read GitHub API response.';
    throw makeApiError(msg, 0, 'network', secrets);
  }
}

async function readTextBody(
  response: Response,
  signal: AbortSignal | undefined,
  secrets: readonly string[],
): Promise<string> {
  try {
    return await response.text();
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      throw makeAbortError(secrets);
    }
    const detail = err instanceof Error ? err.message : String(err);
    const msg = detail
      ? `Failed to read GitHub API response: ${detail}`
      : 'Failed to read GitHub API response.';
    throw makeApiError(msg, 0, 'network', secrets);
  }
}

export function isGitHubAppUserToken(token: string): boolean {
  return token.trim().startsWith('ghu_');
}

/**
 * Creates a read-only GitHub REST API client that sends the caller's token
 * strictly to `https://api.github.com` as an `Authorization: Bearer` header.
 */
export function createGitHubClient(opts: GitHubClientOptions): GitHubClient {
  const rawToken = typeof opts.token === 'string' ? opts.token : '';
  const token = rawToken.trim();
  const secrets = buildSecretList(rawToken, token);
  const customFetch = opts.fetchImpl;
  const signal = opts.signal;

  async function request(url: string, accept: string = ACCEPT_JSON): Promise<Response> {
    if (!token) {
      throw makeApiError('GitHub token is required.', 0, 'unauthorized', secrets);
    }
    if (CONTROL_CHARS.test(token)) {
      throw makeApiError(
        'GitHub token contains invalid control characters.',
        0,
        'unauthorized',
        secrets,
      );
    }

    const safeUrl = assertGitHubApiUrl(url, secrets);

    const fetchFn =
      customFetch ??
      (typeof globalThis.fetch === 'function'
        ? (input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, init)
        : undefined);
    if (!fetchFn) {
      throw makeApiError(
        'No fetch implementation available for GitHub API requests.',
        0,
        'network',
        secrets,
      );
    }

    if (signal?.aborted) {
      throw makeAbortError(secrets);
    }

    let response: Response;
    try {
      response = await fetchFn(safeUrl, {
        method: 'GET',
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: accept,
          'X-GitHub-Api-Version': GITHUB_API_VERSION,
        },
        signal,
      });
    } catch (err) {
      if (signal?.aborted || isAbortError(err)) {
        throw makeAbortError(secrets);
      }
      const detail = err instanceof Error ? err.message : String(err);
      const msg = detail
        ? `Network error contacting GitHub API: ${detail}`
        : 'Network error contacting GitHub API.';
      throw makeApiError(msg, 0, 'network', secrets);
    }

    if (response.url) {
      let responseUrl: URL;
      try {
        responseUrl = new URL(response.url);
      } catch {
        throw makeApiError(
          'Received GitHub API response from an invalid URL.',
          0,
          'other',
          secrets,
        );
      }
      if (!isAllowedGitHubApiUrl(responseUrl)) {
        throw makeApiError(
          'Received GitHub API response from a disallowed origin.',
          0,
          'other',
          secrets,
        );
      }
    }

    if (!response.ok) {
      const rateLimitResetAt = parseRateLimitReset(response.headers);
      const apiMessage = await readErrorBodyMessage(response, signal, secrets);
      const kind = classifyHttpError(response.status, response.headers, apiMessage);
      const statusText = redactAll(response.statusText, secrets);
      const statusSuffix = statusText ? ` ${statusText}` : '';
      const message = apiMessage
        ? `GitHub API error (${response.status}${statusSuffix}): ${apiMessage}`
        : `GitHub API request failed (${response.status}${statusSuffix}).`;
      throw makeApiError(message, response.status, kind, secrets, rateLimitResetAt);
    }

    return response;
  }

  return {
    async getViewer(): Promise<GitHubUser> {
      const response = await request(`${GITHUB_API_ORIGIN}/user`);
      const data = await readJsonBody(response, signal, secrets);
      if (typeof data !== 'object' || data === null) {
        throw makeApiError(
          'GitHub API returned an unexpected user response.',
          response.status,
          'other',
          secrets,
        );
      }
      const raw = data as RawGitHubUser;
      if (typeof raw.login !== 'string' || raw.login.length === 0) {
        throw makeApiError(
          'GitHub API returned an unexpected user response.',
          response.status,
          'other',
          secrets,
        );
      }
      return {
        login: raw.login,
        avatarUrl: typeof raw.avatar_url === 'string' ? raw.avatar_url : '',
        name: typeof raw.name === 'string' ? raw.name : null,
      };
    },

    async listViewerRepos(listOpts?: { maxPages?: number }): Promise<GitHubRepoSummary[]> {
      const maxPages =
        listOpts?.maxPages === undefined || !Number.isFinite(listOpts.maxPages)
          ? DEFAULT_MAX_PAGES
          : Math.max(1, Math.floor(listOpts.maxPages));

      if (isGitHubAppUserToken(token)) {
        const installationIds: number[] = [];
        const seenInstallations = new Set<number>();
        let nextInstUrl: string | null = `${GITHUB_API_ORIGIN}/user/installations?per_page=${REPOS_PER_PAGE}`;

        for (let page = 0; page < maxPages && nextInstUrl !== null; page++) {
          const response = await request(nextInstUrl);
          const data = await readJsonBody(response, signal, secrets);
          if (
            typeof data !== 'object' ||
            data === null ||
            !Array.isArray((data as { installations?: unknown }).installations)
          ) {
            throw makeApiError(
              'GitHub API returned an unexpected installations list.',
              response.status,
              'other',
              secrets,
            );
          }
          for (const entry of (data as { installations: unknown[] }).installations) {
            if (typeof entry !== 'object' || entry === null) continue;
            const id = (entry as { id?: unknown }).id;
            if (typeof id === 'number' && Number.isInteger(id) && id > 0 && !seenInstallations.has(id)) {
              seenInstallations.add(id);
              installationIds.push(id);
            }
          }
          if (page + 1 >= maxPages) break;
          nextInstUrl = parseNextLinkUrl(response.headers.get('link'));
        }

        const repos: GitHubRepoSummary[] = [];
        const seenRepos = new Set<string>();

        for (const installationId of installationIds) {
          let nextRepoUrl: string | null = `${GITHUB_API_ORIGIN}/user/installations/${installationId}/repositories?per_page=${REPOS_PER_PAGE}`;
          for (let page = 0; page < maxPages && nextRepoUrl !== null; page++) {
            const response = await request(nextRepoUrl);
            const data = await readJsonBody(response, signal, secrets);
            if (
              typeof data !== 'object' ||
              data === null ||
              !Array.isArray((data as { repositories?: unknown }).repositories)
            ) {
              throw makeApiError(
                'GitHub API returned an unexpected installation repository list.',
                response.status,
                'other',
                secrets,
              );
            }
            for (const item of (data as { repositories: unknown[] }).repositories) {
              const mapped = mapRepoSummary(item);
              if (!mapped) continue;
              const key = mapped.fullName.toLowerCase();
              if (!seenRepos.has(key)) {
                seenRepos.add(key);
                repos.push(mapped);
              }
            }
            if (page + 1 >= maxPages) break;
            nextRepoUrl = parseNextLinkUrl(response.headers.get('link'));
          }
        }

        repos.sort((a, b) => (a.pushedAt < b.pushedAt ? 1 : a.pushedAt > b.pushedAt ? -1 : 0));
        return repos;
      }

      const repos: GitHubRepoSummary[] = [];
      let nextUrl: string | null =
        `${GITHUB_API_ORIGIN}/user/repos?per_page=${REPOS_PER_PAGE}&sort=pushed&affiliation=owner,collaborator,organization_member`;

      for (let page = 0; page < maxPages && nextUrl !== null; page++) {
        const response = await request(nextUrl);
        const data = await readJsonBody(response, signal, secrets);
        if (!Array.isArray(data)) {
          throw makeApiError(
            'GitHub API returned an unexpected repository list.',
            response.status,
            'other',
            secrets,
          );
        }
        for (const item of data) {
          const mapped = mapRepoSummary(item);
          if (mapped) repos.push(mapped);
        }
        if (page + 1 >= maxPages) {
          break;
        }
        nextUrl = parseNextLinkUrl(response.headers.get('link'));
      }

      return repos;
    },

    async searchRepos(
      query: string,
      searchOpts?: { scope?: 'mine' | 'public' },
    ): Promise<GitHubRepoSummary[]> {
      if (searchOpts?.scope === 'mine') {
        return [];
      }
      const trimmed = query.trim();
      if (!trimmed) {
        return [];
      }

      const url = `${GITHUB_API_ORIGIN}/search/repositories?q=${encodeURIComponent(trimmed)}&per_page=${SEARCH_PER_PAGE}`;
      const response = await request(url);
      const data = await readJsonBody(response, signal, secrets);
      if (
        typeof data !== 'object' ||
        data === null ||
        !Array.isArray((data as { items?: unknown }).items)
      ) {
        throw makeApiError(
          'GitHub API returned an unexpected repository search response.',
          response.status,
          'other',
          secrets,
        );
      }

      const repos: GitHubRepoSummary[] = [];
      for (const item of (data as { items: unknown[] }).items) {
        const mapped = mapRepoSummary(item);
        if (mapped) repos.push(mapped);
      }
      return repos;
    },

    async findLockfiles(fullName: string, ref: string): Promise<GitHubLockfileHit[]> {
      const { owner, repo } = validateFullName(fullName, secrets);
      const refSegments = validateRef(ref, secrets);
      const encodedRef = refSegments.map((s) => encodeURIComponent(s)).join('/');
      const url = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodedRef}?recursive=1`;

      const response = await request(url);
      const data = await readJsonBody(response, signal, secrets);
      if (
        typeof data !== 'object' ||
        data === null ||
        !Array.isArray((data as { tree?: unknown }).tree)
      ) {
        throw makeApiError(
          'GitHub API returned an unexpected repository tree response.',
          response.status,
          'other',
          secrets,
        );
      }

      const hits: Array<GitHubLockfileHit & { depth: number }> = [];
      for (const entry of (data as { tree: unknown[] }).tree) {
        if (typeof entry !== 'object' || entry === null) continue;
        const item = entry as RawGitHubTreeEntry;
        if (
          item.type !== 'blob' ||
          typeof item.path !== 'string' ||
          item.path.length === 0 ||
          item.path.includes('\\') ||
          CONTROL_CHARS.test(item.path)
        ) {
          continue;
        }
        const segments = item.path.split('/');
        if (
          segments.some(
            (seg) => seg === '' || seg === '.' || seg === '..' || IGNORED_PATH_SEGMENTS.has(seg),
          )
        ) {
          continue;
        }
        const basename = segments[segments.length - 1] ?? '';
        const filename = toSupportedLockfile(basename);
        if (!filename) continue;
        hits.push({
          path: item.path,
          filename,
          depth: segments.length - 1,
        });
      }

      hits.sort((a, b) => {
        if (a.depth !== b.depth) return a.depth - b.depth;
        const prioDiff = LOCKFILE_PRIORITY[a.filename] - LOCKFILE_PRIORITY[b.filename];
        if (prioDiff !== 0) return prioDiff;
        return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
      });

      return hits.slice(0, MAX_LOCKFILE_HITS).map(({ path, filename }) => ({ path, filename }));
    },

    async fetchLockfile(
      fullName: string,
      path: string,
      ref: string,
    ): Promise<{ content: string; filename: string; sha: string }> {
      const { owner, repo } = validateFullName(fullName, secrets);
      const pathSegments = validatePath(path, secrets);
      validateRef(ref, secrets);

      const encodedPath = pathSegments.map((s) => encodeURIComponent(s)).join('/');
      const filename = pathSegments[pathSegments.length - 1]!;
      const url = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`;

      const response = await request(url, ACCEPT_RAW);
      const content = await readTextBody(response, signal, secrets);
      const sha = extractShaFromEtag(response.headers.get('etag'));

      return { content, filename, sha };
    },
  };
}
