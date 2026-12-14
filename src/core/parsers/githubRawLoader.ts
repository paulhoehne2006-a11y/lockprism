export interface GitHubFetchResult {
  content: string;
  filename: string;
  branch: string;
  rawUrl: string;
}

export interface ParsedGitHubRepoInput {
  owner: string;
  repo: string;
  branch?: string;
  path?: string;
}

const VALID_GITHUB_SEGMENT = /^[A-Za-z0-9_.-]+$/;
const DEFAULT_BRANCHES = ['main', 'master'] as const;
const LOCKFILE_CANDIDATES = ['package-lock.json', 'pnpm-lock.yaml', 'Cargo.lock'] as const;

function assertValidOwnerRepo(owner: string, repo: string): void {
  if (!owner || !VALID_GITHUB_SEGMENT.test(owner) || owner === '.' || owner === '..') {
    throw new Error(`Invalid GitHub repository owner "${owner}".`);
  }
  if (!repo || !VALID_GITHUB_SEGMENT.test(repo) || repo === '.' || repo === '..') {
    throw new Error(`Invalid GitHub repository name "${repo}".`);
  }
}

function sanitizeSubPath(rawPath: string | undefined): string | undefined {
  if (!rawPath) return undefined;
  const cleaned = rawPath
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  if (cleaned.length === 0) return undefined;
  for (const segment of cleaned) {
    if (segment === '.' || segment === '..') {
      throw new Error(`Invalid repository path segment "${segment}".`);
    }
  }
  return cleaned.join('/');
}

/**
 * Parses a GitHub repository reference (`owner/repo`, `owner/repo@branch`,
 * `https://github.com/owner/repo`, `/tree/<branch>/...`, `/blob/<branch>/...`,
 * or `https://raw.githubusercontent.com/owner/repo/branch/...`).
 */
export function parseGitHubRepoInput(input: string): ParsedGitHubRepoInput {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('GitHub repository input cannot be empty.');
  }

  // Handle full URLs
  if (/^https?:\/\//i.test(trimmed)) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new Error(`Invalid GitHub URL "${trimmed}".`);
    }

    const host = url.hostname.toLowerCase();
    const segments = url.pathname.split('/').filter((s) => s.length > 0);

    if (host === 'raw.githubusercontent.com') {
      if (segments.length < 4) {
        throw new Error(
          `Invalid raw.githubusercontent.com URL "${trimmed}": expected /owner/repo/branch/file.`,
        );
      }
      const owner = segments[0]!;
      const repo = segments[1]!.replace(/\.git$/i, '');
      const branch = segments[2]!;
      const path = sanitizeSubPath(segments.slice(3).join('/'));
      assertValidOwnerRepo(owner, repo);
      return { owner, repo, branch, path };
    }

    if (host !== 'github.com' && host !== 'www.github.com') {
      throw new Error(
        `Unsupported Git host "${url.hostname}": only public github.com repositories are supported.`,
      );
    }

    if (segments.length < 2) {
      throw new Error(`Invalid GitHub repository URL "${trimmed}": expected owner/repo.`);
    }

    const owner = segments[0]!;
    const repo = segments[1]!.replace(/\.git$/i, '');
    assertValidOwnerRepo(owner, repo);

    if (segments.length >= 4 && (segments[2] === 'tree' || segments[2] === 'blob')) {
      const branch = segments[3]!;
      const path = sanitizeSubPath(segments.slice(4).join('/'));
      return { owner, repo, branch, path };
    }

    return { owner, repo };
  }

  // Handle shorthand: owner/repo, owner/repo@branch, or owner/repo/subpath
  const cleanedShorthand = trimmed.replace(/^\/+|\/+$/g, '');
  const atIdx = cleanedShorthand.indexOf('@');
  let repoPart = cleanedShorthand;
  let branch: string | undefined;

  if (atIdx !== -1) {
    repoPart = cleanedShorthand.slice(0, atIdx);
    const branchPart = cleanedShorthand.slice(atIdx + 1).trim();
    if (!branchPart) {
      throw new Error(`Invalid GitHub branch specifier in "${trimmed}".`);
    }
    branch = branchPart;
  }

  const parts = repoPart.split('/').filter((s) => s.length > 0);
  if (parts.length < 2) {
    throw new Error(
      `Invalid GitHub repository "${trimmed}": expected "owner/repo" or "https://github.com/owner/repo".`,
    );
  }

  const owner = parts[0]!;
  const repo = parts[1]!.replace(/\.git$/i, '');
  assertValidOwnerRepo(owner, repo);

  const path = parts.length > 2 ? sanitizeSubPath(parts.slice(2).join('/')) : undefined;
  return {
    owner,
    repo,
    branch,
    path,
  };
}

function buildRawGitHubUrl(owner: string, repo: string, branch: string, filePath: string): string {
  const encodedBranch = branch
    .split('/')
    .map((s) => encodeURIComponent(s))
    .join('/');
  const encodedPath = filePath
    .split('/')
    .map((s) => encodeURIComponent(s))
    .join('/');
  return `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodedBranch}/${encodedPath}`;
}

function isExplicitLockfilePath(path: string): boolean {
  const lower = path.toLowerCase();
  return (
    lower.endsWith('package-lock.json') ||
    lower.endsWith('pnpm-lock.yaml') ||
    lower.endsWith('pnpm-lock.yml') ||
    lower.endsWith('cargo.lock') ||
    lower.endsWith('.json') ||
    lower.endsWith('.yaml') ||
    lower.endsWith('.yml') ||
    lower.endsWith('.lock')
  );
}

/**
 * Fetches a lockfile directly from `https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file}`.
 * Probes branches (`main`, `master`, or user-specified branch) and standard lockfile names
 * (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`) and returns the first HTTP 200 match.
 */
export async function fetchPublicGitHubLockfile(
  repoInput: string,
  options?: { fetchImpl?: typeof fetch; signal?: AbortSignal },
): Promise<GitHubFetchResult> {
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('No fetch implementation available to fetch GitHub raw lockfile.');
  }

  const parsed = parseGitHubRepoInput(repoInput);
  const branches: string[] = parsed.branch ? [parsed.branch] : [...DEFAULT_BRANCHES];

  let filePaths: string[];
  if (parsed.path) {
    if (isExplicitLockfilePath(parsed.path)) {
      filePaths = [parsed.path];
    } else {
      filePaths = LOCKFILE_CANDIDATES.map((f) => `${parsed.path}/${f}`);
    }
  } else {
    filePaths = [...LOCKFILE_CANDIDATES];
  }

  const probed: string[] = [];

  for (const branch of branches) {
    for (const filePath of filePaths) {
      if (options?.signal?.aborted) {
        throw new Error('GitHub lockfile fetch aborted.');
      }

      const rawUrl = buildRawGitHubUrl(parsed.owner, parsed.repo, branch, filePath);
      let response: Response;
      try {
        response = await fetchFn(rawUrl, {
          method: 'GET',
          signal: options?.signal,
        });
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        probed.push(`${rawUrl} (network error: ${msg})`);
        continue;
      }

      if (response.status === 200 || response.ok) {
        const content = await response.text();
        const filename = filePath.split('/').pop() ?? filePath;
        return {
          content,
          filename,
          branch,
          rawUrl,
        };
      }

      probed.push(`${rawUrl} (HTTP ${response.status})`);
    }
  }

  throw new Error(
    `Could not find a supported lockfile in "${parsed.owner}/${parsed.repo}". Probed URLs:\n- ${probed.join('\n- ')}`,
  );
}
