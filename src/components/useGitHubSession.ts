import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  createGitHubClient,
  GitHubApiError,
  type GitHubApiErrorKind,
  type GitHubRepoSummary,
  type GitHubUser,
} from '../core/github';
import type { Messages } from '../i18n';

export const GITHUB_TOKEN_STORAGE_KEY = 'lockprism.gh.token';

export interface GitHubErrorInfo {
  kind: GitHubApiErrorKind | 'empty';
  rateLimitResetAt?: string;
}

export interface GitHubSession {
  token: string | null;
  user: GitHubUser | null;
  isRestoring: boolean;
  isConnecting: boolean;
  authError: GitHubErrorInfo | null;
  repos: GitHubRepoSummary[];
  hasLoadedRepos: boolean;
  isLoadingRepos: boolean;
  reposError: GitHubErrorInfo | null;
  connect: (rawToken: string) => Promise<GitHubUser>;
  disconnect: () => void;
  clearAuthError: () => void;
  loadViewerRepos: (force?: boolean) => Promise<GitHubRepoSummary[]>;
}

function readStoredToken(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const value = window.sessionStorage.getItem(GITHUB_TOKEN_STORAGE_KEY);
    if (!value) return null;
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

function writeStoredToken(token: string): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.setItem(GITHUB_TOKEN_STORAGE_KEY, token);
  } catch {
    // Ignore storage access restrictions (e.g. private browsing quota)
  }
}

function removeStoredToken(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(GITHUB_TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage access restrictions
  }
}

export function isGitHubAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  if (typeof DOMException !== 'undefined' && err instanceof DOMException) {
    return err.name === 'AbortError';
  }
  return err instanceof Error && err.name === 'AbortError';
}

export function toGitHubErrorInfo(err: unknown): GitHubErrorInfo {
  if (err instanceof GitHubApiError) {
    return {
      kind: err.kind,
      rateLimitResetAt: err.rateLimitResetAt,
    };
  }
  return { kind: 'network' };
}

export function formatGitHubError(
  info: GitHubErrorInfo,
  t: Messages,
  locale: string,
): string {
  switch (info.kind) {
    case 'empty':
      return t.github.tokenEmptyError;
    case 'unauthorized':
      return t.github.errors.unauthorized;
    case 'forbidden':
      return t.github.errors.forbidden;
    case 'not_found':
      return t.github.errors.notFound;
    case 'rate_limited': {
      if (info.rateLimitResetAt) {
        const parsed = new Date(info.rateLimitResetAt);
        if (!Number.isNaN(parsed.getTime())) {
          try {
            const formatted = new Intl.DateTimeFormat(locale, {
              timeStyle: 'short',
            }).format(parsed);
            return t.github.errors.rateLimitedAt(formatted);
          } catch {
            // Fall through to generic rate limit message
          }
        }
      }
      return t.github.errors.rateLimited;
    }
    case 'network':
      return t.github.errors.network;
    case 'other':
    default:
      return t.github.errors.other;
  }
}

export function useGitHubSession(fetchImpl: typeof fetch): GitHubSession {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<GitHubUser | null>(null);
  const [isRestoring, setIsRestoring] = useState<boolean>(
    () => readStoredToken() !== null,
  );
  const [isConnecting, setIsConnecting] = useState(false);
  const [authError, setAuthError] = useState<GitHubErrorInfo | null>(null);

  const [repos, setRepos] = useState<GitHubRepoSummary[]>([]);
  const [hasLoadedRepos, setHasLoadedRepos] = useState(false);
  const [isLoadingRepos, setIsLoadingRepos] = useState(false);
  const [reposError, setReposError] = useState<GitHubErrorInfo | null>(null);

  const tokenRef = useRef<string | null>(token);
  tokenRef.current = token;
  const reposRef = useRef<GitHubRepoSummary[]>(repos);
  reposRef.current = repos;
  const hasLoadedReposRef = useRef<boolean>(hasLoadedRepos);
  hasLoadedReposRef.current = hasLoadedRepos;

  const restoreAbortRef = useRef<AbortController | null>(null);
  const connectAbortRef = useRef<AbortController | null>(null);
  const reposAbortRef = useRef<AbortController | null>(null);

  // Restore session from tab-scoped sessionStorage on mount
  useEffect(() => {
    const stored = readStoredToken();
    if (!stored) {
      setIsRestoring(false);
      return;
    }

    restoreAbortRef.current?.abort();
    const controller = new AbortController();
    restoreAbortRef.current = controller;
    setIsRestoring(true);

    const client = createGitHubClient({
      token: stored,
      fetchImpl,
      signal: controller.signal,
    });

    void client
      .getViewer()
      .then((viewer) => {
        if (controller.signal.aborted) return;
        tokenRef.current = stored;
        setToken(stored);
        setUser(viewer);
        setAuthError(null);
      })
      .catch((err: unknown) => {
        if (isGitHubAbortError(err, controller.signal)) return;
        if (err instanceof GitHubApiError && err.kind === 'unauthorized') {
          removeStoredToken();
        }
        tokenRef.current = null;
        setToken(null);
        setUser(null);
      })
      .finally(() => {
        if (restoreAbortRef.current === controller) {
          restoreAbortRef.current = null;
          setIsRestoring(false);
        }
      });

    return () => {
      controller.abort();
      if (restoreAbortRef.current === controller) {
        restoreAbortRef.current = null;
      }
    };
  }, [fetchImpl]);

  // Abort any remaining in-flight requests on unmount
  useEffect(() => {
    return () => {
      restoreAbortRef.current?.abort();
      connectAbortRef.current?.abort();
      reposAbortRef.current?.abort();
    };
  }, []);

  const connect = useCallback(
    async (rawToken: string): Promise<GitHubUser> => {
      const trimmed = rawToken.trim();
      if (!trimmed) {
        setAuthError({ kind: 'empty' });
        throw new Error('GitHub token is empty.');
      }

      restoreAbortRef.current?.abort();
      restoreAbortRef.current = null;
      setIsRestoring(false);

      connectAbortRef.current?.abort();
      reposAbortRef.current?.abort();
      reposAbortRef.current = null;
      setIsLoadingRepos(false);

      const controller = new AbortController();
      connectAbortRef.current = controller;
      setIsConnecting(true);
      setAuthError(null);

      try {
        const client = createGitHubClient({
          token: trimmed,
          fetchImpl,
          signal: controller.signal,
        });
        const viewer = await client.getViewer();
        if (controller.signal.aborted) {
          throw new Error('GitHub connection aborted.');
        }

        writeStoredToken(trimmed);
        tokenRef.current = trimmed;
        reposRef.current = [];
        hasLoadedReposRef.current = false;

        setToken(trimmed);
        setUser(viewer);
        setAuthError(null);
        setRepos([]);
        setHasLoadedRepos(false);
        setReposError(null);
        return viewer;
      } catch (err: unknown) {
        if (!isGitHubAbortError(err, controller.signal)) {
          setAuthError(toGitHubErrorInfo(err));
        }
        throw err;
      } finally {
        if (connectAbortRef.current === controller) {
          connectAbortRef.current = null;
          setIsConnecting(false);
        }
      }
    },
    [fetchImpl],
  );

  const disconnect = useCallback(() => {
    restoreAbortRef.current?.abort();
    restoreAbortRef.current = null;
    connectAbortRef.current?.abort();
    connectAbortRef.current = null;
    reposAbortRef.current?.abort();
    reposAbortRef.current = null;

    removeStoredToken();
    tokenRef.current = null;
    reposRef.current = [];
    hasLoadedReposRef.current = false;

    setToken(null);
    setUser(null);
    setIsRestoring(false);
    setIsConnecting(false);
    setAuthError(null);
    setRepos([]);
    setHasLoadedRepos(false);
    setIsLoadingRepos(false);
    setReposError(null);
  }, []);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const loadViewerRepos = useCallback(
    async (force = false): Promise<GitHubRepoSummary[]> => {
      const activeToken = tokenRef.current;
      if (!activeToken) return [];
      if (!force && hasLoadedReposRef.current) {
        return reposRef.current;
      }

      reposAbortRef.current?.abort();
      const controller = new AbortController();
      reposAbortRef.current = controller;
      setIsLoadingRepos(true);
      setReposError(null);

      try {
        const client = createGitHubClient({
          token: activeToken,
          fetchImpl,
          signal: controller.signal,
        });
        const list = await client.listViewerRepos();
        if (controller.signal.aborted) return [];
        reposRef.current = list;
        hasLoadedReposRef.current = true;
        setRepos(list);
        setHasLoadedRepos(true);
        return list;
      } catch (err: unknown) {
        if (isGitHubAbortError(err, controller.signal)) return [];
        const info = toGitHubErrorInfo(err);
        if (info.kind === 'unauthorized') {
          removeStoredToken();
        }
        setReposError(info);
        return [];
      } finally {
        if (reposAbortRef.current === controller) {
          reposAbortRef.current = null;
          setIsLoadingRepos(false);
        }
      }
    },
    [fetchImpl],
  );

  return useMemo<GitHubSession>(
    () => ({
      token,
      user,
      isRestoring,
      isConnecting,
      authError,
      repos,
      hasLoadedRepos,
      isLoadingRepos,
      reposError,
      connect,
      disconnect,
      clearAuthError,
      loadViewerRepos,
    }),
    [
      authError,
      clearAuthError,
      connect,
      disconnect,
      hasLoadedRepos,
      isConnecting,
      isLoadingRepos,
      isRestoring,
      loadViewerRepos,
      repos,
      reposError,
      token,
      user,
    ],
  );
}
