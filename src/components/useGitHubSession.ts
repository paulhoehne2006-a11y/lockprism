import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  buildAuthorizeUrl,
  createGitHubClient,
  exchangeCode,
  generatePkcePair,
  generateState,
  GitHubApiError,
  isGitHubAppUserToken,
  parseGitHubAppConfig,
  validateState,
  type GitHubApiErrorKind,
  type GitHubAppConfig,
  type GitHubRepoSummary,
  type GitHubUser,
} from '../core/github';
import type { Messages } from '../i18n';

export const GITHUB_TOKEN_STORAGE_KEY = 'lockprism.gh.token';
export const GITHUB_OAUTH_STATE_KEY = 'lockprism.gh.oauth';

export type OAuthCallbackErrorReason =
  | 'access_denied'
  | 'state_mismatch'
  | 'exchange_failed'
  | 'oauth_error';

export type OAuthCallbackResult =
  | { ok: true; user: GitHubUser }
  | { ok: false; reason: OAuthCallbackErrorReason };

export interface UseGitHubSessionOptions {
  onOAuthResult?: (result: OAuthCallbackResult) => void;
}

export interface GitHubErrorInfo {
  kind: GitHubApiErrorKind | 'empty';
  rateLimitResetAt?: string;
}

export interface GitHubSession {
  token: string | null;
  user: GitHubUser | null;
  appConfig: GitHubAppConfig | null;
  isAppSession: boolean;
  isRestoring: boolean;
  isConnecting: boolean;
  isExchangingOAuth: boolean;
  authError: GitHubErrorInfo | null;
  repos: GitHubRepoSummary[];
  hasLoadedRepos: boolean;
  isLoadingRepos: boolean;
  reposError: GitHubErrorInfo | null;
  connect: (rawToken: string) => Promise<GitHubUser>;
  startOAuthSignIn: () => Promise<void>;
  disconnect: () => void;
  clearAuthError: () => void;
  loadViewerRepos: (force?: boolean) => Promise<GitHubRepoSummary[]>;
}

interface StoredOAuthState {
  state: string;
  verifier: string;
  redirectUri: string;
  returnTo: string;
}

type InternalOAuthOutcome =
  | { ok: true; token: string; user: GitHubUser }
  | { ok: false; reason: OAuthCallbackErrorReason };

interface PendingOAuthCallback {
  promise: Promise<InternalOAuthOutcome>;
}

const OAUTH_QUERY_KEYS = ['code', 'state', 'error', 'error_description', 'error_uri'] as const;

// Deduplicates the one-time OAuth callback across React 19 StrictMode dev double-mounts.
let pendingOAuthCallback: PendingOAuthCallback | null = null;

export function getGitHubAppConfig(): GitHubAppConfig | null {
  return parseGitHubAppConfig({
    clientId: import.meta.env.VITE_GITHUB_APP_CLIENT_ID,
    slug: import.meta.env.VITE_GITHUB_APP_SLUG,
    workerUrl: import.meta.env.VITE_AUTH_WORKER_URL,
  });
}

export function getOAuthRedirectUri(): string {
  if (typeof window === 'undefined') return '';
  const url = new URL('./', window.location.href);
  url.search = '';
  url.hash = '';
  return url.toString();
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

function writeStoredOAuthState(payload: StoredOAuthState): boolean {
  if (typeof window === 'undefined') return false;
  try {
    window.sessionStorage.setItem(GITHUB_OAUTH_STATE_KEY, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

function removeStoredOAuthState(): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(GITHUB_OAUTH_STATE_KEY);
  } catch {
    // Ignore storage access restrictions
  }
}

function consumeStoredOAuthState(): StoredOAuthState | null {
  if (typeof window === 'undefined') return null;
  let raw: string | null = null;
  try {
    raw = window.sessionStorage.getItem(GITHUB_OAUTH_STATE_KEY);
    window.sessionStorage.removeItem(GITHUB_OAUTH_STATE_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<StoredOAuthState> | null;
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      typeof parsed.state !== 'string' ||
      typeof parsed.verifier !== 'string' ||
      typeof parsed.redirectUri !== 'string' ||
      typeof parsed.returnTo !== 'string'
    ) {
      return null;
    }
    return {
      state: parsed.state,
      verifier: parsed.verifier,
      redirectUri: parsed.redirectUri,
      returnTo: parsed.returnTo,
    };
  } catch {
    return null;
  }
}

function hasOAuthCallbackParams(): boolean {
  if (typeof window === 'undefined') return false;
  const params = new URLSearchParams(window.location.search);
  return params.has('code') || params.has('error');
}

function consumeOAuthCallbackParams(): {
  code: string | null;
  state: string | null;
  error: string | null;
} | null {
  if (typeof window === 'undefined') return null;
  const url = new URL(window.location.href);
  const code = url.searchParams.get('code');
  const error = url.searchParams.get('error');
  if (code === null && error === null) return null;

  const state = url.searchParams.get('state');
  for (const key of OAUTH_QUERY_KEYS) {
    url.searchParams.delete(key);
  }
  try {
    window.history.replaceState(window.history.state, '', url.toString());
  } catch {
    // Ignore history API restrictions in embedded contexts
  }
  return { code, state, error };
}

async function runOAuthCallback(
  params: { code: string | null; state: string | null; error: string | null },
  stored: StoredOAuthState | null,
  appConfig: GitHubAppConfig | null,
  fetchImpl: typeof fetch,
): Promise<InternalOAuthOutcome> {
  if (params.error !== null) {
    return {
      ok: false,
      reason: params.error === 'access_denied' ? 'access_denied' : 'oauth_error',
    };
  }
  if (!appConfig) {
    return { ok: false, reason: 'oauth_error' };
  }
  if (!stored || !params.code || !validateState(stored.state, params.state)) {
    return { ok: false, reason: 'state_mismatch' };
  }

  try {
    const tokenResponse = await exchangeCode(
      appConfig.workerUrl,
      {
        code: params.code,
        codeVerifier: stored.verifier,
        redirectUri: stored.redirectUri,
      },
      fetchImpl,
    );
    const client = createGitHubClient({
      token: tokenResponse.accessToken,
      fetchImpl,
    });
    const viewer = await client.getViewer();
    return { ok: true, token: tokenResponse.accessToken, user: viewer };
  } catch {
    return { ok: false, reason: 'exchange_failed' };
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

export function useGitHubSession(
  fetchImpl: typeof fetch,
  options?: UseGitHubSessionOptions,
): GitHubSession {
  const appConfig = useMemo<GitHubAppConfig | null>(() => getGitHubAppConfig(), []);

  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<GitHubUser | null>(null);
  const [isExchangingOAuth, setIsExchangingOAuth] = useState<boolean>(
    () => pendingOAuthCallback !== null || hasOAuthCallbackParams(),
  );
  const [isRestoring, setIsRestoring] = useState<boolean>(
    () =>
      pendingOAuthCallback === null &&
      !hasOAuthCallbackParams() &&
      readStoredToken() !== null,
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
  const onOAuthResultRef = useRef<UseGitHubSessionOptions['onOAuthResult']>(
    options?.onOAuthResult,
  );
  onOAuthResultRef.current = options?.onOAuthResult;
  const sessionEpochRef = useRef(0);

  const restoreAbortRef = useRef<AbortController | null>(null);
  const connectAbortRef = useRef<AbortController | null>(null);
  const reposAbortRef = useRef<AbortController | null>(null);

  // Handle one-time GitHub App OAuth callback (?code=... / ?error=...) on mount.
  // Declared before the restore effect so StrictMode double-mounts share pendingOAuthCallback
  // and never race with stored-token restoration.
  useEffect(() => {
    let active = pendingOAuthCallback;
    if (!active) {
      const callbackParams = consumeOAuthCallbackParams();
      if (!callbackParams) return;
      const storedState = consumeStoredOAuthState();
      const promise = runOAuthCallback(callbackParams, storedState, appConfig, fetchImpl);
      active = { promise };
      pendingOAuthCallback = active;
      void promise.finally(() => {
        if (pendingOAuthCallback?.promise === promise) {
          pendingOAuthCallback = null;
        }
      });
    }

    let cancelled = false;
    const startEpoch = sessionEpochRef.current;

    restoreAbortRef.current?.abort();
    restoreAbortRef.current = null;
    setIsRestoring(false);
    setIsExchangingOAuth(true);

    void active.promise.then((outcome) => {
      if (cancelled) return;
      setIsExchangingOAuth(false);
      if (sessionEpochRef.current !== startEpoch) return;

      if (outcome.ok) {
        writeStoredToken(outcome.token);
        tokenRef.current = outcome.token;
        reposRef.current = [];
        hasLoadedReposRef.current = false;

        setToken(outcome.token);
        setUser(outcome.user);
        setAuthError(null);
        setRepos([]);
        setHasLoadedRepos(false);
        setReposError(null);
        onOAuthResultRef.current?.({ ok: true, user: outcome.user });
      } else {
        onOAuthResultRef.current?.({ ok: false, reason: outcome.reason });
      }
    });

    return () => {
      cancelled = true;
    };
  }, [appConfig, fetchImpl]);

  // Restore session from tab-scoped sessionStorage on mount
  useEffect(() => {
    if (pendingOAuthCallback !== null || hasOAuthCallbackParams()) {
      setIsRestoring(false);
      return;
    }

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

  const startOAuthSignIn = useCallback(async (): Promise<void> => {
    if (!appConfig || typeof window === 'undefined') return;
    setIsExchangingOAuth(true);
    setAuthError(null);

    try {
      const redirectUri = getOAuthRedirectUri();
      const [pkce, state] = await Promise.all([
        generatePkcePair(),
        Promise.resolve(generateState()),
      ]);
      const stored = writeStoredOAuthState({
        state,
        verifier: pkce.codeVerifier,
        redirectUri,
        returnTo: `${window.location.pathname}${window.location.hash}`,
      });
      if (!stored) {
        setIsExchangingOAuth(false);
        onOAuthResultRef.current?.({ ok: false, reason: 'oauth_error' });
        return;
      }
      const authorizeUrl = buildAuthorizeUrl({
        clientId: appConfig.clientId,
        redirectUri,
        state,
        codeChallenge: pkce.codeChallenge,
      });
      window.location.assign(authorizeUrl);
    } catch {
      removeStoredOAuthState();
      setIsExchangingOAuth(false);
      onOAuthResultRef.current?.({ ok: false, reason: 'oauth_error' });
    }
  }, [appConfig]);

  const connect = useCallback(
    async (rawToken: string): Promise<GitHubUser> => {
      const trimmed = rawToken.trim();
      if (!trimmed) {
        setAuthError({ kind: 'empty' });
        throw new Error('GitHub token is empty.');
      }

      sessionEpochRef.current += 1;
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
        removeStoredOAuthState();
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
    sessionEpochRef.current += 1;
    restoreAbortRef.current?.abort();
    restoreAbortRef.current = null;
    connectAbortRef.current?.abort();
    connectAbortRef.current = null;
    reposAbortRef.current?.abort();
    reposAbortRef.current = null;

    removeStoredToken();
    removeStoredOAuthState();
    tokenRef.current = null;
    reposRef.current = [];
    hasLoadedReposRef.current = false;

    setToken(null);
    setUser(null);
    setIsRestoring(false);
    setIsConnecting(false);
    setIsExchangingOAuth(false);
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

  const isAppSession = Boolean(token && isGitHubAppUserToken(token));

  return useMemo<GitHubSession>(
    () => ({
      token,
      user,
      appConfig,
      isAppSession,
      isRestoring,
      isConnecting,
      isExchangingOAuth,
      authError,
      repos,
      hasLoadedRepos,
      isLoadingRepos,
      reposError,
      connect,
      startOAuthSignIn,
      disconnect,
      clearAuthError,
      loadViewerRepos,
    }),
    [
      appConfig,
      authError,
      clearAuthError,
      connect,
      disconnect,
      hasLoadedRepos,
      isAppSession,
      isConnecting,
      isExchangingOAuth,
      isLoadingRepos,
      isRestoring,
      loadViewerRepos,
      repos,
      reposError,
      startOAuthSignIn,
      token,
      user,
    ],
  );
}
