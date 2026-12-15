import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ExternalLink,
  FileCode2,
  FolderGit2,
  GitBranch,
  Globe,
  Loader2,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import {
  buildGitHubAppInstallUrl,
  createGitHubClient,
  type GitHubLockfileHit,
  type GitHubRepoSummary,
  type GitHubUser,
} from '../core/github';
import { useT } from '../i18n';
import { Badge } from './Badge';
import { GitHubAvatar } from './GitHubConnectDialog';
import {
  formatGitHubError,
  isGitHubAbortError,
  toGitHubErrorInfo,
  type GitHubErrorInfo,
} from './useGitHubSession';

type RepoScope = 'mine' | 'public';

const PUBLIC_SEARCH_DEBOUNCE_MS = 400;

export interface GitHubRepoPickerProps {
  isOpen: boolean;
  onClose: () => void;
  token: string;
  user: GitHubUser;
  fetchImpl: typeof fetch;
  repos: GitHubRepoSummary[];
  hasLoadedRepos: boolean;
  isLoadingRepos: boolean;
  reposError: GitHubErrorInfo | null;
  onLoadRepos: (force?: boolean) => Promise<GitHubRepoSummary[]>;
  onSelectLockfile: (content: string, filename: string, label: string) => void;
  onOpenAccount: () => void;
  onDisconnect: () => void;
  onUnauthorized: () => void;
  appSlug?: string | null;
  isAppSession?: boolean;
}

function formatPushedDate(iso: string, locale: string): string | null {
  if (!iso) return null;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return null;
  try {
    return new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(
      parsed,
    );
  } catch {
    return null;
  }
}

export function GitHubRepoPicker({
  isOpen,
  onClose,
  token,
  user,
  fetchImpl,
  repos,
  hasLoadedRepos,
  isLoadingRepos,
  reposError,
  onLoadRepos,
  onSelectLockfile,
  onOpenAccount,
  onDisconnect,
  onUnauthorized,
  appSlug = null,
  isAppSession = false,
}: GitHubRepoPickerProps) {
  const { t, locale } = useT();
  const appInstallUrl = useMemo(
    () => (appSlug ? buildGitHubAppInstallUrl(appSlug) : null),
    [appSlug],
  );

  const [scope, setScope] = useState<RepoScope>('mine');
  const [query, setQuery] = useState('');
  const [repoActiveIndex, setRepoActiveIndex] = useState(0);

  const [publicRepos, setPublicRepos] = useState<GitHubRepoSummary[]>([]);
  const [isSearchingPublic, setIsSearchingPublic] = useState(false);
  const [hasSearchedPublic, setHasSearchedPublic] = useState(false);
  const [publicError, setPublicError] = useState<GitHubErrorInfo | null>(null);

  const [selectedRepo, setSelectedRepo] = useState<GitHubRepoSummary | null>(
    null,
  );
  const [lockfiles, setLockfiles] = useState<GitHubLockfileHit[]>([]);
  const [isLoadingLockfiles, setIsLoadingLockfiles] = useState(false);
  const [lockfileError, setLockfileError] = useState<GitHubErrorInfo | null>(
    null,
  );
  const [loadingFilePath, setLoadingFilePath] = useState<string | null>(null);
  const [lockfileActiveIndex, setLockfileActiveIndex] = useState(0);

  const dialogPanelRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const repoItemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const lockfileItemRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const searchAbortRef = useRef<AbortController | null>(null);
  const lockfileAbortRef = useRef<AbortController | null>(null);
  const fetchFileAbortRef = useRef<AbortController | null>(null);

  const abortAllLocal = useCallback(() => {
    searchAbortRef.current?.abort();
    searchAbortRef.current = null;
    lockfileAbortRef.current?.abort();
    lockfileAbortRef.current = null;
    fetchFileAbortRef.current?.abort();
    fetchFileAbortRef.current = null;
  }, []);

  // Reset local state on close and abort any in-flight requests on unmount
  useEffect(() => {
    if (!isOpen) {
      abortAllLocal();
      setScope('mine');
      setQuery('');
      setRepoActiveIndex(0);
      setPublicRepos([]);
      setIsSearchingPublic(false);
      setHasSearchedPublic(false);
      setPublicError(null);
      setSelectedRepo(null);
      setLockfiles([]);
      setIsLoadingLockfiles(false);
      setLockfileError(null);
      setLoadingFilePath(null);
      setLockfileActiveIndex(0);
      return;
    }

    const raf = window.requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [abortAllLocal, isOpen]);

  useEffect(() => {
    return () => {
      abortAllLocal();
    };
  }, [abortAllLocal]);

  // Load the authenticated user's repositories on open when not cached yet
  useEffect(() => {
    if (!isOpen || scope !== 'mine') return;
    if (!hasLoadedRepos && !isLoadingRepos && !reposError) {
      void onLoadRepos(false);
    }
  }, [hasLoadedRepos, isLoadingRepos, isOpen, onLoadRepos, reposError, scope]);

  // Debounced public repository search (400ms)
  useEffect(() => {
    if (!isOpen || scope !== 'public' || selectedRepo !== null) {
      searchAbortRef.current?.abort();
      searchAbortRef.current = null;
      setIsSearchingPublic(false);
      return;
    }

    const trimmed = query.trim();
    if (!trimmed) {
      searchAbortRef.current?.abort();
      searchAbortRef.current = null;
      setPublicRepos([]);
      setPublicError(null);
      setIsSearchingPublic(false);
      setHasSearchedPublic(false);
      return;
    }

    setIsSearchingPublic(true);
    setPublicError(null);

    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      searchAbortRef.current?.abort();
      searchAbortRef.current = controller;

      const client = createGitHubClient({
        token,
        fetchImpl,
        signal: controller.signal,
      });

      void client
        .searchRepos(trimmed, { scope: 'public' })
        .then((results) => {
          if (controller.signal.aborted) return;
          setPublicRepos(results);
          setHasSearchedPublic(true);
          setRepoActiveIndex(0);
        })
        .catch((err: unknown) => {
          if (isGitHubAbortError(err, controller.signal)) return;
          setPublicRepos([]);
          setHasSearchedPublic(true);
          setPublicError(toGitHubErrorInfo(err));
        })
        .finally(() => {
          if (searchAbortRef.current === controller) {
            searchAbortRef.current = null;
            setIsSearchingPublic(false);
          }
        });
    }, PUBLIC_SEARCH_DEBOUNCE_MS);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
      if (searchAbortRef.current === controller) {
        searchAbortRef.current = null;
      }
    };
  }, [fetchImpl, isOpen, query, scope, selectedRepo, token]);

  const filteredMineRepos = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return repos;
    return repos.filter((repo) => {
      if (repo.fullName.toLowerCase().includes(trimmed)) return true;
      if (repo.name.toLowerCase().includes(trimmed)) return true;
      if (repo.description && repo.description.toLowerCase().includes(trimmed)) {
        return true;
      }
      return false;
    });
  }, [query, repos]);

  const visibleRepos = scope === 'mine' ? filteredMineRepos : publicRepos;

  useEffect(() => {
    setRepoActiveIndex(0);
  }, [query, scope]);

  useEffect(() => {
    if (visibleRepos.length === 0) {
      setRepoActiveIndex(0);
      return;
    }
    if (repoActiveIndex >= visibleRepos.length) {
      setRepoActiveIndex(visibleRepos.length - 1);
    }
  }, [repoActiveIndex, visibleRepos.length]);

  useEffect(() => {
    if (selectedRepo !== null) return;
    repoItemRefs.current[repoActiveIndex]?.scrollIntoView({ block: 'nearest' });
  }, [repoActiveIndex, selectedRepo, visibleRepos.length]);

  useEffect(() => {
    if (selectedRepo === null) return;
    lockfileItemRefs.current[lockfileActiveIndex]?.scrollIntoView({
      block: 'nearest',
    });
  }, [lockfileActiveIndex, lockfiles.length, selectedRepo]);

  const handleBackToRepos = useCallback(() => {
    lockfileAbortRef.current?.abort();
    lockfileAbortRef.current = null;
    fetchFileAbortRef.current?.abort();
    fetchFileAbortRef.current = null;

    setSelectedRepo(null);
    setLockfiles([]);
    setIsLoadingLockfiles(false);
    setLockfileError(null);
    setLoadingFilePath(null);
    setLockfileActiveIndex(0);

    window.requestAnimationFrame(() => {
      searchInputRef.current?.focus();
    });
  }, []);

  const handleSelectRepo = useCallback(
    async (repo: GitHubRepoSummary) => {
      lockfileAbortRef.current?.abort();
      fetchFileAbortRef.current?.abort();
      fetchFileAbortRef.current = null;

      const controller = new AbortController();
      lockfileAbortRef.current = controller;

      setSelectedRepo(repo);
      setLockfiles([]);
      setLockfileError(null);
      setIsLoadingLockfiles(true);
      setLoadingFilePath(null);
      setLockfileActiveIndex(0);

      window.requestAnimationFrame(() => {
        dialogPanelRef.current?.focus();
      });

      try {
        const client = createGitHubClient({
          token,
          fetchImpl,
          signal: controller.signal,
        });
        const hits = await client.findLockfiles(
          repo.fullName,
          repo.defaultBranch,
        );
        if (controller.signal.aborted) return;
        setLockfiles(hits);
      } catch (err: unknown) {
        if (isGitHubAbortError(err, controller.signal)) return;
        setLockfileError(toGitHubErrorInfo(err));
      } finally {
        if (lockfileAbortRef.current === controller) {
          lockfileAbortRef.current = null;
          setIsLoadingLockfiles(false);
        }
      }
    },
    [fetchImpl, token],
  );

  const handleSelectLockfile = useCallback(
    async (hit: GitHubLockfileHit) => {
      if (!selectedRepo || loadingFilePath !== null) return;

      fetchFileAbortRef.current?.abort();
      const controller = new AbortController();
      fetchFileAbortRef.current = controller;

      setLoadingFilePath(hit.path);
      setLockfileError(null);

      try {
        const client = createGitHubClient({
          token,
          fetchImpl,
          signal: controller.signal,
        });
        const fetched = await client.fetchLockfile(
          selectedRepo.fullName,
          hit.path,
          selectedRepo.defaultBranch,
        );
        if (controller.signal.aborted) return;
        const label = `${selectedRepo.fullName} (${selectedRepo.defaultBranch}/${hit.path})`;
        onSelectLockfile(fetched.content, fetched.filename, label);
      } catch (err: unknown) {
        if (isGitHubAbortError(err, controller.signal)) return;
        setLockfileError(toGitHubErrorInfo(err));
      } finally {
        if (fetchFileAbortRef.current === controller) {
          fetchFileAbortRef.current = null;
          setLoadingFilePath(null);
        }
      }
    },
    [fetchImpl, loadingFilePath, onSelectLockfile, selectedRepo, token],
  );

  // Keyboard navigation: ArrowUp, ArrowDown, Enter, Escape (capture phase to step back before App closes)
  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing) return;

      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopImmediatePropagation();
        if (selectedRepo !== null) {
          handleBackToRepos();
        } else {
          onClose();
        }
        return;
      }

      if (selectedRepo === null) {
        if (event.key === 'ArrowDown') {
          if (visibleRepos.length === 0) return;
          event.preventDefault();
          setRepoActiveIndex((prev) => (prev + 1) % visibleRepos.length);
          return;
        }
        if (event.key === 'ArrowUp') {
          if (visibleRepos.length === 0) return;
          event.preventDefault();
          setRepoActiveIndex(
            (prev) => (prev - 1 + visibleRepos.length) % visibleRepos.length,
          );
          return;
        }
        if (event.key === 'Enter') {
          const target = event.target as HTMLElement | null;
          if (target?.tagName === 'BUTTON' || target?.tagName === 'A') return;
          const chosen = visibleRepos[repoActiveIndex];
          if (chosen) {
            event.preventDefault();
            void handleSelectRepo(chosen);
          }
        }
      } else {
        if (event.key === 'ArrowDown') {
          if (lockfiles.length === 0) return;
          event.preventDefault();
          setLockfileActiveIndex((prev) => (prev + 1) % lockfiles.length);
          return;
        }
        if (event.key === 'ArrowUp') {
          if (lockfiles.length === 0) return;
          event.preventDefault();
          setLockfileActiveIndex(
            (prev) => (prev - 1 + lockfiles.length) % lockfiles.length,
          );
          return;
        }
        if (event.key === 'Enter') {
          const target = event.target as HTMLElement | null;
          if (target?.tagName === 'BUTTON' || target?.tagName === 'A') return;
          const chosen = lockfiles[lockfileActiveIndex];
          if (chosen && loadingFilePath === null) {
            event.preventDefault();
            void handleSelectLockfile(chosen);
          }
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown, true);
    return () => window.removeEventListener('keydown', handleKeyDown, true);
  }, [
    handleBackToRepos,
    handleSelectLockfile,
    handleSelectRepo,
    isOpen,
    loadingFilePath,
    lockfileActiveIndex,
    lockfiles,
    onClose,
    repoActiveIndex,
    selectedRepo,
    visibleRepos,
  ]);

  if (!isOpen) return null;

  const activeRepoError = scope === 'mine' ? reposError : publicError;
  const activeRepoLoading =
    scope === 'mine' ? isLoadingRepos : isSearchingPublic;
  const trimmedQuery = query.trim();

  const renderErrorBox = (error: GitHubErrorInfo) => (
    <div
      role="alert"
      className="m-3 flex flex-col gap-2.5 rounded-[8px] border border-[#dc4c64]/30 bg-[#181014] p-3.5 text-xs text-[#f18f9f] sm:flex-row sm:items-start sm:justify-between"
    >
      <div className="flex min-w-0 items-start gap-2">
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#dc4c64]" />
        <p className="min-w-0 break-words leading-relaxed">
          {formatGitHubError(error, t, locale)}
        </p>
      </div>
      {error.kind === 'unauthorized' && (
        <button
          type="button"
          onClick={onUnauthorized}
          className="inline-flex h-7 shrink-0 items-center justify-center rounded-[6px] border border-[#dc4c64]/40 bg-[#dc4c64]/15 px-2.5 text-[11px] font-medium text-[#f8b4bf] transition hover:bg-[#dc4c64]/25"
        >
          {t.github.reconnectButton}
        </button>
      )}
    </div>
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t.github.pickerDialogAria}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#090a0d]/80 px-3 pt-[8vh] backdrop-blur-sm sm:px-4 sm:pt-[10vh]"
    >
      <div
        ref={dialogPanelRef}
        tabIndex={-1}
        className="animate-lp-fade-up flex max-h-[82vh] w-full max-w-2xl flex-col overflow-hidden rounded-[8px] border border-white/[0.12] bg-[#13161d] shadow-xl shadow-black/60 focus:outline-none"
      >
        {/* Modal Header */}
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-white/[0.08] px-4 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <FolderGit2 className="h-4 w-4 shrink-0 text-[#9ca3af]" />
            <h2 className="truncate font-display text-sm font-semibold tracking-tight text-[#f3f4f6]">
              {t.github.pickerTitle}
            </h2>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              onClick={onOpenAccount}
              aria-label={t.github.accountButtonAria}
              title={`@${user.login}`}
              className="inline-flex h-7 items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#0e1015] px-1.5 text-xs text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] sm:px-2"
            >
              <GitHubAvatar user={user} size="sm" />
              <span className="hidden max-w-[120px] truncate font-mono text-[11px] sm:inline">
                @{user.login}
              </span>
            </button>

            {selectedRepo === null && scope === 'mine' && (
              <button
                type="button"
                disabled={isLoadingRepos}
                onClick={() => void onLoadRepos(true)}
                aria-label={t.github.refreshAria}
                title={t.github.refreshTitle}
                className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#0e1015] text-[#9ca3af] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:opacity-45"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isLoadingRepos ? 'animate-spin text-[#26b5a4]' : ''}`}
                />
              </button>
            )}

            <button
              type="button"
              onClick={onDisconnect}
              aria-label={t.header.githubDisconnect}
              title={t.header.githubDisconnect}
              className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#0e1015] text-[#9ca3af] transition hover:border-[#dc4c64]/35 hover:bg-[#dc4c64]/10 hover:text-[#f18f9f]"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              onClick={onClose}
              aria-label={t.github.pickerCloseAria}
              className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {selectedRepo === null ? (
          <>
            {/* Scope Toggle + Live Search */}
            <div className="flex shrink-0 flex-col gap-2.5 border-b border-white/[0.08] bg-[#0e1015]/60 px-4 py-3 sm:flex-row sm:items-center">
              <div
                role="group"
                aria-label={t.github.scopeGroupAria}
                className="inline-flex h-8 shrink-0 items-center self-start rounded-[6px] border border-white/[0.08] bg-[#0e1015] p-0.5 sm:self-auto"
              >
                <button
                  type="button"
                  aria-pressed={scope === 'mine'}
                  onClick={() => setScope('mine')}
                  className={`inline-flex h-full items-center gap-1.5 rounded-[4px] px-2.5 text-xs font-medium transition ${
                    scope === 'mine'
                      ? 'bg-[#222733] text-[#f3f4f6]'
                      : 'text-[#9ca3af] hover:text-[#f3f4f6]'
                  }`}
                >
                  <Lock className="h-3 w-3" />
                  <span>{t.github.scopeMine}</span>
                </button>
                <button
                  type="button"
                  aria-pressed={scope === 'public'}
                  onClick={() => setScope('public')}
                  className={`inline-flex h-full items-center gap-1.5 rounded-[4px] px-2.5 text-xs font-medium transition ${
                    scope === 'public'
                      ? 'bg-[#222733] text-[#f3f4f6]'
                      : 'text-[#9ca3af] hover:text-[#f3f4f6]'
                  }`}
                >
                  <Globe className="h-3 w-3" />
                  <span>{t.github.scopePublic}</span>
                </button>
              </div>

              <div className="relative min-w-0 flex-1">
                {scope === 'public' && isSearchingPublic ? (
                  <Loader2 className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 animate-spin text-[#26b5a4]" />
                ) : (
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#717887]" />
                )}
                <input
                  ref={searchInputRef}
                  type="text"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder={
                    scope === 'mine'
                      ? t.github.searchMinePlaceholder
                      : t.github.searchPublicPlaceholder
                  }
                  aria-label={t.github.searchAria}
                  data-focus-ring="inset"
                  className="h-8 w-full rounded-[6px] border border-white/[0.1] bg-[#0e1015] pl-8 pr-8 text-xs text-[#f3f4f6] placeholder:text-[#717887] transition hover:border-white/[0.16] focus:border-[#26b5a4]"
                />
                {query.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setQuery('');
                      searchInputRef.current?.focus();
                    }}
                    aria-label={t.github.searchClearAria}
                    className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded-[4px] p-1 text-[#717887] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            </div>

            {/* Repository List */}
            <div className="min-h-[240px] flex-1 overflow-y-auto">
              {activeRepoError ? (
                renderErrorBox(activeRepoError)
              ) : activeRepoLoading && visibleRepos.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2.5 px-6 py-14 text-center">
                  <Loader2 className="h-5 w-5 animate-spin text-[#26b5a4]" />
                  <p className="text-xs text-[#9ca3af]">
                    {scope === 'mine'
                      ? t.github.loadingRepos
                      : t.github.searchingRepos}
                  </p>
                </div>
              ) : scope === 'public' && !trimmedQuery ? (
                <div className="px-6 py-14 text-center text-xs text-[#717887]">
                  {t.github.publicSearchPrompt}
                </div>
              ) : visibleRepos.length === 0 ? (
                <div className="px-6 py-14 text-center">
                  <p className="text-xs font-medium text-[#f3f4f6]">
                    {scope === 'mine'
                      ? trimmedQuery
                        ? t.github.emptyMineTitle
                        : t.github.emptyMineNoneTitle
                      : hasSearchedPublic
                        ? t.github.emptyPublicTitle
                        : t.github.publicSearchPrompt}
                  </p>
                  <p className="mx-auto mt-1 max-w-sm text-xs leading-relaxed text-[#717887]">
                    {scope === 'mine'
                      ? trimmedQuery
                        ? t.github.emptyMineBody
                        : isAppSession && appInstallUrl && hasLoadedRepos
                          ? t.github.emptyAppNoneBody
                          : t.github.emptyMineNoneBody
                      : hasSearchedPublic
                        ? t.github.emptyPublicBody
                        : ''}
                  </p>
                  {scope === 'mine' &&
                    !trimmedQuery &&
                    hasLoadedRepos &&
                    isAppSession &&
                    appInstallUrl && (
                      <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                        <a
                          href={appInstallUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex h-8 items-center gap-1.5 rounded-[6px] bg-[#f3f4f6] px-3.5 text-xs font-semibold text-[#090a0d] transition hover:bg-white"
                        >
                          <span>{t.github.grantAccessButton}</span>
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                        <button
                          type="button"
                          disabled={isLoadingRepos}
                          onClick={() => void onLoadRepos(true)}
                          className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#191d26] px-3 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:text-[#f3f4f6] disabled:opacity-45"
                        >
                          <RefreshCw
                            className={`h-3 w-3 shrink-0 ${isLoadingRepos ? 'animate-spin text-[#26b5a4]' : ''}`}
                          />
                          <span>{t.github.reloadReposButton}</span>
                        </button>
                      </div>
                    )}
                </div>
              ) : (
                <div className="p-1.5">
                  {visibleRepos.map((repo, idx) => {
                    const isSelected = idx === repoActiveIndex;
                    const pushedDate = formatPushedDate(repo.pushedAt, locale);

                    return (
                      <button
                        key={repo.fullName}
                        ref={(el) => {
                          repoItemRefs.current[idx] = el;
                        }}
                        type="button"
                        onMouseEnter={() => setRepoActiveIndex(idx)}
                        onClick={() => void handleSelectRepo(repo)}
                        className={`flex w-full flex-col gap-1 rounded-[6px] px-3 py-2.5 text-left transition sm:flex-row sm:items-center sm:justify-between sm:gap-4 ${
                          isSelected
                            ? 'bg-[#191d26] text-[#f3f4f6]'
                            : 'text-[#d1d5db] hover:bg-white/[0.04]'
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="truncate font-mono text-xs font-medium text-[#f3f4f6]">
                              {repo.fullName}
                            </span>
                            {repo.private && (
                              <Badge tone="neutral">
                                {t.github.privateBadge}
                              </Badge>
                            )}
                          </div>
                          {repo.description && (
                            <p className="mt-0.5 truncate text-[11px] text-[#9ca3af]">
                              {repo.description}
                            </p>
                          )}
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-[#717887] sm:flex-col sm:items-end">
                          <span className="inline-flex max-w-[160px] items-center gap-1 font-mono">
                            <GitBranch className="h-3 w-3 shrink-0" />
                            <span className="truncate">{repo.defaultBranch}</span>
                          </span>
                          {pushedDate && (
                            <span className="whitespace-nowrap">
                              {t.github.updatedLabel(pushedDate)}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        ) : (
          <>
            {/* Lockfile Step Sub-header */}
            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0e1015]/60 px-4 py-2.5">
              <button
                type="button"
                onClick={handleBackToRepos}
                className="inline-flex h-7 items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6]"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                <span>{t.github.backToRepos}</span>
              </button>

              <div className="flex min-w-0 items-center gap-2">
                <span className="truncate font-mono text-xs font-medium text-[#f3f4f6]">
                  {selectedRepo.fullName}
                </span>
                {selectedRepo.private && (
                  <Badge tone="neutral">{t.github.privateBadge}</Badge>
                )}
                <Badge tone="neutral" mono>
                  {selectedRepo.defaultBranch}
                </Badge>
              </div>
            </div>

            {/* Lockfile List */}
            <div className="min-h-[240px] flex-1 overflow-y-auto">
              {lockfileError && renderErrorBox(lockfileError)}

              {isLoadingLockfiles ? (
                <div className="flex flex-col items-center justify-center gap-2.5 px-6 py-14 text-center">
                  <Loader2 className="h-5 w-5 animate-spin text-[#26b5a4]" />
                  <p className="text-xs text-[#9ca3af]">
                    {t.github.loadingLockfiles}
                  </p>
                </div>
              ) : lockfiles.length === 0 && !lockfileError ? (
                <div className="px-6 py-14 text-center">
                  <p className="text-xs font-medium text-[#f3f4f6]">
                    {t.github.emptyLockfilesTitle}
                  </p>
                  <p className="mx-auto mt-1 max-w-sm text-xs leading-relaxed text-[#717887]">
                    {t.github.emptyLockfilesBody}
                  </p>
                </div>
              ) : (
                <div className="p-1.5">
                  {lockfiles.map((hit, idx) => {
                    const isSelected = idx === lockfileActiveIndex;
                    const isFetchingThis = loadingFilePath === hit.path;

                    return (
                      <button
                        key={hit.path}
                        ref={(el) => {
                          lockfileItemRefs.current[idx] = el;
                        }}
                        type="button"
                        disabled={loadingFilePath !== null}
                        onMouseEnter={() => setLockfileActiveIndex(idx)}
                        onClick={() => void handleSelectLockfile(hit)}
                        className={`flex w-full items-center justify-between gap-3 rounded-[6px] px-3 py-2.5 text-left transition disabled:cursor-not-allowed disabled:opacity-60 ${
                          isSelected
                            ? 'bg-[#191d26] text-[#f3f4f6]'
                            : 'text-[#d1d5db] hover:bg-white/[0.04]'
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#0e1015]">
                            {isFetchingThis ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#26b5a4]" />
                            ) : (
                              <FileCode2 className="h-3.5 w-3.5 text-[#9ca3af]" />
                            )}
                          </span>
                          <div className="min-w-0">
                            <p className="truncate font-mono text-xs font-medium text-[#f3f4f6]">
                              {hit.path}
                            </p>
                            {isFetchingThis && (
                              <p className="truncate text-[11px] text-[#62d4c5]">
                                {t.github.loadingFile(hit.path)}
                              </p>
                            )}
                          </div>
                        </div>

                        <Badge tone="neutral" mono>
                          {hit.filename}
                        </Badge>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}

        {/* Footer */}
        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-white/[0.08] bg-[#0e1015] px-4 py-2 text-[11px] text-[#717887]">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="inline-flex items-center gap-1.5">
              <kbd className="rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                ↑↓
              </kbd>
              <span>{t.github.footerNavigate}</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <kbd className="rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                ↵
              </kbd>
              <span>{t.github.footerSelect}</span>
            </span>
            {selectedRepo !== null && (
              <span className="inline-flex items-center gap-1.5">
                <kbd className="rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                  Esc
                </kbd>
                <span>{t.github.footerBack}</span>
              </span>
            )}
          </div>
          <span className="shrink-0 tabular">
            {selectedRepo === null
              ? t.github.reposCount(visibleRepos.length)
              : t.github.lockfilesFoundCount(lockfiles.length)}
          </span>
        </div>
      </div>
    </div>
  );
}
