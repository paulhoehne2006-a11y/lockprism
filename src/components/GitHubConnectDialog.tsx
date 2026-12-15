import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  FolderGit2,
  Github,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  X,
} from 'lucide-react';
import type { GitHubUser } from '../core/github';
import { useT } from '../i18n';
import { safeHttpUrl } from './uiHelpers';
import {
  formatGitHubError,
  type GitHubErrorInfo,
} from './useGitHubSession';

const GITHUB_NEW_PAT_URL = 'https://github.com/settings/personal-access-tokens/new';

export interface GitHubAvatarProps {
  user: Pick<GitHubUser, 'login' | 'avatarUrl'>;
  size?: 'sm' | 'md';
  className?: string;
}

export function GitHubAvatar({
  user,
  size = 'sm',
  className = '',
}: GitHubAvatarProps) {
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
  }, [user.avatarUrl]);

  const sizeClass =
    size === 'md' ? 'h-9 w-9 text-xs' : 'h-[18px] w-[18px] text-[10px]';
  const resolvedUrl = user.avatarUrl ? safeHttpUrl(user.avatarUrl) : '#';
  const initial = (user.login.trim().slice(0, 1) || '?').toUpperCase();

  if (resolvedUrl !== '#' && !imgFailed) {
    return (
      <img
        src={resolvedUrl}
        alt=""
        aria-hidden="true"
        referrerPolicy="no-referrer"
        onError={() => setImgFailed(true)}
        className={`shrink-0 rounded-full border border-white/[0.12] bg-[#191d26] object-cover ${sizeClass} ${className}`}
      />
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center rounded-full border border-[#26b5a4]/30 bg-[#26b5a4]/12 font-semibold leading-none text-[#62d4c5] ${sizeClass} ${className}`}
    >
      {initial}
    </span>
  );
}

export interface GitHubConnectDialogProps {
  isOpen: boolean;
  onClose: () => void;
  user: GitHubUser | null;
  isConnecting: boolean;
  authError: GitHubErrorInfo | null;
  onClearAuthError: () => void;
  onConnect: (rawToken: string) => Promise<GitHubUser>;
  onDisconnect: () => void;
  onConnected?: (user: GitHubUser) => void;
  onOpenRepoPicker?: () => void;
  isOAuthEnabled?: boolean;
  isExchangingOAuth?: boolean;
  onStartOAuthSignIn?: () => void;
  initialShowToken?: boolean;
  appInstallUrl?: string | null;
}

export function GitHubConnectDialog({
  isOpen,
  onClose,
  user,
  isConnecting,
  authError,
  onClearAuthError,
  onConnect,
  onDisconnect,
  onConnected,
  onOpenRepoPicker,
  isOAuthEnabled = false,
  isExchangingOAuth = false,
  onStartOAuthSignIn,
  initialShowToken = false,
  appInstallUrl = null,
}: GitHubConnectDialogProps) {
  const { t, locale } = useT();
  const [tokenInput, setTokenInput] = useState('');
  const [showTokenForm, setShowTokenForm] = useState<boolean>(
    () => !isOAuthEnabled || initialShowToken || Boolean(authError),
  );
  const wasOpenRef = useRef(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const oauthAvailable = Boolean(isOAuthEnabled && onStartOAuthSignIn);

  const handleClose = useCallback(() => {
    setTokenInput('');
    onClearAuthError();
    onClose();
  }, [onClearAuthError, onClose]);

  useEffect(() => {
    const justOpened = isOpen && !wasOpenRef.current;
    wasOpenRef.current = isOpen;

    if (!isOpen) {
      setTokenInput('');
      return;
    }
    if (justOpened) {
      setShowTokenForm(!oauthAvailable || initialShowToken || Boolean(authError));
    } else if (!oauthAvailable || authError) {
      setShowTokenForm(true);
    }
  }, [authError, initialShowToken, isOpen, oauthAvailable]);

  useEffect(() => {
    if (!isOpen || user || (oauthAvailable && !showTokenForm)) {
      return undefined;
    }
    const raf = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [isOpen, oauthAvailable, showTokenForm, user]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopImmediatePropagation();
        handleClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown, true);
    return () => window.removeEventListener('keydown', handleKeyDown, true);
  }, [handleClose, isOpen]);

  if (!isOpen) return null;

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (isConnecting) return;
    try {
      const viewer = await onConnect(tokenInput);
      setTokenInput('');
      onConnected?.(viewer);
    } catch {
      // Error is exposed via authError from useGitHubSession
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t.github.connectDialogAria}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) handleClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#090a0d]/80 px-4 py-6 backdrop-blur-sm"
    >
      <div className="animate-lp-fade-up w-full max-w-md overflow-hidden rounded-[8px] border border-white/[0.12] bg-[#13161d] shadow-xl shadow-black/60">
        <div className="flex items-center justify-between gap-3 border-b border-white/[0.08] px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-2">
            <KeyRound className="h-4 w-4 shrink-0 text-[#9ca3af]" />
            <h2 className="truncate font-display text-sm font-semibold tracking-tight text-[#f3f4f6]">
              {user ? t.github.connectedTitle : t.github.connectTitle}
            </h2>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label={t.github.closeAria}
            className="rounded-[6px] p-1 text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5">
          {user ? (
            <>
              <div className="flex items-center gap-3 rounded-[8px] border border-white/[0.08] bg-[#0e1015] p-3.5">
                <GitHubAvatar user={user} size="md" />
                <div className="min-w-0 flex-1">
                  {user.name ? (
                    <>
                      <p className="truncate text-sm font-medium text-[#f3f4f6]">
                        {user.name}
                      </p>
                      <p className="truncate font-mono text-xs text-[#9ca3af]">
                        @{user.login}
                      </p>
                    </>
                  ) : (
                    <>
                      <p className="truncate font-mono text-sm font-medium text-[#f3f4f6]">
                        @{user.login}
                      </p>
                      <p className="truncate text-xs text-[#717887]">
                        {t.github.connectedAs(user.login)}
                      </p>
                    </>
                  )}
                </div>
              </div>

              <p className="flex items-start gap-2 text-xs leading-relaxed text-[#9ca3af]">
                <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                <span>{t.github.storageNote}</span>
              </p>

              {appInstallUrl && (
                <a
                  href={appInstallUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#0e1015] px-3 text-xs font-medium text-[#62d4c5] transition hover:border-[#26b5a4]/40 hover:bg-[#191d26]"
                >
                  <span>{t.github.manageAccessLink}</span>
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              )}

              <div className="flex flex-col gap-2 pt-1 sm:flex-row sm:items-center sm:justify-end">
                <button
                  type="button"
                  onClick={onDisconnect}
                  className="inline-flex h-9 items-center justify-center gap-1.5 rounded-[6px] border border-[#dc4c64]/30 bg-[#dc4c64]/10 px-3.5 text-xs font-medium text-[#f18f9f] transition hover:bg-[#dc4c64]/18"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span>{t.github.disconnectButton}</span>
                </button>
                {onOpenRepoPicker && (
                  <button
                    type="button"
                    onClick={() => {
                      handleClose();
                      onOpenRepoPicker();
                    }}
                    className="inline-flex h-9 items-center justify-center gap-1.5 rounded-[6px] bg-[#f3f4f6] px-4 text-xs font-semibold text-[#090a0d] transition hover:bg-white"
                  >
                    <FolderGit2 className="h-3.5 w-3.5" />
                    <span>{t.github.openPickerButton}</span>
                  </button>
                )}
              </div>
            </>
          ) : (
            <>
              {oauthAvailable && (
                <div className="space-y-3">
                  <button
                    type="button"
                    disabled={isExchangingOAuth || isConnecting}
                    onClick={onStartOAuthSignIn}
                    className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-[6px] bg-[#f3f4f6] px-4 text-xs font-semibold text-[#090a0d] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-55"
                  >
                    {isExchangingOAuth ? (
                      <>
                        <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
                        <span>{t.github.signingInWithGitHub}</span>
                      </>
                    ) : (
                      <>
                        <Github className="h-4 w-4 shrink-0" />
                        <span>{t.github.signInWithGitHub}</span>
                      </>
                    )}
                  </button>
                  <p className="text-xs leading-relaxed text-[#9ca3af]">
                    {t.github.signInDescription}
                  </p>
                  <p className="flex items-start gap-2 text-[11px] leading-relaxed text-[#717887]">
                    <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                    <span>{t.github.storageNote}</span>
                  </p>

                  <div className="border-t border-white/[0.08] pt-3">
                    <button
                      type="button"
                      aria-expanded={showTokenForm}
                      aria-controls="github-pat-section"
                      onClick={() => setShowTokenForm((prev) => !prev)}
                      className="inline-flex items-center gap-1.5 rounded-[4px] text-xs font-medium text-[#9ca3af] transition hover:text-[#f3f4f6]"
                    >
                      {showTokenForm ? (
                        <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                      )}
                      <span>{t.github.advancedUseToken}</span>
                    </button>
                  </div>
                </div>
              )}

              {(!oauthAvailable || showTokenForm) && (
                <div id="github-pat-section" className="space-y-3.5">
                  <form onSubmit={(event) => void handleSubmit(event)} className="space-y-3">
                    <div className="space-y-1.5">
                      <label
                        htmlFor="github-pat-input"
                        className="block text-xs font-medium text-[#d1d5db]"
                      >
                        {t.github.tokenLabel}
                      </label>
                      <input
                        ref={inputRef}
                        id="github-pat-input"
                        type="password"
                        autoComplete="off"
                        spellCheck={false}
                        value={tokenInput}
                        onChange={(event) => {
                          setTokenInput(event.target.value);
                          if (authError) onClearAuthError();
                        }}
                        placeholder={t.github.tokenPlaceholder}
                        aria-label={t.github.tokenAria}
                        data-focus-ring="inset"
                        disabled={isConnecting || isExchangingOAuth}
                        className="h-9 w-full rounded-[6px] border border-white/[0.1] bg-[#0e1015] px-3 font-mono text-xs text-[#f3f4f6] placeholder:text-[#717887] transition hover:border-white/[0.16] focus:border-[#26b5a4] disabled:opacity-50"
                      />
                    </div>

                    {authError && (
                      <div
                        role="alert"
                        className="flex items-start gap-2 rounded-[8px] border border-[#dc4c64]/30 bg-[#181014] px-3 py-2.5 text-xs text-[#f18f9f]"
                      >
                        <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#dc4c64]" />
                        <span className="min-w-0 flex-1 break-words leading-relaxed">
                          {formatGitHubError(authError, t, locale)}
                        </span>
                      </div>
                    )}

                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-end">
                      <button
                        type="button"
                        onClick={handleClose}
                        disabled={isConnecting}
                        className="inline-flex h-9 items-center justify-center rounded-[6px] border border-white/[0.1] bg-[#191d26] px-3.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:text-[#f3f4f6] disabled:opacity-50"
                      >
                        {t.common.cancel}
                      </button>
                      <button
                        type="submit"
                        disabled={isConnecting || isExchangingOAuth || tokenInput.trim().length === 0}
                        className={`inline-flex h-9 items-center justify-center gap-1.5 rounded-[6px] px-4 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-45 ${
                          oauthAvailable
                            ? 'border border-white/[0.12] bg-[#191d26] text-[#f3f4f6] hover:border-white/[0.22] hover:bg-[#222733]'
                            : 'bg-[#f3f4f6] text-[#090a0d] hover:bg-white'
                        }`}
                      >
                        {isConnecting ? (
                          <>
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            <span>{t.github.connectingButton}</span>
                          </>
                        ) : (
                          <span>{t.github.connectButton}</span>
                        )}
                      </button>
                    </div>
                  </form>

                  <div className="space-y-2.5 rounded-[8px] border border-white/[0.08] bg-[#0e1015] p-3.5">
                    <p className="text-xs font-medium text-[#f3f4f6]">
                      {t.github.permissionsTitle}
                    </p>
                    <p className="text-xs leading-relaxed text-[#9ca3af]">
                      {t.github.permissionsBody}
                    </p>
                    <a
                      href={GITHUB_NEW_PAT_URL}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-3 text-xs font-medium text-[#62d4c5] transition hover:border-[#26b5a4]/40 hover:bg-[#191d26]"
                    >
                      <span>{t.github.createTokenLink}</span>
                      <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                  </div>

                  {!oauthAvailable && (
                    <p className="flex items-start gap-2 text-[11px] leading-relaxed text-[#717887]">
                      <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                      <span>{t.github.storageNote}</span>
                    </p>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
