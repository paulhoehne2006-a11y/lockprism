import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  FileCheck2,
  FileCode2,
  FolderGit2,
  GitBranch,
  GitCompareArrows,
  Github,
  KeyRound,
  Loader2,
  Lock,
  Route,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import type { GitHubUser } from '../core/github';
import { useT } from '../i18n';
import { Badge } from './Badge';

export type DemoKind = 'npm' | 'pnpm' | 'cargo';

export interface WelcomeStageProps {
  isAnalyzing: boolean;
  isFetchingGitHub: boolean;
  errorMessage: string | null;
  onDismissError: () => void;
  onFileSelected: (file: File) => void;
  onLoadDemo: (kind: DemoKind) => void;
  onLoadGitHub: (repoInput: string) => void;
  onOpenDiffDemo: () => void;
  githubUser: GitHubUser | null;
  onOpenGitHub: () => void;
  isGitHubOAuthEnabled?: boolean;
  isExchangingGitHubOAuth?: boolean;
  onStartGitHubOAuth?: () => void;
  onOpenGitHubToken?: () => void;
}

export function WelcomeStage({
  isAnalyzing,
  isFetchingGitHub,
  errorMessage,
  onDismissError,
  onFileSelected,
  onLoadDemo,
  onLoadGitHub,
  onOpenDiffDemo,
  githubUser,
  onOpenGitHub,
  isGitHubOAuthEnabled = false,
  isExchangingGitHubOAuth = false,
  onStartGitHubOAuth,
  onOpenGitHubToken,
}: WelcomeStageProps) {
  const { t } = useT();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [repoInput, setRepoInput] = useState('');

  const handleDragOver = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    if (event.currentTarget.contains(event.relatedTarget as Node | null)) {
      return;
    }
    setIsDragging(false);
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      onFileSelected(file);
    }
  };

  const handleGitHubSubmit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = repoInput.trim();
    if (!trimmed || isFetchingGitHub || isAnalyzing) return;
    onLoadGitHub(trimmed);
  };

  const busy = isAnalyzing || isFetchingGitHub;

  const steps = [
    {
      index: '01',
      icon: FileCode2,
      title: t.welcome.steps.parseTitle,
      description: t.welcome.steps.parseDesc,
    },
    {
      index: '02',
      icon: Route,
      title: t.welcome.steps.pathsTitle,
      description: t.welcome.steps.pathsDesc,
    },
    {
      index: '03',
      icon: ShieldAlert,
      title: t.welcome.steps.scoringTitle,
      description: t.welcome.steps.scoringDesc,
    },
    {
      index: '04',
      icon: FileCheck2,
      title: t.welcome.steps.exportTitle,
      description: t.welcome.steps.exportDesc,
    },
  ];

  return (
    <section
      aria-label={t.welcome.sectionAria}
      className="mx-auto flex min-h-full w-full max-w-[1040px] flex-col justify-center gap-12 px-4 py-10 sm:px-6 sm:py-12 lg:gap-14 lg:px-8 lg:py-14"
    >
      {/* Centered Hero + Primary Drop Zone */}
      <div className="mx-auto flex w-full max-w-[660px] flex-col items-center text-center">
        <p className="text-xs font-medium text-[#9ca3af]">{t.welcome.eyebrow}</p>

        <h1 className="mt-3 font-display text-[30px] font-semibold leading-[1.1] tracking-[-0.03em] text-[#f3f4f6] sm:text-[40px] lg:text-[44px]">
          {t.welcome.headline}
        </h1>

        <p className="mt-3.5 max-w-[560px] text-sm leading-relaxed text-[#9ca3af] sm:text-[15px]">
          {t.welcome.subline}
        </p>

        {errorMessage && (
          <div
            role="alert"
            className="mt-6 flex w-full items-start gap-2.5 rounded-[8px] border border-[#dc4c64]/30 bg-[#181014] px-3.5 py-2.5 text-left text-xs"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#dc4c64]" />
            <div className="min-w-0 flex-1">
              <p className="font-medium text-[#f18f9f]">{t.welcome.errorTitle}</p>
              <p className="mt-0.5 break-words text-[#d1d5db]">{errorMessage}</p>
            </div>
            <button
              type="button"
              onClick={onDismissError}
              aria-label={t.welcome.dismissErrorAria}
              className="rounded-[6px] p-1 text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Primary Upload / Drop Zone */}
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`mt-8 w-full rounded-[8px] border border-dashed px-6 py-9 transition sm:px-10 sm:py-11 ${
            isDragging
              ? 'border-[#26b5a4] bg-[#131d1d]'
              : 'border-white/[0.15] bg-[#13161d] hover:border-white/[0.24]'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.yaml,.yml,.lock"
            aria-label={t.welcome.fileInputAria}
            className="sr-only"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                onFileSelected(file);
                e.target.value = '';
              }
            }}
          />

          <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-[6px] border border-white/[0.1] bg-[#0e1015] text-[#f3f4f6]">
            {isAnalyzing ? (
              <Loader2 className="h-5 w-5 animate-spin text-[#26b5a4]" />
            ) : (
              <Upload className="h-5 w-5 text-[#9ca3af]" />
            )}
          </div>

          <p className="mt-4 text-sm font-medium text-[#f3f4f6]">
            {isAnalyzing
              ? t.welcome.dropBusyTitle
              : isDragging
                ? t.welcome.dropActiveTitle
                : t.welcome.dropTitle}
          </p>

          <p className="mt-1.5 font-mono text-xs text-[#717887]">
            {t.welcome.dropFormats}
          </p>

          <div className="mt-5">
            <button
              type="button"
              disabled={busy}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex h-9 items-center justify-center gap-2 rounded-[6px] bg-[#f3f4f6] px-4 text-xs font-semibold text-[#090a0d] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{t.welcome.selectButton}</span>
            </button>
          </div>
        </div>

        {/* Secondary Actions: GitHub Card & Example Lockfiles */}
        <div className="mt-5 w-full space-y-4">
          <div className="w-full rounded-[8px] border border-white/[0.08] bg-[#0e1015] p-4 text-left">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#13161d] text-[#9ca3af]">
                  <GitBranch className="h-3.5 w-3.5" />
                </span>
                <span className="text-xs font-medium text-[#f3f4f6]">
                  {t.welcome.githubCardTitle}
                </span>
              </div>
              {githubUser && (
                <Badge tone="accent" mono className="max-w-[180px] overflow-hidden">
                  <span className="truncate">@{githubUser.login}</span>
                </Badge>
              )}
            </div>

            <div className="mt-3.5 space-y-3">
              {/* Option 1: Public raw fetch */}
              <form onSubmit={handleGitHubSubmit} className="space-y-1.5">
                <label
                  htmlFor="welcome-github-repo-input"
                  className="block text-[11px] font-medium text-[#9ca3af]"
                >
                  {t.welcome.githubPasteLabel}
                </label>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <div className="relative min-w-0 flex-1">
                    <GitBranch className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#717887]" />
                    <input
                      id="welcome-github-repo-input"
                      type="text"
                      value={repoInput}
                      onChange={(e) => setRepoInput(e.target.value)}
                      placeholder={t.welcome.githubPlaceholder}
                      aria-label={t.welcome.githubAria}
                      data-focus-ring="inset"
                      disabled={busy}
                      className="h-9 w-full rounded-[6px] border border-white/[0.08] bg-[#13161d] pl-8 pr-3 font-mono text-xs text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] transition hover:border-white/[0.14] focus:border-[#26b5a4] disabled:opacity-50"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy || repoInput.trim().length === 0}
                    className="inline-flex h-9 shrink-0 items-center justify-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-3.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {isFetchingGitHub ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin text-[#26b5a4]" />
                        <span>{t.welcome.githubFetching}</span>
                      </>
                    ) : (
                      <span>{t.welcome.githubButton}</span>
                    )}
                  </button>
                </div>
              </form>

              {/* Option 2: Sign in with GitHub / Connect token / Browse repositories */}
              <div className="space-y-2 border-t border-white/[0.06] pt-3">
                <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-[#d1d5db]">
                      {t.welcome.githubConnectLabel}
                    </p>
                    <p className="mt-0.5 truncate text-[11px] text-[#717887]">
                      {githubUser
                        ? t.welcome.githubConnectedHint(githubUser.login)
                        : isGitHubOAuthEnabled && onStartGitHubOAuth
                          ? t.welcome.githubSignInHint
                          : t.welcome.githubConnectHint}
                    </p>
                  </div>
                  {githubUser ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={onOpenGitHub}
                      className="inline-flex h-9 w-full shrink-0 items-center justify-center gap-1.5 rounded-[6px] border border-[#26b5a4]/35 bg-[#26b5a4]/10 px-3.5 text-xs font-medium text-[#62d4c5] transition hover:border-[#26b5a4]/55 hover:bg-[#26b5a4]/16 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                    >
                      <FolderGit2 className="h-3.5 w-3.5 shrink-0" />
                      <span>{t.welcome.githubBrowseButton}</span>
                    </button>
                  ) : isGitHubOAuthEnabled && onStartGitHubOAuth ? (
                    <button
                      type="button"
                      disabled={busy || isExchangingGitHubOAuth}
                      onClick={onStartGitHubOAuth}
                      className="inline-flex h-9 w-full shrink-0 items-center justify-center gap-2 rounded-[6px] border border-[#26b5a4]/40 bg-[#26b5a4]/12 px-3.5 text-xs font-semibold text-[#62d4c5] transition hover:border-[#26b5a4]/60 hover:bg-[#26b5a4]/18 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                    >
                      {isExchangingGitHubOAuth ? (
                        <>
                          <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                          <span>{t.github.signingInWithGitHub}</span>
                        </>
                      ) : (
                        <>
                          <Github className="h-3.5 w-3.5 shrink-0" />
                          <span>{t.github.signInWithGitHub}</span>
                        </>
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={onOpenGitHub}
                      className="inline-flex h-9 w-full shrink-0 items-center justify-center gap-1.5 rounded-[6px] border border-white/[0.12] bg-[#13161d] px-3.5 text-xs font-medium text-[#f3f4f6] transition hover:border-white/[0.22] hover:bg-[#191d26] disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                    >
                      <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
                      <span>{t.welcome.githubConnectButton}</span>
                    </button>
                  )}
                </div>

                {!githubUser && isGitHubOAuthEnabled && onStartGitHubOAuth && (
                  <div className="flex justify-start sm:justify-end">
                    <button
                      type="button"
                      disabled={busy || isExchangingGitHubOAuth}
                      onClick={onOpenGitHubToken ?? onOpenGitHub}
                      className="rounded-[4px] text-[11px] text-[#717887] underline-offset-2 transition hover:text-[#d1d5db] hover:underline disabled:opacity-50"
                    >
                      {t.github.advancedUseToken}
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-x-2 gap-y-2 text-xs">
            <span className="text-[#9ca3af]">{t.welcome.examplesLabel}:</span>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('npm')}
              className="inline-flex h-7 items-center rounded-[6px] border border-white/[0.08] bg-[#0e1015] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:opacity-50"
            >
              {t.welcome.exampleNpm}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('pnpm')}
              className="inline-flex h-7 items-center rounded-[6px] border border-white/[0.08] bg-[#0e1015] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:opacity-50"
            >
              {t.welcome.examplePnpm}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('cargo')}
              className="inline-flex h-7 items-center rounded-[6px] border border-white/[0.08] bg-[#0e1015] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:opacity-50"
            >
              {t.welcome.exampleCargo}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={onOpenDiffDemo}
              className="inline-flex h-7 items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#0e1015] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:opacity-50"
            >
              <GitCompareArrows className="h-3.5 w-3.5" />
              <span>{t.welcome.exampleDiff}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Lower Half: How It Works + Privacy Guarantee */}
      <div
        aria-label={t.welcome.howItWorksAria}
        className="w-full border-t border-white/[0.08] pt-8 lg:pt-10"
      >
        <div className="mb-5 flex flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between">
          <h2 className="font-display text-base font-semibold tracking-[-0.015em] text-[#f3f4f6]">
            {t.welcome.howItWorksTitle}
          </h2>
          <p className="hidden items-center gap-1.5 text-xs text-[#9ca3af] lg:inline-flex">
            <Lock className="h-3.5 w-3.5 text-[#26b5a4]" />
            <span>{t.welcome.privacyLine}</span>
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
          {steps.map((step) => {
            const Icon = step.icon;
            return (
              <div
                key={step.index}
                className="flex flex-col rounded-[8px] border border-white/[0.08] bg-[#0e1015] p-4"
              >
                <div className="flex items-center justify-between">
                  <span className="flex h-8 w-8 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#13161d] text-[#9ca3af]">
                    <Icon className="h-4 w-4" />
                  </span>
                  <span className="font-mono text-[11px] tabular text-[#717887]">
                    {step.index}
                  </span>
                </div>
                <h3 className="mt-3.5 text-sm font-medium text-[#f3f4f6]">
                  {step.title}
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#9ca3af]">
                  {step.description}
                </p>
              </div>
            );
          })}
        </div>

        <p className="mt-5 flex items-start gap-2 text-xs leading-relaxed text-[#9ca3af] lg:hidden">
          <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
          <span>{t.welcome.privacyLine}</span>
        </p>
      </div>
    </section>
  );
}
