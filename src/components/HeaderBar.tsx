import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Download,
  ExternalLink,
  FileCode2,
  FolderGit2,
  GitBranch,
  GitCompareArrows,
  Github,
  Home,
  Loader2,
  LogOut,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Tags,
  Upload,
  X,
} from 'lucide-react';
import type { GitHubUser } from '../core/github';
import type {
  DependencyGraph,
  DepsDevEnrichmentResult,
  OsvScanProgress,
} from '../core/types';
import type { DepsDevEnrichProgress } from '../core/security/depsDevClient';
import { SUPPORTED_LOCALES, useT } from '../i18n';
import { Badge } from './Badge';
import { BrandMark } from './BrandMark';
import type { WorkspaceViewId } from './CommandPalette';
import type { DemoKind } from './WelcomeStage';
import type { NetworkAuditEntry } from './networkTracker';
import { NetworkAuditPopover } from './NetworkAuditPopover';
import { GitHubAvatar } from './GitHubConnectDialog';

export interface HeaderBarProps {
  graph: DependencyGraph | null;
  sourceLabel: string | null;
  activeView: WorkspaceViewId;
  vulnCount: number;
  hasScannedOsv: boolean;
  isScanningOsv: boolean;
  osvProgress: OsvScanProgress | null;
  isEnrichingDepsDev: boolean;
  depsDevProgress: DepsDevEnrichProgress | null;
  depsDevResult: DepsDevEnrichmentResult | null;
  isAnalyzing: boolean;
  isFetchingGitHub: boolean;
  networkEntries: NetworkAuditEntry[];
  authWorkerHost?: string;
  onClearNetworkLog: () => void;
  onReturnWelcome: () => void;
  onOpenCommandPalette: () => void;
  onNavigateView: (view: WorkspaceViewId) => void;
  onFileSelected: (file: File) => void;
  onLoadDemo: (kind: DemoKind) => void;
  onLoadGitHub: (repoInput: string) => void;
  onStartOsvScan: () => void;
  onAbortOsvScan: () => void;
  onStartDepsDevEnrich: () => void;
  onAbortDepsDevEnrich: () => void;
  onDownloadSbom: () => void;
  onDownloadVex: () => void;
  githubUser: GitHubUser | null;
  onOpenGitHubPicker: () => void;
  onDisconnectGitHub: () => void;
  isGitHubOAuthEnabled?: boolean;
  isExchangingGitHubOAuth?: boolean;
  onStartGitHubOAuth?: () => void;
  githubAppInstallUrl?: string | null;
}

export function HeaderBar({
  graph,
  sourceLabel,
  activeView,
  vulnCount,
  hasScannedOsv,
  isScanningOsv,
  osvProgress,
  isEnrichingDepsDev,
  depsDevProgress,
  depsDevResult,
  isAnalyzing,
  isFetchingGitHub,
  networkEntries,
  authWorkerHost,
  onClearNetworkLog,
  onReturnWelcome,
  onOpenCommandPalette,
  onNavigateView,
  onFileSelected,
  onLoadDemo,
  onLoadGitHub,
  onStartOsvScan,
  onAbortOsvScan,
  onStartDepsDevEnrich,
  onAbortDepsDevEnrich,
  onDownloadSbom,
  onDownloadVex,
  githubUser,
  onOpenGitHubPicker,
  onDisconnectGitHub,
  isGitHubOAuthEnabled = false,
  isExchangingGitHubOAuth = false,
  onStartGitHubOAuth,
  githubAppInstallUrl = null,
}: HeaderBarProps) {
  const { t, locale, setLocale } = useT();
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [githubMenuOpen, setGithubMenuOpen] = useState(false);
  const [repoInput, setRepoInput] = useState('');

  const switcherRef = useRef<HTMLDivElement | null>(null);
  const exportRef = useRef<HTMLDivElement | null>(null);
  const githubMenuRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const hasGraph = Boolean(graph);
  const busyLoading = isAnalyzing || isFetchingGitHub;

  useEffect(() => {
    if (!githubUser) {
      setGithubMenuOpen(false);
    }
  }, [githubUser]);

  useEffect(() => {
    if (!switcherOpen && !exportOpen && !githubMenuOpen) return;

    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (switcherOpen && switcherRef.current && !switcherRef.current.contains(target)) {
        setSwitcherOpen(false);
      }
      if (exportOpen && exportRef.current && !exportRef.current.contains(target)) {
        setExportOpen(false);
      }
      if (
        githubMenuOpen &&
        githubMenuRef.current &&
        !githubMenuRef.current.contains(target)
      ) {
        setGithubMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSwitcherOpen(false);
        setExportOpen(false);
        setGithubMenuOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [exportOpen, githubMenuOpen, switcherOpen]);

  const handleGitHubSubmit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = repoInput.trim();
    if (!trimmed || busyLoading) return;
    setSwitcherOpen(false);
    onLoadGitHub(trimmed);
  };

  const osvProgressLabel = osvProgress
    ? osvProgress.phase === 'querybatch'
      ? t.header.osvBatch(osvProgress.completed, osvProgress.total)
      : osvProgress.phase === 'vulns'
        ? t.header.osvVulns(osvProgress.completed, osvProgress.total)
        : t.header.osvFinalizing
    : t.header.osvScanning;

  const depsCancelLabel = depsDevProgress
    ? t.header.depsCancelLabel(depsDevProgress.completed, depsDevProgress.total)
    : t.header.depsRunning;

  return (
    <header className="sticky top-0 z-30 flex h-12 shrink-0 items-center justify-between gap-1.5 border-b border-white/[0.08] bg-[#0e1015] px-3 sm:gap-2 sm:px-4">
      {/* Left: BrandMark + Lockfile Switcher / Compare */}
      <div className="flex min-w-0 items-center gap-2">
        <button
          type="button"
          onClick={onReturnWelcome}
          title={t.header.brandTitle}
          className="flex shrink-0 items-center gap-2 rounded-[6px] py-1 pr-1 text-left transition hover:opacity-90"
        >
          <BrandMark size={22} className="shrink-0" />
          <span
            className={`text-sm font-semibold tracking-tight text-[#f3f4f6] ${
              hasGraph ? 'hidden sm:inline' : 'inline'
            }`}
          >
            LockPrism
          </span>
        </button>

        {hasGraph && graph ? (
          <div ref={switcherRef} className="relative min-w-0">
            <button
              type="button"
              onClick={() => {
                setExportOpen(false);
                setGithubMenuOpen(false);
                setSwitcherOpen((prev) => !prev);
              }}
              aria-expanded={switcherOpen}
              aria-haspopup="dialog"
              aria-label={t.header.switcherAria}
              title={t.header.switcherTitle}
              className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2 text-xs transition sm:max-w-none ${
                githubUser
                  ? 'max-w-[min(100%,72px)]'
                  : 'max-w-[min(100%,92px)]'
              } ${
                switcherOpen
                  ? 'border-white/[0.18] bg-[#191d26] text-[#f3f4f6]'
                  : 'border-white/[0.08] bg-[#13161d] text-[#f3f4f6] hover:border-white/[0.15] hover:bg-[#191d26]'
              }`}
            >
              <span className="truncate font-mono text-[11px] font-medium sm:max-w-[220px] xl:max-w-[280px]">
                {graph.rootName}
                <span className="hidden text-[#9ca3af] sm:inline">
                  @{graph.rootVersion}
                </span>
              </span>
              <span className="hidden shrink-0 text-[11px] text-[#717887] lg:inline tabular">
                · {t.common.packagesShort(graph.nodes.length)}
              </span>
              <ChevronDown className="h-3 w-3 shrink-0 text-[#717887]" />
            </button>

            {switcherOpen && (
              <div
                role="dialog"
                aria-label={t.header.switcherAria}
                className="animate-lp-fade-up absolute left-0 top-full z-50 mt-2 w-[min(360px,calc(100vw-1.5rem))] rounded-[8px] border border-white/[0.12] bg-[#13161d] p-3.5 shadow-xl shadow-black/60"
              >
                <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-2.5">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-[#f3f4f6]">
                      {t.header.switcherHeading}
                    </p>
                    <p className="truncate font-mono text-[11px] text-[#717887]">
                      {sourceLabel ?? `${graph.rootName}@${graph.rootVersion}`}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSwitcherOpen(false)}
                    aria-label={t.header.switcherCloseAria}
                    className="rounded-[6px] p-1 text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="mt-3 space-y-3">
                  <div>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,.yaml,.yml,.lock,application/json,text/yaml"
                      className="sr-only"
                      aria-label={t.header.uploadAria}
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (file) {
                          setSwitcherOpen(false);
                          onFileSelected(file);
                          e.target.value = '';
                        }
                      }}
                    />
                    <button
                      type="button"
                      disabled={busyLoading}
                      onClick={() => fileInputRef.current?.click()}
                      className="flex h-9 w-full items-center justify-between rounded-[6px] border border-dashed border-white/[0.15] bg-[#0e1015] px-3 text-xs text-[#f3f4f6] transition hover:border-white/[0.26] hover:bg-[#191d26] disabled:opacity-50"
                    >
                      <span className="inline-flex items-center gap-2 font-medium">
                        {isAnalyzing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-[#26b5a4]" />
                        ) : (
                          <Upload className="h-3.5 w-3.5 text-[#9ca3af]" />
                        )}
                        <span>{t.header.uploadButton}</span>
                      </span>
                      <span className="text-[11px] text-[#717887]">
                        {t.header.uploadHint}
                      </span>
                    </button>
                  </div>

                  <div className="space-y-1.5">
                    <span className="block text-[11px] font-medium text-[#9ca3af]">
                      {t.header.examplesLabel}
                    </span>
                    <div className="grid grid-cols-3 gap-1.5">
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('npm');
                        }}
                        className="h-7 rounded-[6px] border border-white/[0.08] bg-[#191d26] px-2 text-center text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:text-[#f3f4f6] disabled:opacity-50"
                      >
                        {t.header.exampleNpm}
                      </button>
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('pnpm');
                        }}
                        className="h-7 rounded-[6px] border border-white/[0.08] bg-[#191d26] px-2 text-center text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:text-[#f3f4f6] disabled:opacity-50"
                      >
                        {t.header.examplePnpm}
                      </button>
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('cargo');
                        }}
                        className="h-7 rounded-[6px] border border-white/[0.08] bg-[#191d26] px-2 text-center text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:text-[#f3f4f6] disabled:opacity-50"
                      >
                        {t.header.exampleCargo}
                      </button>
                    </div>
                  </div>

                  <form onSubmit={handleGitHubSubmit} className="space-y-1.5">
                    <label
                      htmlFor="header-github-repo-input"
                      className="flex items-center gap-1.5 text-[11px] font-medium text-[#9ca3af]"
                    >
                      <GitBranch className="h-3 w-3 text-[#717887]" />
                      <span>{t.header.githubLabel}</span>
                    </label>
                    <div className="flex items-center gap-1.5">
                      <input
                        id="header-github-repo-input"
                        type="text"
                        value={repoInput}
                        onChange={(e) => setRepoInput(e.target.value)}
                        placeholder={t.header.githubPlaceholder}
                        data-focus-ring="inset"
                        disabled={busyLoading}
                        className="h-8 min-w-0 flex-1 rounded-[6px] border border-white/[0.1] bg-[#090a0d] px-2.5 font-mono text-xs text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] focus:border-[#26b5a4] disabled:opacity-50"
                      />
                      <button
                        type="submit"
                        disabled={busyLoading || repoInput.trim().length === 0}
                        className="inline-flex h-8 shrink-0 items-center gap-1 rounded-[6px] bg-[#f3f4f6] px-3 text-xs font-medium text-[#090a0d] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {isFetchingGitHub ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <span>{t.common.load}</span>
                        )}
                      </button>
                    </div>
                  </form>

                  <div className="flex items-center justify-between border-t border-white/[0.08] pt-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        setSwitcherOpen(false);
                        onReturnWelcome();
                      }}
                      className="inline-flex items-center gap-1.5 rounded-[6px] text-xs font-medium text-[#9ca3af] transition hover:text-[#f3f4f6]"
                    >
                      <Home className="h-3.5 w-3.5" />
                      <span>{t.header.startPage}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSwitcherOpen(false);
                        onNavigateView('diff');
                      }}
                      className="inline-flex items-center gap-1.5 rounded-[6px] text-xs font-medium text-[#62d4c5] transition hover:underline"
                    >
                      <GitCompareArrows className="h-3.5 w-3.5" />
                      <span>{t.header.compareInDiff}</span>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        ) : (
          <button
            type="button"
            onClick={() =>
              onNavigateView(activeView === 'diff' ? 'graph' : 'diff')
            }
            className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2 text-xs font-medium transition sm:px-2.5 ${
              activeView === 'diff'
                ? 'border-[#26b5a4]/35 bg-[#26b5a4]/10 text-[#62d4c5]'
                : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
            }`}
          >
            <GitCompareArrows className="h-3.5 w-3.5 shrink-0" />
            <span className="hidden sm:inline">{t.header.compareButton}</span>
            <span className="sm:hidden">{t.views.diffShort}</span>
          </button>
        )}
      </div>

      {/* Center: Command Palette Trigger (desktop) */}
      <div className="hidden min-w-0 flex-1 justify-center px-2 md:flex">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          className="flex h-7 w-full max-w-sm items-center justify-between gap-2 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs text-[#9ca3af] transition hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]"
        >
          <span className="flex min-w-0 items-center gap-2">
            <Search className="h-3.5 w-3.5 shrink-0 text-[#717887]" />
            <span className="truncate">{t.header.searchPlaceholder}</span>
          </span>
          <kbd className="shrink-0 rounded-[4px] border border-white/[0.1] bg-[#0e1015] px-1.5 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
            ⌘K
          </kbd>
        </button>
      </div>

      {/* Right: Search (mobile) + Network + OSV + deps.dev + Export + GitHub + Language */}
      <div className="flex shrink-0 items-center gap-1 sm:gap-1.5">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label={t.header.searchMobileAria}
          title={t.header.searchMobileTitle}
          className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#13161d] text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f3f4f6] md:hidden"
        >
          <Search className="h-3.5 w-3.5" />
        </button>

        <NetworkAuditPopover
          entries={networkEntries}
          onClear={onClearNetworkLog}
          authWorkerHost={authWorkerHost}
        />

        {hasGraph && (
          <div className="flex items-center gap-1">
            {isScanningOsv ? (
              <>
                <span className="hidden h-7 items-center gap-1.5 rounded-[6px] border border-[#26b5a4]/30 bg-[#26b5a4]/10 px-2 text-xs text-[#62d4c5] lg:inline-flex tabular">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>{osvProgressLabel}</span>
                </span>
                <button
                  type="button"
                  onClick={onAbortOsvScan}
                  title={t.header.osvCancelTitle}
                  className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-[#dc4c64]/30 bg-[#dc4c64]/10 px-2 text-xs font-medium text-[#f18f9f] transition hover:bg-[#dc4c64]/18"
                >
                  <Loader2 className="h-3 w-3 animate-spin lg:hidden" />
                  <span>{t.common.cancel}</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={onStartOsvScan}
                disabled={!graph || graph.nodes.length === 0}
                title={t.header.osvScanTitle}
                aria-label={t.header.osvScanLabel}
                className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-40 sm:px-2.5 ${
                  hasScannedOsv
                    ? vulnCount > 0
                      ? 'border-[#dc4c64]/30 bg-[#dc4c64]/10 text-[#f18f9f] hover:bg-[#dc4c64]/18'
                      : 'border-[#26b5a4]/30 bg-[#26b5a4]/10 text-[#62d4c5] hover:bg-[#26b5a4]/18'
                    : 'border-white/[0.08] bg-[#13161d] text-[#d1d5db] hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]'
                }`}
              >
                {hasScannedOsv ? (
                  vulnCount > 0 ? (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#dc4c64]" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                  )
                ) : (
                  <Radar className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
                )}
                <span className="hidden sm:inline">
                  {hasScannedOsv ? 'OSV' : t.header.osvScanLabel}
                </span>
                {hasScannedOsv && (
                  <span className="font-mono text-[11px] font-semibold tabular">
                    {vulnCount}
                  </span>
                )}
              </button>
            )}
          </div>
        )}

        {hasGraph && (
          <div className="hidden items-center gap-1 sm:flex">
            {isEnrichingDepsDev ? (
              <button
                type="button"
                onClick={onAbortDepsDevEnrich}
                title={t.header.depsCancelTitle}
                className="inline-flex h-7 items-center gap-1.5 rounded-[6px] border border-[#dc4c64]/30 bg-[#dc4c64]/10 px-2.5 text-xs font-medium text-[#f18f9f] transition hover:bg-[#dc4c64]/18 tabular"
              >
                <Loader2 className="h-3 w-3 animate-spin" />
                <span>{depsCancelLabel}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={onStartDepsDevEnrich}
                disabled={!graph || graph.nodes.length === 0}
                title={t.header.depsTitle}
                className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  depsDevResult
                    ? 'border-[#26b5a4]/30 bg-[#26b5a4]/10 text-[#62d4c5] hover:bg-[#26b5a4]/18'
                    : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]'
                }`}
              >
                <Tags className="h-3.5 w-3.5 shrink-0" />
                <span>deps.dev</span>
                {depsDevResult && (
                  <span className="font-mono text-[11px] tabular">
                    +{depsDevResult.enrichedCount}
                  </span>
                )}
              </button>
            )}
          </div>
        )}

        {/* Export Menu (hidden on welcome view for a calmer entry header) */}
        {hasGraph && (
          <div ref={exportRef} className="relative">
            <button
              type="button"
              onClick={() => {
                setSwitcherOpen(false);
                setGithubMenuOpen(false);
                setExportOpen((prev) => !prev);
              }}
              aria-expanded={exportOpen}
              aria-haspopup="menu"
              aria-label={t.header.exportLabel}
              title={t.header.exportTitleReady}
              className="inline-flex h-7 items-center gap-1.5 rounded-[6px] bg-[#f3f4f6] px-2 text-xs font-medium text-[#090a0d] transition hover:bg-white sm:px-2.5"
            >
              <Download className="h-3.5 w-3.5 shrink-0" />
              <span className="hidden sm:inline">{t.header.exportLabel}</span>
              <ChevronDown className="hidden h-3 w-3 shrink-0 opacity-70 sm:inline" />
            </button>

            {exportOpen && (
              <div
                role="menu"
                aria-label={t.header.exportMenuAria}
                className="animate-lp-fade-up absolute right-0 top-full z-50 mt-2 w-72 rounded-[8px] border border-white/[0.12] bg-[#13161d] p-1.5 shadow-xl shadow-black/60"
              >
                <div className="border-b border-white/[0.08] px-2.5 py-2">
                  <p className="text-[11px] font-medium text-[#9ca3af]">
                    {t.header.exportMenuHeader}
                  </p>
                </div>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadSbom();
                  }}
                  className="mt-1 flex w-full items-start justify-between gap-2 rounded-[6px] px-2.5 py-2 text-left transition hover:bg-white/[0.05]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-[#f3f4f6]">
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#26b5a4]" />
                      <span>{t.header.exportSbomTitle}</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-[#9ca3af]">
                      {t.header.exportSbomDesc}
                    </p>
                  </div>
                  <Badge tone="neutral" mono>
                    §8.1.14
                  </Badge>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setExportOpen(false);
                    onDownloadVex();
                  }}
                  className="flex w-full items-start justify-between gap-2 rounded-[6px] px-2.5 py-2 text-left transition hover:bg-white/[0.05]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-[#f3f4f6]">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
                      <span>{t.header.exportVexTitle}</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-[#9ca3af]">
                      {t.header.exportVexDesc}
                    </p>
                  </div>
                  <Badge tone={vulnCount > 0 ? 'warning' : 'neutral'} mono>
                    {vulnCount}
                  </Badge>
                </button>

                <div className="my-1 border-t border-white/[0.08]" />

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setExportOpen(false);
                    onNavigateView('studio');
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded-[6px] px-2.5 py-2 text-left text-xs font-medium text-[#62d4c5] transition hover:bg-white/[0.05]"
                >
                  <span className="flex items-center gap-1.5">
                    <FileCode2 className="h-3.5 w-3.5" />
                    <span>{t.header.exportOpenStudio}</span>
                  </span>
                  <kbd className="rounded-[4px] border border-white/[0.1] bg-[#0e1015] px-1.5 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                    4
                  </kbd>
                </button>
              </div>
            )}
          </div>
        )}

        {/* GitHub Sign-In Button (when OAuth is configured and user is signed out) */}
        {!githubUser && isGitHubOAuthEnabled && onStartGitHubOAuth && (
          <button
            type="button"
            disabled={isExchangingGitHubOAuth}
            onClick={onStartGitHubOAuth}
            aria-label={t.github.signInWithGitHub}
            title={t.github.signInWithGitHub}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-55 lg:w-auto lg:px-2"
          >
            {isExchangingGitHubOAuth ? (
              <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-[#26b5a4]" />
            ) : (
              <Github className="h-3.5 w-3.5 shrink-0" />
            )}
            <span className="hidden lg:inline xl:hidden">
              {t.header.githubSignInShort}
            </span>
            <span className="hidden xl:inline">{t.github.signInWithGitHub}</span>
          </button>
        )}

        {/* GitHub Connected Indicator & Menu */}
        {githubUser && (
          <div ref={githubMenuRef} className="relative">
            <button
              type="button"
              onClick={() => {
                setSwitcherOpen(false);
                setExportOpen(false);
                setGithubMenuOpen((prev) => !prev);
              }}
              aria-expanded={githubMenuOpen}
              aria-haspopup="menu"
              aria-label={t.header.githubAccountAria(githubUser.login)}
              title={`@${githubUser.login}`}
              className={`inline-flex h-7 w-7 items-center justify-center gap-1.5 rounded-[6px] border text-xs transition lg:w-auto lg:px-2 ${
                githubMenuOpen
                  ? 'border-white/[0.18] bg-[#191d26] text-[#f3f4f6]'
                  : 'border-white/[0.08] bg-[#13161d] text-[#d1d5db] hover:border-white/[0.15] hover:bg-[#191d26] hover:text-[#f3f4f6]'
              }`}
            >
              <GitHubAvatar user={githubUser} size="sm" />
              <span className="hidden max-w-[104px] truncate font-mono text-[11px] lg:inline xl:max-w-[140px]">
                @{githubUser.login}
              </span>
            </button>

            {githubMenuOpen && (
              <div
                role="menu"
                aria-label={t.header.githubMenuAria}
                className="animate-lp-fade-up absolute right-0 top-full z-50 mt-2 w-60 max-w-[calc(100vw-1.5rem)] rounded-[8px] border border-white/[0.12] bg-[#13161d] p-1.5 shadow-xl shadow-black/60"
              >
                <div className="border-b border-white/[0.08] px-2.5 py-2">
                  <p className="text-[11px] font-medium text-[#717887]">
                    {t.header.githubSignedInAs}
                  </p>
                  {githubUser.name ? (
                    <>
                      <p className="mt-0.5 truncate text-xs font-medium text-[#f3f4f6]">
                        {githubUser.name}
                      </p>
                      <p className="truncate font-mono text-[11px] text-[#9ca3af]">
                        @{githubUser.login}
                      </p>
                    </>
                  ) : (
                    <p className="mt-0.5 truncate font-mono text-xs font-medium text-[#f3f4f6]">
                      @{githubUser.login}
                    </p>
                  )}
                </div>

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setGithubMenuOpen(false);
                    onOpenGitHubPicker();
                  }}
                  className="mt-1 flex w-full items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-xs font-medium text-[#f3f4f6] transition hover:bg-white/[0.05]"
                >
                  <FolderGit2 className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
                  <span className="truncate">{t.header.githubChooseRepo}</span>
                </button>

                {githubAppInstallUrl && (
                  <a
                    href={githubAppInstallUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    role="menuitem"
                    onClick={() => setGithubMenuOpen(false)}
                    className="flex w-full items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-xs font-medium text-[#d1d5db] transition hover:bg-white/[0.05] hover:text-[#f3f4f6]"
                  >
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
                    <span className="truncate">{t.header.githubGrantAccess}</span>
                  </a>
                )}

                <div className="my-1 border-t border-white/[0.08]" />

                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setGithubMenuOpen(false);
                    onDisconnectGitHub();
                  }}
                  className="flex w-full items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-xs font-medium text-[#f18f9f] transition hover:bg-[#dc4c64]/10"
                >
                  <LogOut className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{t.header.githubDisconnect}</span>
                </button>
              </div>
            )}
          </div>
        )}

        {/* Language Switcher (DE | EN) */}
        <div
          role="group"
          aria-label={t.header.languageSwitcherAria}
          className="inline-flex h-7 shrink-0 items-center rounded-[6px] border border-white/[0.08] bg-[#13161d] p-0.5"
        >
          {SUPPORTED_LOCALES.map((option) => {
            const isActive = locale === option.code;
            return (
              <button
                key={option.code}
                type="button"
                aria-pressed={isActive}
                aria-label={t.header.switchToLanguage(option.nativeName)}
                onClick={() => setLocale(option.code)}
                className={`inline-flex h-full items-center justify-center rounded-[4px] px-1.5 text-[11px] font-medium transition ${
                  isActive
                    ? 'bg-[#222733] text-[#f3f4f6]'
                    : 'text-[#717887] hover:text-[#d1d5db]'
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
}
