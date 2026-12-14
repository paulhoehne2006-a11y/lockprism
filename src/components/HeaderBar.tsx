import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  Download,
  FileCode2,
  GitBranch,
  GitCompareArrows,
  Home,
  Loader2,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Tags,
  Upload,
  X,
} from 'lucide-react';
import type {
  DependencyGraph,
  DepsDevEnrichmentResult,
  OsvScanProgress,
} from '../core/types';
import type { DepsDevEnrichProgress } from '../core/security/depsDevClient';
import { BrandMark } from './BrandMark';
import type { WorkspaceViewId } from './CommandPalette';
import type { DemoKind } from './WelcomeStage';
import type { NetworkAuditEntry } from './networkTracker';
import { NetworkAuditPopover } from './NetworkAuditPopover';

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
}: HeaderBarProps) {
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [repoInput, setRepoInput] = useState('');

  const switcherRef = useRef<HTMLDivElement | null>(null);
  const exportRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const hasGraph = Boolean(graph);
  const busyLoading = isAnalyzing || isFetchingGitHub;

  // Close popovers on outside click or Escape
  useEffect(() => {
    if (!switcherOpen && !exportOpen) return;

    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (switcherOpen && switcherRef.current && !switcherRef.current.contains(target)) {
        setSwitcherOpen(false);
      }
      if (exportOpen && exportRef.current && !exportRef.current.contains(target)) {
        setExportOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSwitcherOpen(false);
        setExportOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [exportOpen, switcherOpen]);

  const handleGitHubSubmit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = repoInput.trim();
    if (!trimmed || busyLoading) return;
    setSwitcherOpen(false);
    onLoadGitHub(trimmed);
  };

  const osvProgressLabel = osvProgress
    ? osvProgress.phase === 'querybatch'
      ? `batch ${osvProgress.completed}/${osvProgress.total}`
      : osvProgress.phase === 'vulns'
        ? `vulns ${osvProgress.completed}/${osvProgress.total}`
        : 'finalizing'
    : 'scanning';

  const depsProgressLabel = depsDevProgress
    ? `${depsDevProgress.completed}/${depsDevProgress.total}`
    : 'running';

  return (
    <header className="sticky top-0 z-30 flex h-12 shrink-0 items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0d0f14]/95 px-3 backdrop-blur-md sm:px-4">
      {/* Left: BrandMark + Lockfile Switcher Pill / Compare Lockfiles */}
      <div className="flex min-w-0 items-center gap-2">
        <button
          type="button"
          onClick={onReturnWelcome}
          title="Return to LockPrism Welcome Stage"
          className="group flex shrink-0 items-center gap-2 rounded-md py-1 pr-1 text-left transition hover:opacity-90 focus:outline-none"
        >
          <BrandMark size={22} className="shrink-0" />
          <span
            className={`font-display text-sm font-semibold tracking-tight text-[#f4f5f7] ${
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
                setSwitcherOpen((prev) => !prev);
              }}
              aria-expanded={switcherOpen}
              aria-haspopup="dialog"
              title="Switch active lockfile, load demo, or fetch GitHub repo"
              className={`inline-flex h-7 max-w-[104px] items-center gap-1.5 rounded-md border px-2 text-xs transition sm:max-w-none ${
                switcherOpen
                  ? 'border-white/[0.18] bg-[#181c26] text-[#f4f5f7]'
                  : 'border-white/[0.08] bg-[#12151c] text-[#f4f5f7] hover:border-white/[0.16] hover:bg-[#181c26]'
              }`}
            >
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#2dd4bf]"
                aria-hidden="true"
              />
              <span className="truncate font-mono text-[11px] font-medium sm:max-w-[240px] xl:max-w-[300px]">
                {graph.rootName}
                <span className="hidden sm:inline text-[#9ca3af]">
                  @{graph.rootVersion}
                </span>
              </span>
              <span className="hidden shrink-0 font-mono text-[10px] text-[#6b7280] lg:inline tabular">
                · {graph.format} · {graph.nodes.length} pkgs
              </span>
              <ChevronDown className="h-3 w-3 shrink-0 text-[#6b7280]" />
            </button>

            {switcherOpen && (
              <div
                role="dialog"
                aria-label="Lockfile Switcher"
                className="animate-lp-fade-up absolute left-0 top-full z-50 mt-2 w-[min(372px,calc(100vw-1.5rem))] rounded-xl border border-white/[0.12] bg-[#12151c]/95 p-3.5 shadow-2xl backdrop-blur-xl hairline-top"
              >
                <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-2.5">
                  <div className="min-w-0">
                    <p className="font-display text-xs font-semibold text-[#f4f5f7]">
                      Switch Active Lockfile
                    </p>
                    <p className="truncate font-mono text-[10px] text-[#6b7280]">
                      {sourceLabel ?? `${graph.rootName}@${graph.rootVersion}`}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSwitcherOpen(false)}
                    aria-label="Close lockfile switcher"
                    className="rounded p-1 text-[#6b7280] transition hover:bg-white/[0.06] hover:text-[#f4f5f7]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="mt-3 space-y-3">
                  {/* Local File Upload */}
                  <div>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,.yaml,.yml,.lock,application/json,text/yaml"
                      className="sr-only"
                      aria-label="Upload lockfile from computer"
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
                      className="flex w-full items-center justify-between rounded-md border border-dashed border-white/[0.16] bg-[#0d0f14] px-3 py-2 text-xs text-[#f4f5f7] transition hover:border-[#2dd4bf]/50 hover:bg-[#181c26] disabled:opacity-50"
                    >
                      <span className="inline-flex items-center gap-2 font-medium">
                        {isAnalyzing ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-[#2dd4bf]" />
                        ) : (
                          <Upload className="h-3.5 w-3.5 text-[#2dd4bf]" />
                        )}
                        <span>Upload Local Lockfile...</span>
                      </span>
                      <span className="font-mono text-[10px] text-[#6b7280]">
                        or drop anywhere
                      </span>
                    </button>
                  </div>

                  {/* Quick Demos */}
                  <div className="space-y-1.5">
                    <span className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-[#6b7280]">
                      <Sparkles className="h-3 w-3 text-[#2dd4bf]" />
                      Local Demo Fixtures
                    </span>
                    <div className="grid grid-cols-3 gap-1.5">
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('npm');
                        }}
                        className="rounded-md border border-white/[0.08] bg-[#181c26] px-2 py-1.5 text-center text-[11px] font-medium text-[#f4f5f7] transition hover:border-white/[0.18] hover:bg-[#1f2431] disabled:opacity-50"
                      >
                        npm Demo
                      </button>
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('pnpm');
                        }}
                        className="rounded-md border border-white/[0.08] bg-[#181c26] px-2 py-1.5 text-center text-[11px] font-medium text-[#f4f5f7] transition hover:border-white/[0.18] hover:bg-[#1f2431] disabled:opacity-50"
                      >
                        pnpm v9
                      </button>
                      <button
                        type="button"
                        disabled={busyLoading}
                        onClick={() => {
                          setSwitcherOpen(false);
                          onLoadDemo('cargo');
                        }}
                        className="rounded-md border border-white/[0.08] bg-[#181c26] px-2 py-1.5 text-center text-[11px] font-medium text-[#f4f5f7] transition hover:border-white/[0.18] hover:bg-[#1f2431] disabled:opacity-50"
                      >
                        Cargo.lock
                      </button>
                    </div>
                  </div>

                  {/* GitHub Fetch */}
                  <form onSubmit={handleGitHubSubmit} className="space-y-1.5">
                    <label
                      htmlFor="header-github-repo-input"
                      className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-wider text-[#6b7280]"
                    >
                      <GitBranch className="h-3 w-3" />
                      Public GitHub Repo (raw.githubusercontent.com)
                    </label>
                    <div className="flex items-center gap-1.5">
                      <input
                        id="header-github-repo-input"
                        type="text"
                        value={repoInput}
                        onChange={(e) => setRepoInput(e.target.value)}
                        placeholder="owner/repo"
                        disabled={busyLoading}
                        className="min-w-0 flex-1 rounded-md border border-white/[0.1] bg-[#08090c] px-2.5 py-1.5 font-mono text-xs text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none disabled:opacity-50"
                      />
                      <button
                        type="submit"
                        disabled={busyLoading || repoInput.trim().length === 0}
                        className="inline-flex shrink-0 items-center gap-1 rounded-md bg-[#f4f5f7] px-2.5 py-1.5 text-xs font-medium text-[#08090c] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {isFetchingGitHub ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <span>Load</span>
                        )}
                      </button>
                    </div>
                  </form>

                  {/* Footer Actions */}
                  <div className="flex items-center justify-between border-t border-white/[0.08] pt-2.5">
                    <button
                      type="button"
                      onClick={() => {
                        setSwitcherOpen(false);
                        onReturnWelcome();
                      }}
                      className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#9ca3af] transition hover:text-[#f4f5f7]"
                    >
                      <Home className="h-3 w-3" />
                      <span>Welcome Stage</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSwitcherOpen(false);
                        onNavigateView('diff');
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-[#2dd4bf] transition hover:underline"
                    >
                      <GitCompareArrows className="h-3 w-3" />
                      <span>Compare in PR Diff</span>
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
            className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition ${
              activeView === 'diff'
                ? 'border-[#2dd4bf]/35 bg-[#2dd4bf]/10 text-[#2dd4bf]'
                : 'border-white/[0.08] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
            }`}
          >
            <GitCompareArrows className="h-3.5 w-3.5 shrink-0" />
            <span className="hidden sm:inline">Compare Lockfiles</span>
            <span className="sm:hidden">Diff</span>
          </button>
        )}
      </div>

      {/* Center: Global ⌘K Command Palette Trigger (desktop) */}
      <div className="hidden flex-1 justify-center px-2 md:flex">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          className="flex h-7 w-full max-w-sm items-center justify-between gap-2 rounded-md border border-white/[0.08] bg-[#12151c] px-2.5 text-xs text-[#9ca3af] transition hover:border-white/[0.16] hover:bg-[#181c26] hover:text-[#f4f5f7]"
        >
          <span className="flex min-w-0 items-center gap-2">
            <Search className="h-3.5 w-3.5 shrink-0 text-[#6b7280]" />
            <span className="truncate">
              Search packages, CVEs, commands...
            </span>
          </span>
          <kbd className="shrink-0 rounded border border-white/[0.1] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
            ⌘K
          </kbd>
        </button>
      </div>

      {/* Right: Mobile Search + Network Audit + OSV Scan + deps.dev + Export */}
      <div className="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          aria-label="Open command palette"
          title="Search packages, CVEs, commands (⌘K)"
          className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-white/[0.08] bg-[#12151c] text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7] md:hidden"
        >
          <Search className="h-3.5 w-3.5" />
        </button>

        {/* Live Outbound Network Audit Telemetry */}
        <div className="[&_button]:h-7 [&_button]:max-w-[96px] [&_button]:px-1.5 [&_button]:py-0 sm:[&_button]:max-w-none sm:[&_button]:px-2.5">
          <NetworkAuditPopover
            entries={networkEntries}
            onClear={onClearNetworkLog}
          />
        </div>

        {/* Explicit Opt-In OSV Scan */}
        {hasGraph && (
          <div className="flex items-center gap-1">
            {isScanningOsv ? (
              <>
                <span className="hidden items-center gap-1.5 rounded-md border border-[#2dd4bf]/25 bg-[#2dd4bf]/10 px-2 py-1 font-mono text-[10px] text-[#2dd4bf] lg:inline-flex tabular">
                  <Loader2 className="h-3 w-3 animate-spin" />
                  <span>{osvProgressLabel}</span>
                </span>
                <button
                  type="button"
                  onClick={onAbortOsvScan}
                  title="Cancel OSV vulnerability scan"
                  className="inline-flex h-7 items-center gap-1 rounded-md border border-[#f43f5e]/30 bg-[#f43f5e]/12 px-2 text-[11px] font-medium text-[#fda4af] transition hover:bg-[#f43f5e]/20"
                >
                  <Loader2 className="h-3 w-3 animate-spin lg:hidden" />
                  <span>Cancel</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={onStartOsvScan}
                disabled={!graph || graph.nodes.length === 0}
                title="Opt-in OSV.dev scan (sends PURLs only, never raw lockfile)"
                className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40 sm:px-2.5 ${
                  hasScannedOsv
                    ? vulnCount > 0
                      ? 'border-[#f43f5e]/30 bg-[#f43f5e]/10 text-[#fda4af] hover:bg-[#f43f5e]/18'
                      : 'border-[#34d399]/30 bg-[#34d399]/10 text-[#6ee7b7] hover:bg-[#34d399]/18'
                    : 'border-white/[0.08] bg-[#12151c] text-[#f4f5f7] hover:border-white/[0.16] hover:bg-[#181c26]'
                }`}
              >
                {hasScannedOsv ? (
                  vulnCount > 0 ? (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#f43f5e]" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#34d399]" />
                  )
                ) : (
                  <Radar className="h-3.5 w-3.5 shrink-0 text-[#2dd4bf]" />
                )}
                <span className="hidden sm:inline">
                  {hasScannedOsv ? 'OSV' : 'OSV Scan'}
                </span>
                {hasScannedOsv && (
                  <span className="font-mono text-[10px] font-semibold tabular">
                    {vulnCount}
                  </span>
                )}
              </button>
            )}
          </div>
        )}

        {/* Explicit Opt-In deps.dev Enrichment (sm+ in header; always in BSI Audit & ⌘K) */}
        {hasGraph && (
          <div className="hidden items-center gap-1 sm:flex">
            {isEnrichingDepsDev ? (
              <button
                type="button"
                onClick={onAbortDepsDevEnrich}
                title="Cancel deps.dev metadata enrichment"
                className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[#f43f5e]/30 bg-[#f43f5e]/12 px-2 text-[11px] font-medium text-[#fda4af] transition hover:bg-[#f43f5e]/20 tabular"
              >
                <Loader2 className="h-3 w-3 animate-spin" />
                <span>Cancel ({depsProgressLabel})</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={onStartDepsDevEnrich}
                disabled={!graph || graph.nodes.length === 0}
                title="Opt-in deps.dev SPDX license & repository URL enrichment"
                className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  depsDevResult
                    ? 'border-[#2dd4bf]/25 bg-[#2dd4bf]/10 text-[#2dd4bf] hover:bg-[#2dd4bf]/15'
                    : 'border-white/[0.08] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.16] hover:bg-[#181c26] hover:text-[#f4f5f7]'
                }`}
              >
                <Tags className="h-3.5 w-3.5 shrink-0" />
                <span>deps.dev</span>
                {depsDevResult && (
                  <span className="font-mono text-[10px] tabular">
                    +{depsDevResult.enrichedCount}
                  </span>
                )}
              </button>
            )}
          </div>
        )}

        {/* Export Split / Popover Button */}
        <div ref={exportRef} className="relative">
          <button
            type="button"
            disabled={!hasGraph}
            onClick={() => {
              setSwitcherOpen(false);
              setExportOpen((prev) => !prev);
            }}
            aria-expanded={exportOpen}
            aria-haspopup="menu"
            title={
              hasGraph
                ? 'Export CycloneDX 1.6 SBOM or separate VEX JSON'
                : 'Load a lockfile to enable CycloneDX exports'
            }
            className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2 text-xs font-medium transition sm:px-2.5 ${
              hasGraph
                ? 'bg-[#f4f5f7] text-[#08090c] hover:bg-white'
                : 'cursor-not-allowed border border-white/[0.08] bg-[#12151c] text-[#6b7280] opacity-50'
            }`}
          >
            <Download className="h-3.5 w-3.5 shrink-0" />
            <span className="hidden sm:inline">Export</span>
            <ChevronDown className="h-3 w-3 shrink-0 opacity-70" />
          </button>

          {exportOpen && hasGraph && (
            <div
              role="menu"
              aria-label="Export CycloneDX Artifacts"
              className="animate-lp-fade-up absolute right-0 top-full z-50 mt-2 w-72 rounded-xl border border-white/[0.12] bg-[#12151c]/95 p-1.5 shadow-2xl backdrop-blur-xl hairline-top"
            >
              <div className="border-b border-white/[0.08] px-2.5 py-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                  BSI TR-03183-2 §8.1.14 Compliant
                </p>
              </div>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setExportOpen(false);
                  onDownloadSbom();
                }}
                className="mt-1 flex w-full items-start justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition hover:bg-white/[0.06]"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-[#f4f5f7]">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#34d399]" />
                    <span>Download CycloneDX 1.6 SBOM</span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-[#9ca3af]">
                    Pure inventory · 0 vulnerabilities field
                  </p>
                </div>
                <span className="shrink-0 rounded border border-[#34d399]/25 bg-[#34d399]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#6ee7b7]">
                  §8.1.14
                </span>
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setExportOpen(false);
                  onDownloadVex();
                }}
                className="flex w-full items-start justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition hover:bg-white/[0.06]"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-[#f4f5f7]">
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#2dd4bf]" />
                    <span>Download Separate VEX JSON</span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-[#9ca3af]">
                    Linked to SBOM components by bom-ref
                  </p>
                </div>
                <span className="shrink-0 rounded border border-white/[0.1] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af] tabular">
                  {vulnCount}
                </span>
              </button>

              <div className="my-1 border-t border-white/[0.08]" />

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setExportOpen(false);
                  onNavigateView('studio');
                }}
                className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium text-[#2dd4bf] transition hover:bg-white/[0.06]"
              >
                <span className="flex items-center gap-1.5">
                  <FileCode2 className="h-3.5 w-3.5" />
                  <span>Open SBOM / VEX Studio</span>
                </span>
                <kbd className="rounded border border-white/[0.1] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                  4
                </kbd>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
