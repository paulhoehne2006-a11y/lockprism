import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Command,
  FileCode2,
  GitBranch,
  GitCompareArrows,
  Loader2,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import { BrandMark } from './BrandMark';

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
  onOpenCommandPalette: () => void;
}

interface PreviewNodeSpec {
  id: string;
  name: string;
  version: string;
  depthLabel: string;
  role: string;
  license: string;
  sha512Prefix: string;
  advisoryNote: string;
  isTarget?: boolean;
}

const PREVIEW_NODES: PreviewNodeSpec[] = [
  {
    id: 'root',
    name: 'lockprism-demo-api',
    version: '1.4.0',
    depthLabel: 'Root · Importer',
    role: 'Application entry point (npm lockfileVersion 3)',
    license: 'MIT',
    sha512Prefix: 'packages[""] root manifest',
    advisoryNote: '3 direct dependencies · 14 resolved packages',
  },
  {
    id: 'archiver',
    name: 'archiver',
    version: '5.3.2',
    depthLabel: 'Depth 1 · Direct',
    role: 'Direct runtime dependency',
    license: 'MIT',
    sha512Prefix: 'sha512-64Ku0HGRZ2m4cju/LbfEJb/+…',
    advisoryNote: 'Depends on async@^2.6.4 and make-dir@^3.1.0',
  },
  {
    id: 'async',
    name: 'async',
    version: '2.6.4',
    depthLabel: 'Depth 2 · Transitive',
    role: 'Transitive bridge node',
    license: 'MIT',
    sha512Prefix: 'sha512-q2ROiwZNcnUhoKlI6aPkb26m…',
    advisoryNote: 'Pulls vulnerable transitive lodash@^4.17.14',
  },
  {
    id: 'lodash',
    name: 'lodash',
    version: '4.17.15',
    depthLabel: 'Depth 3 · Reachable',
    role: 'Transitive leaf on shortest attack path',
    license: 'MIT',
    sha512Prefix: 'sha512-ToeXldQetrktNSLQPuNpi//U…',
    advisoryNote: 'Known prototype pollution target (verify via OSV.dev)',
    isTarget: true,
  },
];

export function WelcomeStage({
  isAnalyzing,
  isFetchingGitHub,
  errorMessage,
  onDismissError,
  onFileSelected,
  onLoadDemo,
  onLoadGitHub,
  onOpenDiffDemo,
  onOpenCommandPalette,
}: WelcomeStageProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [repoInput, setRepoInput] = useState('');
  const [activePreviewId, setActivePreviewId] = useState<string>('lodash');

  const activePreviewNode =
    PREVIEW_NODES.find((n) => n.id === activePreviewId) ?? PREVIEW_NODES[3]!;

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

  return (
    <section
      aria-label="LockPrism Workbench Entry"
      className="mx-auto flex min-h-[calc(100vh-7.5rem)] max-w-[1380px] flex-col justify-between gap-8 py-4 sm:py-6"
    >
      {/* Asymmetric 12-column editorial workbench */}
      <div className="grid grid-cols-1 items-center gap-8 lg:grid-cols-12 lg:gap-10">
        {/* Left 7 columns: Typography, Precision Drop/GitHub Surface, Demo Row */}
        <div className="space-y-5 lg:col-span-7">
          <div className="flex items-center gap-2.5">
            <BrandMark size={20} />
            <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#9ca3af]">
              Local-First Supply Chain Workbench · BSI TR-03183-2 v2.1.0
            </span>
          </div>

          <div className="space-y-3">
            <h1 className="font-display text-[30px] font-semibold leading-[1.06] tracking-[-0.035em] text-[#f4f5f7] sm:text-[42px] lg:text-[46px]">
              Trace every lockfile path. Prove SBOM compliance.
            </h1>
            <p className="max-w-xl text-sm leading-relaxed text-[#9ca3af] sm:text-[15px]">
              Parse <code className="text-[#f4f5f7]">package-lock.json</code>,{' '}
              <code className="text-[#f4f5f7]">pnpm-lock.yaml</code> v9, and{' '}
              <code className="text-[#f4f5f7]">Cargo.lock</code> inside a
              dedicated Web Worker. Compute shortest attack paths, score advisories
              with deterministic FIRST CVSS v3.1, and export separated CycloneDX 1.6
              SBOM &amp; VEX artifacts.
            </p>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-white/[0.1] bg-[#12151c] px-3.5 py-2.5 text-xs hairline-top"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#f43f5e]" />
              <div className="min-w-0 flex-1">
                <p className="font-medium text-[#fda4af]">
                  Unable to load lockfile
                </p>
                <p className="mt-0.5 break-words text-[11px] text-[#9ca3af]">
                  {errorMessage}
                </p>
              </div>
              <button
                type="button"
                onClick={onDismissError}
                aria-label="Dismiss error"
                className="rounded p-1 text-[#6b7280] transition hover:bg-white/[0.06] hover:text-[#f4f5f7]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Precision Drop & GitHub Load Surface */}
          <div
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            className={`surface-grain hairline-top rounded-xl border transition ${
              isDragging
                ? 'border-[#2dd4bf]/60 bg-[#181c26]'
                : 'border-white/[0.08] bg-[#12151c]'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.yaml,.yml,.lock"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  onFileSelected(file);
                  e.target.value = '';
                }
              }}
            />

            <div className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex min-w-0 items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-white/[0.08] bg-[#0d0f14] text-[#f4f5f7]">
                  {isAnalyzing ? (
                    <Loader2 className="h-4 w-4 animate-spin text-[#2dd4bf]" />
                  ) : (
                    <Upload className="h-4 w-4" />
                  )}
                </div>
                <div className="min-w-0">
                  <p className="text-xs font-medium text-[#f4f5f7]">
                    {isAnalyzing
                      ? 'Parsing lockfile inside Web Worker…'
                      : 'Drop a lockfile here or browse local disk'}
                  </p>
                  <p className="mt-0.5 truncate font-mono text-[11px] text-[#6b7280]">
                    package-lock.json (v2/v3) · pnpm-lock.yaml (v9) · Cargo.lock
                  </p>
                </div>
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex shrink-0 items-center justify-center gap-2 rounded-md bg-[#f4f5f7] px-3.5 py-2 text-xs font-semibold text-[#08090c] transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-50"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                <span>Select Lockfile</span>
              </button>
            </div>

            <form
              onSubmit={handleGitHubSubmit}
              className="flex flex-col gap-2 border-t border-white/[0.08] bg-[#0d0f14]/60 px-4 py-3 sm:flex-row sm:items-center"
            >
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <GitBranch className="h-3.5 w-3.5 shrink-0 text-[#6b7280]" />
                <input
                  type="text"
                  value={repoInput}
                  onChange={(e) => setRepoInput(e.target.value)}
                  placeholder="Load public GitHub repo (e.g. expressjs/express or owner/repo@branch)"
                  aria-label="Public GitHub repository"
                  disabled={busy}
                  className="w-full bg-transparent font-mono text-xs text-[#f4f5f7] placeholder:text-[#6b7280] focus:outline-none disabled:opacity-50"
                />
              </div>
              <button
                type="submit"
                disabled={busy || repoInput.trim().length === 0}
                className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-white/[0.1] bg-[#181c26] px-3 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-white/[0.2] hover:bg-[#1e2330] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {isFetchingGitHub ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[#2dd4bf]" />
                    <span>Fetching…</span>
                  </>
                ) : (
                  <span>Fetch Raw</span>
                )}
              </button>
            </form>
          </div>

          {/* 1-click Live Demos + Command Palette hint */}
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <span className="mr-1 font-mono text-[10px] uppercase tracking-[0.12em] text-[#6b7280]">
              Fixtures:
            </span>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('npm')}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-white/[0.16] hover:bg-[#181c26] disabled:opacity-50"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-[#f43f5e]" />
              <span>npm Vulnerable API</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('pnpm')}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-white/[0.16] hover:bg-[#181c26] disabled:opacity-50"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-[#2dd4bf]" />
              <span>pnpm v9 Workspace</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('cargo')}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-white/[0.16] hover:bg-[#181c26] disabled:opacity-50"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-[#eab308]" />
              <span>Rust Cargo.lock</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={onOpenDiffDemo}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7] disabled:opacity-50"
            >
              <GitCompareArrows className="h-3.5 w-3.5" />
              <span>PR Lockfile Diff</span>
            </button>

            <button
              type="button"
              onClick={onOpenCommandPalette}
              className="ml-auto hidden items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#0d0f14] px-2 py-1 font-mono text-[11px] text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7] sm:inline-flex"
            >
              <Command className="h-3 w-3" />
              <span>K</span>
            </button>
          </div>
        </div>

        {/* Right 5 columns: Interactive Live Miniature Optical Attack-Path Diagram */}
        <div className="lg:col-span-5">
          <div className="surface-grain hairline-top overflow-hidden rounded-xl border border-white/[0.08] bg-[#0d0f14]">
            <div className="flex items-center justify-between border-b border-white/[0.08] px-4 py-2.5">
              <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#6b7280]">
                Fixture Attack-Path Preview
              </span>
              <span className="font-mono text-[10px] text-[#9ca3af]">
                npm · lockfileVersion 3
              </span>
            </div>

            {/* Interactive SVG + Node Path Chain */}
            <div className="relative px-4 py-4">
              <div className="relative space-y-2.5">
                {/* Animated SVG trace line behind the nodes */}
                <svg
                  className="pointer-events-none absolute left-[19px] top-4 h-[calc(100%-2rem)] w-4"
                  viewBox="0 0 16 180"
                  preserveAspectRatio="none"
                  aria-hidden="true"
                >
                  <line
                    x1="8"
                    y1="0"
                    x2="8"
                    y2="180"
                    stroke="rgba(255,255,255,0.1)"
                    strokeWidth="1.5"
                  />
                  <line
                    x1="8"
                    y1="0"
                    x2="8"
                    y2="180"
                    stroke="#2dd4bf"
                    strokeWidth="1.5"
                    className="animate-lp-dash"
                  />
                </svg>

                {PREVIEW_NODES.map((node, idx) => {
                  const isSelected = node.id === activePreviewNode.id;
                  return (
                    <button
                      key={node.id}
                      type="button"
                      onClick={() => setActivePreviewId(node.id)}
                      className={`relative flex w-full items-center justify-between gap-3 rounded-lg border px-3 py-2 text-left transition ${
                        isSelected
                          ? 'border-white/[0.16] bg-[#181c26]'
                          : 'border-white/[0.06] bg-[#12151c] hover:border-white/[0.12]'
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={`relative z-10 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border text-[9px] font-mono tabular ${
                            node.isTarget
                              ? 'border-[#f43f5e]/50 bg-[#181c26] text-[#fda4af]'
                              : isSelected
                                ? 'border-[#2dd4bf]/60 bg-[#181c26] text-[#2dd4bf]'
                                : 'border-white/[0.16] bg-[#0d0f14] text-[#9ca3af]'
                          }`}
                        >
                          {idx}
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate font-mono text-xs font-medium text-[#f4f5f7]">
                              {node.name}
                            </span>
                            <span className="font-mono text-[11px] text-[#6b7280] tabular">
                              @{node.version}
                            </span>
                          </div>
                          <p className="text-[10px] text-[#6b7280]">
                            {node.depthLabel}
                          </p>
                        </div>
                      </div>

                      {node.isTarget ? (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded border border-[#f43f5e]/25 bg-[#f43f5e]/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#fda4af]">
                          <ShieldAlert className="h-3 w-3" />
                          <span>Target</span>
                        </span>
                      ) : (
                        <span className="shrink-0 font-mono text-[10px] text-[#6b7280]">
                          {node.license}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>

              {/* Tiny Live Inspection Readout */}
              <div className="mt-3 rounded-lg border border-white/[0.08] bg-[#12151c] p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-medium text-[#f4f5f7]">
                    {activePreviewNode.name}@{activePreviewNode.version}
                  </span>
                  <span className="font-mono text-[10px] text-[#2dd4bf]">
                    {activePreviewNode.depthLabel}
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-[#9ca3af]">
                  {activePreviewNode.advisoryNote}
                </p>
                <p className="mt-1 truncate font-mono text-[10px] text-[#6b7280]">
                  {activePreviewNode.sha512Prefix}
                </p>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-white/[0.08] bg-[#12151c]/70 px-4 py-2.5">
              <span className="text-[11px] text-[#6b7280]">
                Click nodes to inspect fixture path
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => onLoadDemo('npm')}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#f4f5f7] px-3 py-1.5 text-xs font-semibold text-[#08090c] transition hover:bg-white disabled:opacity-50"
              >
                <span>Launch Interactive Demo</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Slim Bottom Technical Capability Strip */}
      <div className="grid grid-cols-1 divide-y divide-white/[0.08] border-t border-white/[0.08] pt-4 sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        <div className="py-2 sm:pr-4 lg:py-0">
          <p className="font-mono text-xs font-medium text-[#f4f5f7]">
            100% Web Worker Parsing
          </p>
          <p className="mt-0.5 text-[11px] text-[#6b7280]">
            Zero lockfile upload · deterministic BFS &amp; chokepoints
          </p>
        </div>
        <div className="py-2 sm:px-4 lg:py-0">
          <p className="font-mono text-xs font-medium text-[#f4f5f7]">
            FIRST CVSS v3.1 Roundup
          </p>
          <p className="mt-0.5 text-[11px] text-[#6b7280]">
            Integer-scaled scoring + Union-Find OSV alias dedupe
          </p>
        </div>
        <div className="py-2 sm:pr-4 lg:px-4 lg:py-0">
          <p className="font-mono text-xs font-medium text-[#f4f5f7]">
            BSI §8.1.14 SBOM / VEX Split
          </p>
          <p className="mt-0.5 text-[11px] text-[#6b7280]">
            Clean CycloneDX 1.6 SBOM + linked standalone VEX JSON
          </p>
        </div>
        <div className="py-2 sm:pl-4 lg:py-0">
          <p className="font-mono text-xs font-medium text-[#f4f5f7]">
            Node 22+ CLI Gate
          </p>
          <p className="mt-0.5 text-[11px] text-[#6b7280]">
            Shared pure core for CI severity thresholds
          </p>
        </div>
      </div>
    </section>
  );
}
