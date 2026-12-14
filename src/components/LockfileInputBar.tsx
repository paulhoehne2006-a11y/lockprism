import { useRef, useState } from 'react';
import {
  FileCode2,
  GitBranch,
  Loader2,
  PackageCheck,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react';
import type {
  BsiAuditReport,
  DependencyGraph,
  GraphMetrics,
} from '../core/types';

export type DemoKind = 'npm' | 'pnpm' | 'cargo';

interface LockfileInputBarProps {
  isAnalyzing: boolean;
  isFetchingGitHub: boolean;
  sourceLabel: string | null;
  graph: DependencyGraph | null;
  metrics: GraphMetrics | null;
  auditReport: BsiAuditReport | null;
  vulnCount: number;
  hasScannedOsv: boolean;
  onFileSelected: (file: File) => void;
  onLoadDemo: (kind: DemoKind) => void;
  onLoadGitHub: (repoInput: string) => void;
}

export function LockfileInputBar({
  isAnalyzing,
  isFetchingGitHub,
  sourceLabel,
  graph,
  metrics,
  auditReport,
  vulnCount,
  hasScannedOsv,
  onFileSelected,
  onLoadDemo,
  onLoadGitHub,
}: LockfileInputBarProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [repoInput, setRepoInput] = useState('');

  const busy = isAnalyzing || isFetchingGitHub;

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) {
      onFileSelected(file);
    }
  };

  const handleGitHubSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = repoInput.trim();
    if (!trimmed || busy) return;
    onLoadGitHub(trimmed);
  };

  const directCount = graph ? graph.nodes.filter((n) => n.isDirect).length : 0;
  const transitiveCount = graph ? graph.nodes.length - directCount : 0;

  return (
    <section
      aria-label="Lockfile Input and Summary"
      className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 shadow-lg"
    >
      <div className="grid gap-3 lg:grid-cols-12 lg:items-stretch">
        {/* Dropzone + File Picker */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`flex flex-col justify-between gap-2.5 rounded-lg border border-dashed p-3 transition lg:col-span-5 ${
            isDragging
              ? 'border-cyan-400 bg-cyan-500/10'
              : 'border-slate-700 bg-slate-950/60 hover:border-slate-600'
          }`}
        >
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="text-xs font-medium text-slate-200">
                Drop lockfile or browse locally
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                package-lock.json · pnpm-lock.yaml · Cargo.lock
              </p>
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.yaml,.yml,.lock,application/json,text/yaml"
              className="sr-only"
              aria-label="Upload lockfile"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  onFileSelected(file);
                  e.target.value = '';
                }
              }}
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:bg-slate-800 disabled:opacity-50"
            >
              {isAnalyzing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" />
              ) : (
                <Upload className="h-3.5 w-3.5 text-cyan-400" />
              )}
              <span>Choose File</span>
            </button>
          </div>

          {sourceLabel && (
            <div className="flex items-center gap-1.5 truncate rounded bg-slate-900/90 px-2 py-1 text-[11px] text-slate-300">
              <FileCode2 className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
              <span className="truncate font-mono">{sourceLabel}</span>
              {graph && (
                <span className="ml-auto shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  {graph.format}
                </span>
              )}
            </div>
          )}
        </div>

        {/* One-Click Demo Fixtures */}
        <div className="flex flex-col justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 lg:col-span-4">
          <div className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
            <Sparkles className="h-3.5 w-3.5 text-amber-400" />
            <span>Quick Demos (Local Fixtures)</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('npm')}
              className="rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/20 disabled:opacity-50"
            >
              npm Vulnerable Demo
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('pnpm')}
              className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/20 disabled:opacity-50"
            >
              pnpm v9 Demo
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => onLoadDemo('cargo')}
              className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/20 disabled:opacity-50"
            >
              Cargo.lock Demo
            </button>
          </div>
        </div>

        {/* Public GitHub Repo Fetch */}
        <form
          onSubmit={handleGitHubSubmit}
          className="flex flex-col justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 lg:col-span-3"
        >
          <label
            htmlFor="github-repo-input"
            className="flex items-center gap-1.5 text-xs font-medium text-slate-300"
          >
            <GitBranch className="h-3.5 w-3.5 text-slate-400" />
            <span>Public GitHub Repo</span>
          </label>
          <div className="flex items-center gap-1.5">
            <input
              id="github-repo-input"
              type="text"
              value={repoInput}
              onChange={(e) => setRepoInput(e.target.value)}
              placeholder="owner/repo"
              disabled={busy}
              className="min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
            />
            <button
              type="submit"
              disabled={busy || repoInput.trim().length === 0}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:border-cyan-500/50 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isFetchingGitHub ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" />
                  <span>Loading</span>
                </>
              ) : (
                <span>Load</span>
              )}
            </button>
          </div>
        </form>
      </div>

      {/* KPI Summary Strip */}
      {graph && metrics && (
        <div className="mt-3 grid grid-cols-2 gap-2 border-t border-slate-800/80 pt-3 sm:grid-cols-3 lg:grid-cols-6">
          <KpiCard
            label="Total Packages"
            value={String(graph.nodes.length)}
            sub={`${graph.edges.length} edges`}
          />
          <KpiCard
            label="Direct / Transitive"
            value={`${directCount} / ${transitiveCount}`}
            sub={`${graph.rootName}@${graph.rootVersion}`}
          />
          <KpiCard
            label="Max Depth"
            value={String(metrics.maxDepth)}
            sub={
              graph.cyclesDetected.length > 0
                ? `${graph.cyclesDetected.length} cycle(s)`
                : 'Acyclic'
            }
          />
          <KpiCard
            label="Duplicates"
            value={String(metrics.duplicatePackages.length)}
            accent={
              metrics.duplicatePackages.length > 0 ? 'amber' : 'neutral'
            }
            sub={
              metrics.duplicatePackages.length > 0
                ? 'Multi-version groups'
                : 'None'
            }
          />
          <KpiCard
            label="Vulnerabilities"
            value={hasScannedOsv ? String(vulnCount) : 'Not scanned'}
            accent={
              !hasScannedOsv
                ? 'neutral'
                : vulnCount > 0
                  ? 'rose'
                  : 'emerald'
            }
            sub={
              hasScannedOsv
                ? vulnCount > 0
                  ? 'Deduplicated OSV'
                  : '0 known advisories'
                : 'Opt-in scan ready'
            }
            icon={
              hasScannedOsv ? (
                vulnCount > 0 ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                ) : (
                  <PackageCheck className="h-3.5 w-3.5 text-emerald-400" />
                )
              ) : undefined
            }
          />
          <KpiCard
            label="BSI Readiness"
            value={auditReport ? `${auditReport.overallScore}%` : '—'}
            accent={
              !auditReport
                ? 'neutral'
                : auditReport.overallScore >= 80
                  ? 'emerald'
                  : auditReport.overallScore >= 50
                    ? 'amber'
                    : 'rose'
            }
            sub={
              auditReport
                ? `${auditReport.passedChecks}/${auditReport.totalChecks} checks pass`
                : 'Pending'
            }
          />
        </div>
      )}
    </section>
  );
}

interface KpiCardProps {
  label: string;
  value: string;
  sub: string;
  accent?: 'neutral' | 'emerald' | 'amber' | 'rose';
  icon?: React.ReactNode;
}

function KpiCard({
  label,
  value,
  sub,
  accent = 'neutral',
  icon,
}: KpiCardProps) {
  const valueColor =
    accent === 'emerald'
      ? 'text-emerald-300'
      : accent === 'amber'
        ? 'text-amber-300'
        : accent === 'rose'
          ? 'text-rose-300'
          : 'text-slate-100';

  return (
    <div className="min-w-0 rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2">
      <div className="flex items-center justify-between gap-1 text-[11px] text-slate-400">
        <span className="truncate">{label}</span>
        {icon}
      </div>
      <div className={`mt-0.5 truncate text-base font-semibold ${valueColor}`}>
        {value}
      </div>
      <div className="truncate font-mono text-[10px] text-slate-500">{sub}</div>
    </div>
  );
}
