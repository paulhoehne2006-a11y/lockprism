import { Download, Lock, ShieldCheck, Triangle } from 'lucide-react';

interface HeaderBarProps {
  hasGraph: boolean;
  vulnCount: number;
  onDownloadSbom: () => void;
  onDownloadVex: () => void;
}

export function HeaderBar({
  hasGraph,
  vulnCount,
  onDownloadSbom,
  onDownloadVex,
}: HeaderBarProps) {
  return (
    <header className="border-b border-slate-800/90 bg-slate-950/95 backdrop-blur">
      <div className="mx-auto flex max-w-[1600px] flex-col gap-3 px-4 py-3.5 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2.5">
            <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-gradient-to-br from-cyan-500/15 to-emerald-500/15 text-cyan-300 shadow-inner">
              <Triangle className="h-4 w-4 stroke-[2.2]" />
              <ShieldCheck className="absolute -bottom-1 -right-1 h-3.5 w-3.5 rounded-full bg-slate-950 text-emerald-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight text-slate-50">
                  LockPrism
                </h1>
                <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  CycloneDX 1.6 · BSI TR-03183-2
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Supply Chain Attack-Path Graph &amp; EU CRA SBOM/VEX Auditor
              </p>
            </div>
          </div>

          <div
            className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300"
            title="Lockfiles are parsed exclusively in your browser Web Worker. Network calls only occur on explicit user action."
          >
            <Lock className="h-3 w-3 shrink-0" />
            <span>100% Local Parsing · Opt-In API Lookup</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!hasGraph}
            onClick={onDownloadSbom}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900/60 disabled:text-slate-500"
          >
            <Download className="h-3.5 w-3.5 shrink-0" />
            <span>Download CycloneDX 1.6 SBOM</span>
          </button>

          <button
            type="button"
            disabled={!hasGraph}
            onClick={onDownloadVex}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900/60 disabled:text-slate-500"
          >
            <Download className="h-3.5 w-3.5 shrink-0" />
            <span>Download Separate VEX JSON</span>
            {hasGraph && vulnCount > 0 && (
              <span className="rounded bg-rose-500/20 px-1.5 py-0.2 font-mono text-[10px] text-rose-300">
                {vulnCount}
              </span>
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
