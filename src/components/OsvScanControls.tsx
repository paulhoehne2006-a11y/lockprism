import { Loader2, Radar, ShieldCheck, StopCircle } from 'lucide-react';
import type { OsvScanProgress, OsvScanResult } from '../core/types';
import { ErrorBanner } from './ErrorBanner';

interface OsvScanControlsProps {
  hasGraph: boolean;
  packageCount: number;
  isScanning: boolean;
  progress: OsvScanProgress | null;
  scanResult: OsvScanResult | null;
  scanError: string | null;
  onStartScan: () => void;
  onAbortScan: () => void;
  onDismissError: () => void;
}

export function OsvScanControls({
  hasGraph,
  packageCount,
  isScanning,
  progress,
  scanResult,
  scanError,
  onStartScan,
  onAbortScan,
  onDismissError,
}: OsvScanControlsProps) {
  const pct =
    progress && progress.total > 0
      ? Math.min(100, Math.round((progress.completed / progress.total) * 100))
      : 0;

  return (
    <section
      aria-label="Opt-In OSV Vulnerability Lookup"
      className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={!hasGraph || packageCount === 0 || isScanning}
            onClick={onStartScan}
            className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900 disabled:text-slate-500"
          >
            {isScanning ? (
              <Loader2 className="h-4 w-4 animate-spin text-emerald-300" />
            ) : (
              <Radar className="h-4 w-4 text-emerald-300" />
            )}
            <span>Scan Vulnerabilities via OSV.dev (sends PURLs only)</span>
          </button>

          {isScanning && (
            <button
              type="button"
              onClick={onAbortScan}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25"
            >
              <StopCircle className="h-4 w-4 text-rose-300" />
              <span>Cancel / Abort</span>
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
          {isScanning && progress && (
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-cyan-300">
                {progress.phase === 'querybatch'
                  ? `querybatch ${progress.completed}/${progress.total}`
                  : progress.phase === 'vulns'
                    ? `vulns ${progress.completed}/${progress.total}`
                    : 'finalizing'}
              </span>
              <div className="h-1.5 w-24 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-cyan-400 transition-all duration-200"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          )}

          {!isScanning && scanResult && (
            <div className="flex flex-wrap items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 font-mono text-[11px] text-slate-300">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              <span>
                {scanResult.queriedPurls} PURLs ·{' '}
                {scanResult.rawRecordCount} raw →{' '}
                <strong className="text-slate-100">
                  {scanResult.deduplicatedCount}
                </strong>{' '}
                unique findings
              </span>
            </div>
          )}

          {!isScanning && !scanResult && (
            <span className="text-[11px] text-slate-500">
              Never auto-runs on load. Lockfile contents never leave your browser.
            </span>
          )}
        </div>
      </div>

      {scanError && (
        <ErrorBanner
          title="OSV.dev Lookup Failed"
          message={scanError}
          variant="error"
          onDismiss={onDismissError}
        />
      )}

      {!isScanning && scanResult && scanResult.warnings.length > 0 && (
        <ErrorBanner
          title="OSV.dev Lookup Warnings"
          message={scanResult.warnings.join(' · ')}
          variant="warning"
        />
      )}
    </section>
  );
}
