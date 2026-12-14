import { useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, Shield, Trash2, X } from 'lucide-react';
import type { NetworkAuditEntry } from './networkTracker';
import { formatDurationMs } from './uiHelpers';

export interface NetworkAuditPopoverProps {
  entries: NetworkAuditEntry[];
  onClear: () => void;
}

function formatByteSize(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getStatusPillClass(status: NetworkAuditEntry['status']): string {
  if (typeof status === 'number') {
    if (status >= 200 && status < 300) {
      return 'bg-[#34d399]/10 text-[#6ee7b7] border-[#34d399]/25';
    }
    if (status >= 400 && status < 500) {
      return 'bg-[#eab308]/10 text-[#fde047] border-[#eab308]/25';
    }
    return 'bg-[#f43f5e]/10 text-[#fda4af] border-[#f43f5e]/25';
  }
  if (status === 'aborted') {
    return 'bg-white/[0.05] text-[#9ca3af] border-white/[0.1]';
  }
  return 'bg-[#f43f5e]/10 text-[#fda4af] border-[#f43f5e]/25';
}

export function NetworkAuditPopover({
  entries,
  onClear,
}: NetworkAuditPopoverProps) {
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!isOpen) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (
        containerRef.current &&
        !containerRef.current.contains(event.target as Node)
      ) {
        setIsOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const summary = useMemo(() => {
    const hosts = new Set<string>();
    let totalBytesSent = 0;
    for (const entry of entries) {
      if (entry.host) hosts.add(entry.host);
      totalBytesSent += entry.payloadBytesSent;
    }
    const hostList = Array.from(hosts);
    const hostSummary =
      hostList.length === 0
        ? ''
        : hostList.length === 1
          ? hostList[0]!
          : `${hostList[0]} +${hostList.length - 1}`;

    return {
      count: entries.length,
      totalBytesSent,
      hostSummary,
    };
  }, [entries]);

  const orderedEntries = useMemo(() => [...entries].reverse(), [entries]);

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        aria-expanded={isOpen}
        aria-haspopup="dialog"
        title="Inspect outbound opt-in network audit log"
        className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md border px-2.5 py-1.5 font-mono text-[11px] transition tabular ${
          isOpen
            ? 'border-white/[0.16] bg-[#181c26] text-[#f4f5f7]'
            : 'border-white/[0.08] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
        }`}
      >
        <span
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${
            summary.count === 0 ? 'bg-[#34d399]' : 'bg-[#2dd4bf]'
          }`}
          aria-hidden="true"
        />
        {summary.count === 0 ? (
          <span>
            <span className="hidden sm:inline">Local · </span>0 reqs
          </span>
        ) : (
          <span className="max-w-[140px] truncate sm:max-w-[240px]">
            {summary.count} {summary.count === 1 ? 'req' : 'reqs'}
            <span className="hidden sm:inline"> · {summary.hostSummary}</span>
          </span>
        )}
      </button>

      {isOpen && (
        <div
          role="dialog"
          aria-label="Live Network Audit Transparency Log"
          className="animate-lp-fade-up absolute right-0 top-full z-50 mt-2 w-[min(456px,calc(100vw-1.5rem))] rounded-xl border border-white/[0.12] bg-[#10131a] shadow-2xl hairline-top"
        >
          {/* Header */}
          <div className="flex items-center justify-between border-b border-white/[0.08] px-4 py-3">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#2dd4bf]" />
              <span className="font-display text-xs font-semibold tracking-tight text-[#f4f5f7]">
                Outbound Network Audit
              </span>
            </div>
            <button
              type="button"
              onClick={() => setIsOpen(false)}
              aria-label="Close network audit log"
              className="rounded-md p-1 text-[#6b7280] transition hover:bg-white/[0.06] hover:text-[#f4f5f7]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Proof Summary */}
          <div className="space-y-1.5 border-b border-white/[0.08] bg-[#0d0f14]/80 px-4 py-3 text-[11px]">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#9ca3af]">Raw lockfile bytes uploaded</span>
              <span className="inline-flex items-center gap-1.5 font-mono font-medium text-[#34d399] tabular">
                <CheckCircle2 className="h-3 w-3" />0 B
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#9ca3af]">Total opt-in requests</span>
              <span className="font-mono text-[#f4f5f7] tabular">
                {summary.count}{' '}
                <span className="text-[#6b7280]">
                  ({formatByteSize(summary.totalBytesSent)} sent)
                </span>
              </span>
            </div>
            <div className="flex items-start justify-between gap-3 pt-0.5">
              <span className="shrink-0 text-[#9ca3af]">Allowed hosts</span>
              <span className="text-right font-mono text-[10px] leading-relaxed text-[#6b7280]">
                api.osv.dev · api.deps.dev · raw.githubusercontent.com
              </span>
            </div>
          </div>

          {/* Request Ledger */}
          <div className="max-h-72 overflow-y-auto divide-y divide-white/[0.06]">
            {orderedEntries.length === 0 ? (
              <div className="px-4 py-7 text-center">
                <p className="text-xs font-medium text-[#f4f5f7]">
                  Zero outbound network requests recorded
                </p>
                <p className="mt-1 text-[11px] leading-relaxed text-[#6b7280]">
                  Lockfile parsing, graph traversal, CVSS scoring, and BSI/CycloneDX
                  export run 100% locally inside your browser Web Worker.
                </p>
              </div>
            ) : (
              orderedEntries.map((entry) => (
                <div key={entry.id} className="space-y-1 px-4 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="rounded border border-white/[0.08] bg-[#181c26] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#f4f5f7]">
                        {entry.method}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium tabular ${getStatusPillClass(
                          entry.status,
                        )}`}
                      >
                        {entry.status}
                      </span>
                      <span
                        title={`${entry.host}${entry.pathname}`}
                        className="truncate font-mono text-[11px] text-[#f4f5f7]"
                      >
                        {entry.host}
                        <span className="text-[#6b7280]">{entry.pathname}</span>
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-[10px] text-[#6b7280] tabular">
                      {formatDurationMs(entry.durationMs)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-[#9ca3af]">
                    <span className="truncate">{entry.note}</span>
                    <span className="shrink-0 font-mono text-[10px] text-[#6b7280] tabular">
                      {formatByteSize(entry.payloadBytesSent)}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Footer */}
          <div className="flex items-center justify-between border-t border-white/[0.08] px-4 py-2.5">
            <span className="text-[10px] text-[#6b7280]">
              Enforced by strict document CSP connect-src
            </span>
            <button
              type="button"
              disabled={entries.length === 0}
              onClick={onClear}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#181c26] px-2.5 py-1 text-[11px] font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Trash2 className="h-3 w-3" />
              <span>Clear</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
