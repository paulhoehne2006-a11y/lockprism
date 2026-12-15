import { useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, Shield, Trash2, X } from 'lucide-react';
import { useT, type Messages } from '../i18n';
import { Badge, type BadgeTone } from './Badge';
import type { NetworkAuditEntry } from './networkTracker';
import { formatDurationMs } from './uiHelpers';

export interface NetworkAuditPopoverProps {
  entries: NetworkAuditEntry[];
  onClear: () => void;
  authWorkerHost?: string;
}

function formatByteSize(bytes: number): string {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getStatusTone(status: NetworkAuditEntry['status']): BadgeTone {
  if (typeof status === 'number') {
    if (status >= 200 && status < 300) return 'accent';
    if (status >= 400 && status < 500) return 'warning';
    return 'danger';
  }
  if (status === 'aborted') return 'neutral';
  return 'danger';
}

function formatEntryNote(entry: NetworkAuditEntry, t: Messages): string {
  switch (entry.purpose) {
    case 'osv-querybatch': {
      const match = /(\d+)\s+PURL/.exec(entry.note);
      if (match) {
        return t.network.notes.osvBatchCount(Number(match[1]));
      }
      return t.network.notes.osvBatchGeneric;
    }
    case 'osv-vuln': {
      const segments = entry.pathname.split('/').filter(Boolean);
      const id = segments[segments.length - 1];
      if (!id) return t.network.notes.osvVulnGeneric;
      try {
        return t.network.notes.osvVulnId(decodeURIComponent(id));
      } catch {
        return t.network.notes.osvVulnId(id);
      }
    }
    case 'deps-dev':
      return t.network.notes.depsDev;
    case 'github-raw': {
      const segments = entry.pathname.split('/').filter(Boolean);
      const file = segments[segments.length - 1];
      return file
        ? t.network.notes.githubFile(file)
        : t.network.notes.githubGeneric;
    }
    case 'github-api':
      return t.network.notes.githubApi;
    case 'github-auth':
      return t.network.notes.githubAuth;
    case 'other':
    default:
      return t.network.notes.other(entry.host);
  }
}

export function NetworkAuditPopover({
  entries,
  onClear,
  authWorkerHost,
}: NetworkAuditPopoverProps) {
  const { t } = useT();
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
        aria-label={t.network.triggerTitle}
        title={t.network.triggerTitle}
        className={`inline-flex h-7 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-[6px] border px-2 text-xs transition sm:px-2.5 tabular ${
          isOpen
            ? 'border-white/[0.16] bg-[#191d26] text-[#f3f4f6]'
            : 'border-white/[0.08] bg-[#13161d] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
        }`}
      >
        <span
          className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#26b5a4]"
          aria-hidden="true"
        />
        {summary.count === 0 ? (
          <>
            <span className="hidden sm:inline">{t.network.localZeroFull}</span>
            <span className="font-mono text-[11px] sm:hidden">0</span>
          </>
        ) : (
          <span className="max-w-[160px] truncate sm:max-w-[200px]">
            <span className="sm:hidden font-mono text-[11px]">
              {t.network.reqCountShort(summary.count)}
            </span>
            <span className="hidden sm:inline">
              {t.network.reqCountFull(summary.count)}
            </span>
            {summary.hostSummary && (
              <span className="hidden font-mono text-[11px] text-[#717887] xl:inline">
                {' '}
                · {summary.hostSummary}
              </span>
            )}
          </span>
        )}
      </button>

      {isOpen && (
        <div
          role="dialog"
          aria-label={t.network.dialogAria}
          className="animate-lp-fade-up absolute right-0 top-full z-50 mt-2 w-[min(440px,calc(100vw-1.5rem))] rounded-[8px] border border-white/[0.12] bg-[#13161d] shadow-xl shadow-black/60"
        >
          <div className="flex items-center justify-between border-b border-white/[0.08] px-4 py-3">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#26b5a4]" />
              <span className="text-xs font-semibold text-[#f3f4f6]">
                {t.network.title}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setIsOpen(false)}
              aria-label={t.network.closeAria}
              className="rounded-[6px] p-1 text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="space-y-1.5 border-b border-white/[0.08] bg-[#0e1015] px-4 py-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#9ca3af]">{t.network.rawBytesLabel}</span>
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-[#62d4c5] tabular">
                <CheckCircle2 className="h-3 w-3" />0 B
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[#9ca3af]">
                {t.network.totalRequestsLabel}
              </span>
              <span className="font-mono text-[11px] text-[#f3f4f6] tabular">
                {summary.count}{' '}
                <span className="font-sans text-[#717887]">
                  ({t.network.sentSuffix(formatByteSize(summary.totalBytesSent))})
                </span>
              </span>
            </div>
            <div className="flex items-start justify-between gap-3 pt-0.5">
              <span className="shrink-0 text-[#9ca3af]">
                {t.network.allowedHostsLabel}
              </span>
              <span className="text-right font-mono text-[10px] leading-relaxed text-[#717887]">
                api.osv.dev · api.deps.dev · raw.githubusercontent.com · api.github.com
                {authWorkerHost ? ` · ${authWorkerHost}` : ''}
              </span>
            </div>
          </div>

          <div className="max-h-72 divide-y divide-white/[0.06] overflow-y-auto">
            {orderedEntries.length === 0 ? (
              <div className="px-4 py-7 text-center">
                <p className="text-xs font-medium text-[#f3f4f6]">
                  {t.network.emptyTitle}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-[#717887]">
                  {t.network.emptyBody}
                </p>
              </div>
            ) : (
              orderedEntries.map((entry) => {
                const statusLabel =
                  entry.status === 'aborted'
                    ? t.network.statusAborted
                    : entry.status === 'error'
                      ? t.network.statusError
                      : String(entry.status);

                return (
                  <div key={entry.id} className="space-y-1 px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <Badge tone="neutral" mono>
                          {entry.method}
                        </Badge>
                        <Badge tone={getStatusTone(entry.status)} mono>
                          {statusLabel}
                        </Badge>
                        <span
                          title={`${entry.host}${entry.pathname}`}
                          className="truncate font-mono text-[11px] text-[#f3f4f6]"
                        >
                          {entry.host}
                          <span className="text-[#717887]">{entry.pathname}</span>
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-[#717887] tabular">
                        {formatDurationMs(entry.durationMs)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-[#9ca3af]">
                      <span className="truncate">{formatEntryNote(entry, t)}</span>
                      <span className="shrink-0 font-mono text-[10px] text-[#717887] tabular">
                        {formatByteSize(entry.payloadBytesSent)}
                      </span>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between border-t border-white/[0.08] px-4 py-2.5">
            <span className="text-[11px] text-[#717887]">
              {t.network.footerCsp}
            </span>
            <button
              type="button"
              disabled={entries.length === 0}
              onClick={onClear}
              className="inline-flex h-7 items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#191d26] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Trash2 className="h-3 w-3" />
              <span>{t.common.clear}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
