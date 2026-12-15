import { useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Download,
  FileCheck2,
  FileCode2,
  Info,
  Loader2,
  ShieldCheck,
  StopCircle,
  Tags,
  UserCheck,
  XCircle,
} from 'lucide-react';
import type {
  BsiAuditReport,
  BsiCheckItem,
  BsiCheckStatus,
  DependencyGraph,
  DepsDevEnrichmentResult,
  VulnerabilityFinding,
} from '../core/types';
import { useT } from '../i18n';
import { Badge } from './Badge';

export interface BsiAuditPanelProps {
  graph: DependencyGraph;
  report: BsiAuditReport;
  findings: VulnerabilityFinding[];
  sbomCreator: string;
  onChangeSbomCreator: (value: string) => void;
  isEnrichingDepsDev: boolean;
  depsDevProgress: { completed: number; total: number } | null;
  depsDevResult: DepsDevEnrichmentResult | null;
  onTriggerDepsDevEnrich: () => void;
  onAbortDepsDevEnrich: () => void;
  onOpenStudio: () => void;
  onDownloadSbom: () => void;
  onDownloadVex: () => void;
}

type StatusFilter = 'all' | 'gap' | 'partial' | 'pass';

const CATEGORY_KEYS: ReadonlyArray<BsiCheckItem['category']> = [
  'sbom-metadata',
  'component-required',
  'component-additional',
  'architecture',
];

export function BsiAuditPanel({
  graph,
  report,
  findings,
  sbomCreator,
  onChangeSbomCreator,
  isEnrichingDepsDev,
  depsDevProgress,
  depsDevResult,
  onTriggerDepsDevEnrich,
  onAbortDepsDevEnrich,
  onOpenStudio,
  onDownloadSbom,
  onDownloadVex,
}: BsiAuditPanelProps) {
  const { t } = useT();
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');

  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, report.overallScore));
  const strokeDashoffset =
    circumference - (clampedScore / 100) * circumference;

  const scoreStrokeColor =
    clampedScore >= 80
      ? '#26b5a4'
      : clampedScore >= 50
        ? '#d99b26'
        : '#dc4c64';

  const depsDevPct =
    depsDevProgress && depsDevProgress.total > 0
      ? Math.min(
          100,
          Math.round(
            (depsDevProgress.completed / depsDevProgress.total) * 100,
          ),
        )
      : 0;

  const groupedChecks = useMemo(() => {
    const filtered =
      statusFilter === 'all'
        ? report.checks
        : report.checks.filter((c) => c.status === statusFilter);

    return CATEGORY_KEYS.map((key) => ({
      key,
      title: t.bsi.categories[key].title,
      subtitle: t.bsi.categories[key].subtitle,
      items: filtered.filter((c) => c.category === key),
    })).filter((g) => g.items.length > 0);
  }, [report.checks, statusFilter, t]);

  return (
    <div className="h-full min-h-0 w-full overflow-y-auto rounded-[8px] border border-white/[0.08] bg-[#0e1015] text-[#f3f4f6]">
      {/* Readiness Header */}
      <section
        aria-label={t.bsi.overviewAria}
        className="grid grid-cols-1 border-b border-white/[0.08] bg-[#0e1015] lg:grid-cols-12 lg:divide-x lg:divide-white/[0.08]"
      >
        <div className="flex flex-col gap-5 px-5 py-5 sm:flex-row sm:items-center sm:px-6 lg:col-span-6">
          <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
            <svg
              className="h-24 w-24 -rotate-90"
              viewBox="0 0 96 96"
              role="img"
              aria-label={t.bsi.scoreRingAria(clampedScore)}
            >
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="5"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke={scoreStrokeColor}
                strokeWidth="5"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                className="transition-[stroke-dashoffset] duration-500 ease-out"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-xl font-semibold tracking-tight text-[#f3f4f6] tabular">
                {clampedScore}%
              </span>
              <span className="text-[10px] text-[#717887]">
                {t.bsi.readiness}
              </span>
            </div>
          </div>

          <div className="min-w-0 flex-1 space-y-2.5">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-display text-lg font-semibold tracking-tight text-[#f3f4f6]">
                  {t.bsi.title}
                </h1>
                <Badge tone="neutral" mono>
                  {report.standardVersion}
                </Badge>
              </div>
              <p className="text-xs leading-relaxed text-[#9ca3af]">
                {t.bsi.introBefore}
                <span className="font-mono text-[#d1d5db]">
                  {graph.rootName}@{graph.rootVersion}
                </span>
                {t.bsi.introMiddle(graph.format, graph.nodes.length)}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="accent">
                <CheckCircle2 className="h-3 w-3 shrink-0" />
                {t.bsi.passedCount(report.passedChecks)}
              </Badge>
              <Badge tone="warning">
                <AlertCircle className="h-3 w-3 shrink-0" />
                {t.bsi.partialCount(report.partialChecks)}
              </Badge>
              <Badge tone="danger">
                <XCircle className="h-3 w-3 shrink-0" />
                {t.bsi.gapCount(report.gapChecks)}
              </Badge>
              <span className="ml-1 text-[11px] text-[#717887] tabular">
                {t.bsi.totalChecks(report.totalChecks)}
              </span>
            </div>
          </div>
        </div>

        {/* Creator & Actions */}
        <div className="flex flex-col justify-between gap-4 border-t border-white/[0.08] px-5 py-5 sm:px-6 lg:col-span-6 lg:border-t-0">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="bsi-sbom-creator-input"
                className="flex items-center gap-1.5 text-xs font-medium text-[#d1d5db]"
              >
                <UserCheck className="h-3.5 w-3.5 text-[#9ca3af]" />
                <span>{t.bsi.creatorLabel}</span>
                <span className="font-mono text-[11px] text-[#717887]">
                  §5.2.1
                </span>
              </label>
              {report.sbomCreatorConfigured ? (
                <span className="inline-flex items-center gap-1 text-[11px] text-[#62d4c5]">
                  <CheckCircle2 className="h-3 w-3" />
                  {t.bsi.creatorConfigured}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-[11px] text-[#f18f9f]">
                  <XCircle className="h-3 w-3" />
                  {t.bsi.creatorMissing}
                </span>
              )}
            </div>
            <input
              id="bsi-sbom-creator-input"
              type="text"
              value={sbomCreator}
              onChange={(e) => onChangeSbomCreator(e.target.value)}
              placeholder={t.bsi.creatorPlaceholder}
              data-focus-ring="inset"
              className="h-8 w-full rounded-[6px] border border-white/[0.1] bg-[#090a0d] px-3 font-mono text-xs text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] focus:border-[#26b5a4]"
            />
          </div>

          <div className="flex flex-col gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isEnrichingDepsDev || graph.nodes.length === 0}
                onClick={onTriggerDepsDevEnrich}
                className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-3 text-xs font-medium text-[#f3f4f6] transition hover:border-white/[0.18] hover:bg-[#191d26] disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isEnrichingDepsDev ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#26b5a4]" />
                ) : (
                  <Tags className="h-3.5 w-3.5 text-[#9ca3af]" />
                )}
                <span>{t.bsi.enrichButton}</span>
              </button>

              {isEnrichingDepsDev && (
                <button
                  type="button"
                  onClick={onAbortDepsDevEnrich}
                  className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-[#dc4c64]/30 bg-[#dc4c64]/10 px-2.5 text-xs font-medium text-[#f18f9f] transition hover:bg-[#dc4c64]/18"
                >
                  <StopCircle className="h-3.5 w-3.5" />
                  <span>{t.common.cancel}</span>
                </button>
              )}

              {isEnrichingDepsDev && depsDevProgress && (
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-[#62d4c5] tabular">
                    {depsDevProgress.completed}/{depsDevProgress.total}
                  </span>
                  <div className="h-1.5 w-20 overflow-hidden rounded-full bg-white/[0.08]">
                    <div
                      className="h-full bg-[#26b5a4] transition-all duration-200"
                      style={{ width: `${depsDevPct}%` }}
                    />
                  </div>
                </div>
              )}

              {!isEnrichingDepsDev && depsDevResult && (
                <span className="text-xs text-[#9ca3af] tabular">
                  {t.bsi.enrichResult(
                    Object.keys(depsDevResult.enrichedLicenses).length,
                    Object.keys(depsDevResult.enrichedRepoUrls).length,
                  )}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-2.5">
              <button
                type="button"
                onClick={onOpenStudio}
                className="inline-flex h-8 items-center gap-1.5 rounded-[6px] bg-[#f3f4f6] px-3 text-xs font-semibold text-[#090a0d] transition hover:bg-white"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                <span>{t.bsi.openStudio}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>

              <button
                type="button"
                onClick={onDownloadSbom}
                className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-3 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6]"
              >
                <Download className="h-3.5 w-3.5 text-[#9ca3af]" />
                <span>{t.bsi.downloadSbom}</span>
              </button>

              <button
                type="button"
                onClick={onDownloadVex}
                className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-3 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6]"
              >
                <Download className="h-3.5 w-3.5 text-[#9ca3af]" />
                <span>{t.bsi.downloadVex}</span>
                <span className="font-mono text-[10px] text-[#717887] tabular">
                  ({findings.length})
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Compliance Matrix */}
      <section
        aria-label={t.bsi.matrixAria}
        className="mx-auto max-w-[1440px] space-y-5 bg-[#090a0d] px-5 py-5 sm:px-6"
      >
        <div className="flex flex-col gap-2.5 border-b border-white/[0.08] pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-sm font-semibold text-[#f3f4f6]">
              {t.bsi.matrixTitle}
            </h2>
            <p className="mt-0.5 text-xs text-[#717887] tabular">
              {t.bsi.evaluatedAt(report.generatedAtUtc)}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'all', label: t.bsi.filterAll, count: report.totalChecks },
                { id: 'gap', label: t.bsi.filterGaps, count: report.gapChecks },
                {
                  id: 'partial',
                  label: t.bsi.filterPartial,
                  count: report.partialChecks,
                },
                {
                  id: 'pass',
                  label: t.bsi.filterPass,
                  count: report.passedChecks,
                },
              ] as const
            ).map((tab) => {
              const active = statusFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setStatusFilter(tab.id)}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition ${
                    active
                      ? 'border-white/[0.18] bg-[#191d26] text-[#f3f4f6]'
                      : 'border-white/[0.08] bg-[#0e1015] text-[#9ca3af] hover:border-white/[0.15] hover:text-[#f3f4f6]'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono text-[10px] text-[#717887] tabular">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {groupedChecks.length === 0 ? (
          <div className="rounded-[8px] border border-white/[0.08] bg-[#0e1015] px-4 py-8 text-center text-xs text-[#9ca3af]">
            {t.bsi.emptyFiltered}
          </div>
        ) : (
          <div className="space-y-4">
            {groupedChecks.map((group) => (
              <div
                key={group.key}
                className="overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#13161d]"
              >
                <div className="flex flex-col gap-0.5 border-b border-white/[0.08] bg-[#0e1015] px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#9ca3af]" />
                    <h3 className="text-xs font-semibold text-[#f3f4f6]">
                      {group.title}
                    </h3>
                  </div>
                  <span className="text-[11px] text-[#717887]">
                    {group.subtitle}
                  </span>
                </div>

                <div className="divide-y divide-white/[0.06]">
                  {group.items.map((check) => (
                    <div
                      key={check.id}
                      className="grid grid-cols-1 gap-3 px-4 py-3 md:grid-cols-12 md:items-center"
                    >
                      <div className="flex items-center gap-2 md:col-span-4">
                        <Badge tone="neutral" mono>
                          §{check.bsiSection}
                        </Badge>
                        <span className="text-xs font-medium text-[#f3f4f6]">
                          {check.label}
                        </span>
                      </div>

                      <div className="text-xs leading-relaxed text-[#9ca3af] md:col-span-5">
                        {check.details}
                      </div>

                      <div className="flex items-center justify-between gap-3 md:col-span-3 md:justify-end">
                        <div className="w-24 space-y-1">
                          <div className="flex items-center justify-between font-mono text-[10px] text-[#9ca3af] tabular">
                            <span>
                              {check.coveredCount}/{check.totalCount}
                            </span>
                            <span className="text-[#f3f4f6]">
                              {check.coveragePercent}%
                            </span>
                          </div>
                          <div className="h-1 w-full overflow-hidden rounded-full bg-white/[0.08]">
                            <div
                              className={`h-full transition-all duration-300 ${
                                check.status === 'pass'
                                  ? 'bg-[#26b5a4]'
                                  : check.status === 'partial'
                                    ? 'bg-[#d99b26]'
                                    : 'bg-[#dc4c64]'
                              }`}
                              style={{ width: `${check.coveragePercent}%` }}
                            />
                          </div>
                        </div>
                        <StatusBadge status={check.status} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Limitations & Notes */}
        <section
          aria-label={t.bsi.notesAria}
          className="overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#0e1015]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Info className="h-3.5 w-3.5 text-[#9ca3af]" />
              <h3 className="text-xs font-medium text-[#d1d5db]">
                {t.bsi.notesTitle}
              </h3>
            </div>
            <span className="text-[11px] text-[#717887] tabular">
              {t.bsi.notesVexCount(findings.length)}
            </span>
          </div>

          <ul className="divide-y divide-white/[0.06] text-xs text-[#9ca3af]">
            {report.complianceNotes.map((note, idx) => (
              <li key={idx} className="flex items-start gap-2.5 px-4 py-2.5">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#717887]" />
                <span className="leading-relaxed">{note}</span>
              </li>
            ))}
          </ul>
        </section>
      </section>
    </div>
  );
}

function StatusBadge({ status }: { status: BsiCheckStatus }) {
  const { t } = useT();
  if (status === 'pass') {
    return (
      <Badge tone="accent" className="min-w-[76px]">
        <CheckCircle2 className="h-3 w-3" />
        {t.bsi.status.pass}
      </Badge>
    );
  }
  if (status === 'partial') {
    return (
      <Badge tone="warning" className="min-w-[76px]">
        <AlertCircle className="h-3 w-3" />
        {t.bsi.status.partial}
      </Badge>
    );
  }
  return (
    <Badge tone="danger" className="min-w-[76px]">
      <XCircle className="h-3 w-3" />
      {t.bsi.status.gap}
    </Badge>
  );
}
