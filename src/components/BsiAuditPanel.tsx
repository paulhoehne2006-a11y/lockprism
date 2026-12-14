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

const CATEGORY_ORDER: Array<{
  key: BsiCheckItem['category'];
  title: string;
  subtitle: string;
}> = [
  {
    key: 'sbom-metadata',
    title: 'SBOM Metadata',
    subtitle: 'Document provenance & UTC generation timestamp (§5.2.1)',
  },
  {
    key: 'component-required',
    title: 'Component Required (§5.2.2)',
    subtitle: 'Mandatory identity, relationship & SHA-512 hash coverage',
  },
  {
    key: 'component-additional',
    title: 'Component Additional (§5.2.3)',
    subtitle: 'Recommended SPDX license, supplier & BSI component properties',
  },
  {
    key: 'architecture',
    title: 'Architecture (§8.1.14)',
    subtitle: 'Strict SBOM / VEX separation via deterministic bom-ref linking',
  },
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
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');

  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, report.overallScore));
  const strokeDashoffset =
    circumference - (clampedScore / 100) * circumference;

  const scoreStrokeColor =
    clampedScore >= 80
      ? '#34d399'
      : clampedScore >= 50
        ? '#eab308'
        : '#f43f5e';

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

    return CATEGORY_ORDER.map((group) => ({
      ...group,
      items: filtered.filter((c) => c.category === group.key),
    })).filter((g) => g.items.length > 0);
  }, [report.checks, statusFilter]);

  return (
    <div className="h-full min-h-0 w-full overflow-y-auto bg-[#08090c] text-[#f4f5f7]">
      {/* Executive Readiness Header Strip */}
      <section
        aria-label="BSI readiness overview and remediation controls"
        className="grid grid-cols-1 border-b border-white/[0.08] bg-[#0d0f14] lg:grid-cols-12 lg:divide-x lg:divide-white/[0.08]"
      >
        {/* Left: Precision Radial Score Ring & Status Counters */}
        <div className="flex flex-col gap-5 px-4 py-5 sm:flex-row sm:items-center sm:px-6 lg:col-span-6">
          <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
            <svg
              className="h-28 w-28 -rotate-90"
              viewBox="0 0 104 104"
              role="img"
              aria-label={`BSI readiness score ${clampedScore}%`}
            >
              {/* Instrument dial subtle tick marks */}
              {Array.from({ length: 24 }, (_, idx) => {
                const angle = (idx / 24) * Math.PI * 2;
                const x1 = 52 + Math.cos(angle) * 47;
                const y1 = 52 + Math.sin(angle) * 47;
                const x2 = 52 + Math.cos(angle) * 50;
                const y2 = 52 + Math.sin(angle) * 50;
                return (
                  <line
                    key={idx}
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={
                      idx % 6 === 0
                        ? 'rgba(255,255,255,0.22)'
                        : 'rgba(255,255,255,0.08)'
                    }
                    strokeWidth={idx % 6 === 0 ? 1.5 : 1}
                  />
                );
              })}
              <circle
                cx="52"
                cy="52"
                r={radius}
                fill="none"
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="6"
              />
              <circle
                cx="52"
                cy="52"
                r={radius}
                fill="none"
                stroke={scoreStrokeColor}
                strokeWidth="6"
                strokeLinecap="butt"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                className="transition-[stroke-dashoffset] duration-500 ease-out"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-display text-2xl font-bold tracking-tight tabular text-[#f4f5f7]">
                {clampedScore}%
              </span>
              <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-[#6b7280]">
                Readiness
              </span>
            </div>
          </div>

          <div className="min-w-0 flex-1 space-y-2.5">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-display text-base font-semibold tracking-tight text-[#f4f5f7]">
                  EU CRA / BSI Compliance Engine
                </h1>
                <span className="rounded border border-white/[0.12] bg-[#12151c] px-1.5 py-0.5 font-mono text-[10px] text-[#d1d5db]">
                  {report.standardVersion}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-[#9ca3af]">
                Honest lockfile evaluation for{' '}
                <span className="font-mono text-[#d1d5db]">
                  {graph.rootName}@{graph.rootVersion}
                </span>{' '}
                ({graph.format} · {graph.nodes.length} components). Missing
                digests, licenses, or suppliers are never fabricated.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded border border-[#34d399]/25 bg-[#34d399]/10 px-2 py-0.5 font-mono text-[11px] tabular text-[#6ee7b7]">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                {report.passedChecks} Pass
              </span>
              <span className="inline-flex items-center gap-1.5 rounded border border-[#eab308]/25 bg-[#eab308]/10 px-2 py-0.5 font-mono text-[11px] tabular text-[#fde047]">
                <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                {report.partialChecks} Partial
              </span>
              <span className="inline-flex items-center gap-1.5 rounded border border-[#f43f5e]/25 bg-[#f43f5e]/10 px-2 py-0.5 font-mono text-[11px] tabular text-[#fda4af]">
                <XCircle className="h-3.5 w-3.5 shrink-0" />
                {report.gapChecks} Gap
              </span>
              <span className="font-mono text-[10px] tabular text-[#6b7280]">
                · {report.totalChecks} checks
              </span>
            </div>
          </div>
        </div>

        {/* Right: Live SBOM-Creator Input, Opt-In Remediation & Export Actions */}
        <div className="flex flex-col justify-between gap-4 border-t border-white/[0.08] px-4 py-5 sm:px-6 lg:col-span-6 lg:border-t-0">
          {/* SBOM-Creator §5.2.1 */}
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="bsi-sbom-creator-input"
                className="flex items-center gap-1.5 text-xs font-medium text-[#f4f5f7]"
              >
                <UserCheck className="h-3.5 w-3.5 text-[#2dd4bf]" />
                <span>SBOM-Creator (Email or URI)</span>
                <span className="font-mono text-[10px] text-[#6b7280]">
                  · §5.2.1
                </span>
              </label>
              {report.sbomCreatorConfigured ? (
                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#34d399]">
                  <CheckCircle2 className="h-3 w-3" />
                  Configured
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-[#fda4af]">
                  <XCircle className="h-3 w-3" />
                  Missing (§5.2.1 gap)
                </span>
              )}
            </div>
            <input
              id="bsi-sbom-creator-input"
              type="text"
              value={sbomCreator}
              onChange={(e) => onChangeSbomCreator(e.target.value)}
              placeholder="security@example.org"
              className="w-full rounded border border-white/[0.1] bg-[#08090c] px-3 py-1.5 font-mono text-xs text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
            />
          </div>

          {/* Opt-In Metadata Remediation + Studio / Export Cluster */}
          <div className="flex flex-col gap-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isEnrichingDepsDev || graph.nodes.length === 0}
                onClick={onTriggerDepsDevEnrich}
                className="inline-flex items-center gap-1.5 rounded border border-white/[0.14] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-[#2dd4bf]/50 hover:bg-[#181c26] disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isEnrichingDepsDev ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#2dd4bf]" />
                ) : (
                  <Tags className="h-3.5 w-3.5 text-[#2dd4bf]" />
                )}
                <span>Enrich Missing Licenses via deps.dev</span>
              </button>

              {isEnrichingDepsDev && (
                <button
                  type="button"
                  onClick={onAbortDepsDevEnrich}
                  className="inline-flex items-center gap-1 rounded border border-[#f43f5e]/35 bg-[#f43f5e]/10 px-2.5 py-1.5 text-xs font-medium text-[#fda4af] transition hover:bg-[#f43f5e]/20"
                >
                  <StopCircle className="h-3.5 w-3.5" />
                  <span>Cancel</span>
                </button>
              )}

              {isEnrichingDepsDev && depsDevProgress && (
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] tabular text-[#2dd4bf]">
                    {depsDevProgress.completed}/{depsDevProgress.total}
                  </span>
                  <div className="h-1.5 w-20 overflow-hidden bg-white/[0.08]">
                    <div
                      className="h-full bg-[#2dd4bf] transition-all duration-200"
                      style={{ width: `${depsDevPct}%` }}
                    />
                  </div>
                </div>
              )}

              {!isEnrichingDepsDev && depsDevResult && (
                <span className="font-mono text-[11px] tabular text-[#9ca3af]">
                  +{Object.keys(depsDevResult.enrichedLicenses).length} licenses
                  · +{Object.keys(depsDevResult.enrichedRepoUrls).length} repos
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-2.5">
              <button
                type="button"
                onClick={onOpenStudio}
                className="inline-flex items-center gap-1.5 rounded bg-[#f4f5f7] px-3 py-1.5 text-xs font-semibold text-[#08090c] transition hover:bg-white"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                <span>Open SBOM / VEX Studio</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>

              <button
                type="button"
                onClick={onDownloadSbom}
                className="inline-flex items-center gap-1.5 rounded border border-white/[0.1] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
              >
                <Download className="h-3.5 w-3.5 text-[#2dd4bf]" />
                <span>Download SBOM</span>
              </button>

              <button
                type="button"
                onClick={onDownloadVex}
                className="inline-flex items-center gap-1.5 rounded border border-white/[0.1] bg-[#12151c] px-2.5 py-1.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
              >
                <Download className="h-3.5 w-3.5 text-[#eab308]" />
                <span>Download VEX</span>
                <span className="font-mono text-[10px] tabular text-[#6b7280]">
                  ({findings.length})
                </span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Grouped BSI TR-03183-2 Compliance Matrix */}
      <section
        aria-label="BSI TR-03183-2 compliance matrix"
        className="mx-auto max-w-[1440px] space-y-5 px-4 py-5 sm:px-6"
      >
        <div className="flex flex-col gap-2.5 border-b border-white/[0.08] pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-sm font-semibold text-[#f4f5f7]">
              Requirement Coverage Matrix
            </h2>
            <p className="font-mono text-[11px] text-[#6b7280]">
              Evaluated at {report.generatedAtUtc} · §8.1.14 SBOM/VEX separation
              enforced
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'all', label: 'All', count: report.totalChecks },
                { id: 'gap', label: 'Gaps', count: report.gapChecks },
                { id: 'partial', label: 'Partial', count: report.partialChecks },
                { id: 'pass', label: 'Pass', count: report.passedChecks },
              ] as const
            ).map((tab) => {
              const active = statusFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] font-medium transition ${
                    active
                      ? 'border-white/[0.22] bg-[#181c26] text-[#f4f5f7]'
                      : 'border-white/[0.08] bg-[#0d0f14] text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f4f5f7]'
                  }`}
                >
                  {active && (
                    <span className="h-1.5 w-1.5 rounded-full bg-[#2dd4bf]" />
                  )}
                  <span>{tab.label}</span>
                  <span className="font-mono text-[10px] tabular text-[#6b7280]">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {groupedChecks.length === 0 ? (
          <div className="border border-white/[0.08] bg-[#0d0f14] px-4 py-8 text-center text-xs text-[#9ca3af]">
            No checks match the selected status filter.
          </div>
        ) : (
          <div className="space-y-4">
            {groupedChecks.map((group) => (
              <div
                key={group.key}
                className="border border-white/[0.08] bg-[#12151c]"
              >
                <div className="flex flex-col gap-0.5 border-b border-white/[0.08] bg-[#0d0f14] px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#2dd4bf]" />
                    <h3 className="font-display text-xs font-semibold uppercase tracking-[0.05em] text-[#f4f5f7]">
                      {group.title}
                    </h3>
                  </div>
                  <span className="text-[11px] text-[#6b7280]">
                    {group.subtitle}
                  </span>
                </div>

                <div className="divide-y divide-white/[0.06]">
                  {group.items.map((check) => (
                    <div
                      key={check.id}
                      className="grid grid-cols-1 gap-3 px-4 py-3 md:grid-cols-12 md:items-center"
                    >
                      {/* Section & Label */}
                      <div className="space-y-1 md:col-span-4">
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-white/[0.1] bg-[#08090c] px-1.5 py-0.5 font-mono text-[10px] tabular text-[#9ca3af]">
                            §{check.bsiSection}
                          </span>
                          <span className="text-xs font-medium text-[#f4f5f7]">
                            {check.label}
                          </span>
                        </div>
                      </div>

                      {/* Honest Technical Details */}
                      <div className="text-xs leading-relaxed text-[#9ca3af] md:col-span-5">
                        {check.details}
                      </div>

                      {/* Coverage Bar + Status Pill */}
                      <div className="flex items-center justify-between gap-3 md:col-span-3 md:justify-end">
                        <div className="w-28 space-y-1">
                          <div className="flex items-center justify-between font-mono text-[10px] tabular text-[#9ca3af]">
                            <span>
                              {check.coveredCount}/{check.totalCount}
                            </span>
                            <span className="text-[#f4f5f7]">
                              {check.coveragePercent}%
                            </span>
                          </div>
                          <div className="h-1 w-full overflow-hidden bg-white/[0.08]">
                            <div
                              className={`h-full transition-all duration-300 ${
                                check.status === 'pass'
                                  ? 'bg-[#34d399]'
                                  : check.status === 'partial'
                                    ? 'bg-[#eab308]'
                                    : 'bg-[#f43f5e]'
                              }`}
                              style={{ width: `${check.coveragePercent}%` }}
                            />
                          </div>
                        </div>
                        <StatusPill status={check.status} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Honest Compliance & CSAF-VEX Notes */}
        <section
          aria-label="Lockfile limitations and compliance notes"
          className="border border-white/[0.08] bg-[#0d0f14]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Info className="h-3.5 w-3.5 text-[#2dd4bf]" />
              <h3 className="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-[#d1d5db]">
                Honest Lockfile Limitations &amp; CSAF-VEX Architecture Notes
              </h3>
            </div>
            <span className="font-mono text-[10px] tabular text-[#6b7280]">
              {findings.length} VEX advisories isolated from SBOM (§8.1.14)
            </span>
          </div>

          <ul className="divide-y divide-white/[0.06] text-xs text-[#9ca3af]">
            {report.complianceNotes.map((note, idx) => (
              <li key={idx} className="flex items-start gap-2.5 px-4 py-2.5">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#6b7280]" />
                <span className="leading-relaxed">{note}</span>
              </li>
            ))}
          </ul>
        </section>
      </section>
    </div>
  );
}

function StatusPill({ status }: { status: BsiCheckStatus }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex w-18 shrink-0 items-center justify-center gap-1 rounded border border-[#34d399]/25 bg-[#34d399]/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#6ee7b7]">
        <CheckCircle2 className="h-3 w-3" />
        Pass
      </span>
    );
  }
  if (status === 'partial') {
    return (
      <span className="inline-flex w-18 shrink-0 items-center justify-center gap-1 rounded border border-[#eab308]/25 bg-[#eab308]/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#fde047]">
        <AlertCircle className="h-3 w-3" />
        Partial
      </span>
    );
  }
  return (
    <span className="inline-flex w-18 shrink-0 items-center justify-center gap-1 rounded border border-[#f43f5e]/25 bg-[#f43f5e]/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#fda4af]">
      <XCircle className="h-3 w-3" />
      Gap
    </span>
  );
}
