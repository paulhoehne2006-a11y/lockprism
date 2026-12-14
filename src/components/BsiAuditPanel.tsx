import { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Code2,
  FileCheck2,
  Info,
  ShieldCheck,
  UserCheck,
  XCircle,
} from 'lucide-react';
import type {
  BsiAuditReport,
  BsiCheckStatus,
  DependencyGraph,
  VulnerabilityFinding,
} from '../core/types';
import {
  exportCycloneDxSbom,
  exportCycloneDxVex,
} from '../core/compliance/cyclonedxExporter';

interface BsiAuditPanelProps {
  graph: DependencyGraph;
  auditReport: BsiAuditReport;
  findings: VulnerabilityFinding[];
  sbomCreator: string;
  onSbomCreatorChange: (value: string) => void;
}

export function BsiAuditPanel({
  graph,
  auditReport,
  findings,
  sbomCreator,
  onSbomCreatorChange,
}: BsiAuditPanelProps) {
  const [showSeparationPreview, setShowSeparationPreview] = useState(false);

  const previewDocs = useMemo(() => {
    if (!showSeparationPreview) return null;
    const creator = sbomCreator.trim() || undefined;
    const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
    const sbom = exportCycloneDxSbom(graph, { creator, serialNumber });
    const vex = exportCycloneDxVex(graph, findings, { creator, sbomSerialNumber: serialNumber });

    const sbomComponents = Array.isArray(sbom.components)
      ? sbom.components.slice(0, 2)
      : [];
    const vexVulns = Array.isArray(vex.vulnerabilities)
      ? vex.vulnerabilities.slice(0, 2)
      : [];

    return {
      sbomHasVulnerabilitiesKey: 'vulnerabilities' in sbom,
      sbomSnippet: JSON.stringify(
        {
          bomFormat: sbom.bomFormat,
          specVersion: sbom.specVersion,
          serialNumber: sbom.serialNumber,
          metadata: sbom.metadata,
          componentsSample: sbomComponents,
          vulnerabilitiesKeyPresent: 'vulnerabilities' in sbom,
        },
        null,
        2,
      ),
      vexSnippet: JSON.stringify(
        {
          bomFormat: vex.bomFormat,
          specVersion: vex.specVersion,
          serialNumber: vex.serialNumber,
          metadata: vex.metadata,
          vulnerabilitiesCount: Array.isArray(vex.vulnerabilities)
            ? vex.vulnerabilities.length
            : 0,
          vulnerabilitiesSample: vexVulns,
        },
        null,
        2,
      ),
    };
  }, [findings, graph, sbomCreator, showSeparationPreview]);

  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset =
    circumference - (auditReport.overallScore / 100) * circumference;

  const scoreStrokeColor =
    auditReport.overallScore >= 80
      ? '#10b981'
      : auditReport.overallScore >= 50
        ? '#f59e0b'
        : '#f43f5e';

  return (
    <div className="space-y-4">
      {/* Top Row: Readiness Scorecard + Live SBOM-Creator Input */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Scorecard */}
        <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:flex-row sm:items-center lg:col-span-6">
          <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
            <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96">
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="8"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke={scoreStrokeColor}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                className="transition-all duration-300"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-xl font-bold text-slate-100">
                {auditReport.overallScore}%
              </span>
              <span className="font-mono text-[9px] uppercase text-slate-400">
                Readiness
              </span>
            </div>
          </div>

          <div className="min-w-0 flex-1 space-y-2">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">
                  EU CRA / {auditReport.standardVersion}
                </h2>
                <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                  Honest Lockfile Audit
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                Evaluates lockfile completeness without fabricating missing
                checksums, licenses, or supplier metadata.
              </p>
            </div>

            <div className="flex flex-wrap gap-2 text-xs">
              <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {auditReport.passedChecks} Pass
              </span>
              <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                <AlertCircle className="h-3.5 w-3.5" />
                {auditReport.partialChecks} Partial
              </span>
              <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                <XCircle className="h-3.5 w-3.5" />
                {auditReport.gapChecks} Gap
              </span>
            </div>
          </div>
        </div>

        {/* Live SBOM Creator Input */}
        <div className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-6">
          <div className="space-y-1">
            <label
              htmlFor="sbom-creator-input"
              className="flex items-center gap-1.5 text-xs font-semibold text-slate-200"
            >
              <UserCheck className="h-4 w-4 text-cyan-400" />
              <span>SBOM-Creator (Email or URL) · Section 5.2.1</span>
            </label>
            <p className="text-xs text-slate-400">
              Required by BSI TR-03183-2. Entering your security contact or
              entity URL updates this audit live and embeds it into exported
              CycloneDX 1.6 SBOM &amp; VEX documents.
            </p>
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input
              id="sbom-creator-input"
              type="text"
              value={sbomCreator}
              onChange={(e) => onSbomCreatorChange(e.target.value)}
              placeholder="security@example.org"
              className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            {auditReport.sbomCreatorConfigured ? (
              <span className="inline-flex shrink-0 items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-1.5 font-mono text-[11px] text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Configured
              </span>
            ) : (
              <span className="inline-flex shrink-0 items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/15 px-2.5 py-1.5 font-mono text-[11px] text-rose-300">
                <XCircle className="h-3.5 w-3.5" />
                Missing Creator
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Section 8.1.14 SBOM/VEX Separation Callout + Live Preview Toggle */}
      <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            <div>
              <h3 className="text-xs font-semibold text-emerald-200">
                BSI TR-03183-2 Section 8.1.14 Separation Guarantee
              </h3>
              <p className="mt-0.5 text-xs text-emerald-100/80">
                Exported CycloneDX 1.6 SBOM JSON strictly omits any{' '}
                <code className="rounded bg-slate-950/80 px-1 py-0.5 font-mono text-[11px]">
                  vulnerabilities
                </code>{' '}
                key. Vulnerability advisories are exported separately as
                CycloneDX 1.6 VEX JSON (or recommended CSAF-VEX) linked via{' '}
                <code className="rounded bg-slate-950/80 px-1 py-0.5 font-mono text-[11px]">
                  bom-ref
                </code>
                .
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowSeparationPreview((v) => !v)}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/25"
          >
            <Code2 className="h-3.5 w-3.5" />
            <span>
              {showSeparationPreview
                ? 'Hide SBOM / VEX JSON Preview'
                : 'Preview SBOM / VEX Separation'}
            </span>
          </button>
        </div>

        {showSeparationPreview && previewDocs && (
          <div className="mt-3 grid gap-3 lg:grid-cols-2">
            <div className="min-w-0 rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-2 flex items-center justify-between text-[11px]">
                <span className="font-semibold text-cyan-300">
                  CycloneDX 1.6 SBOM
                </span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  &apos;vulnerabilities&apos; in sbom ==={' '}
                  {String(previewDocs.sbomHasVulnerabilitiesKey)}
                </span>
              </div>
              <pre className="max-h-60 overflow-auto font-mono text-[11px] leading-relaxed text-slate-300">
                {previewDocs.sbomSnippet}
              </pre>
            </div>

            <div className="min-w-0 rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="mb-2 flex items-center justify-between text-[11px]">
                <span className="font-semibold text-amber-300">
                  Separate CycloneDX 1.6 VEX
                </span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  Linked via affects[].ref → bom-ref
                </span>
              </div>
              <pre className="max-h-60 overflow-auto font-mono text-[11px] leading-relaxed text-slate-300">
                {previewDocs.vexSnippet}
              </pre>
            </div>
          </div>
        )}
      </div>

      {/* Field-by-field Checks */}
      <div className="grid gap-3 md:grid-cols-2">
        {auditReport.checks.map((check) => (
          <article
            key={check.id}
            className="flex flex-col justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3.5"
          >
            <div className="space-y-1.5">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      §{check.bsiSection}
                    </span>
                    <span className="font-mono text-[10px] uppercase text-slate-500">
                      {check.category}
                    </span>
                  </div>
                  <h3 className="mt-1 text-xs font-semibold text-slate-100">
                    {check.label}
                  </h3>
                </div>

                <StatusPill status={check.status} />
              </div>

              <p className="text-xs leading-relaxed text-slate-300">
                {check.details}
              </p>
            </div>

            <div className="space-y-1 pt-1">
              <div className="flex items-center justify-between font-mono text-[10px] text-slate-400">
                <span>
                  Coverage: {check.coveredCount}/{check.totalCount}
                </span>
                <span>{check.coveragePercent}%</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full transition-all duration-300 ${
                    check.status === 'pass'
                      ? 'bg-emerald-400'
                      : check.status === 'partial'
                        ? 'bg-amber-400'
                        : 'bg-rose-400'
                  }`}
                  style={{ width: `${check.coveragePercent}%` }}
                />
              </div>
            </div>
          </article>
        ))}
      </div>

      {/* Honesty & Lockfile Limitation Notes */}
      {auditReport.complianceNotes.length > 0 && (
        <section className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/40 p-4">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Info className="h-4 w-4 text-cyan-400" />
            <span>Lockfile Limitations &amp; Compliance Notes</span>
          </h3>
          <ul className="space-y-1.5 text-xs text-slate-300">
            {auditReport.complianceNotes.map((note, idx) => (
              <li key={idx} className="flex items-start gap-2">
                <FileCheck2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function StatusPill({ status }: { status: BsiCheckStatus }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
        <CheckCircle2 className="h-3 w-3" />
        Pass
      </span>
    );
  }
  if (status === 'partial') {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-300">
        <AlertCircle className="h-3 w-3" />
        Partial
      </span>
    );
  }
  return (
    <span className="inline-flex shrink-0 items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
      <XCircle className="h-3 w-3" />
      Gap
    </span>
  );
}
