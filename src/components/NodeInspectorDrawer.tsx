import { useState } from 'react';
import {
  Check,
  ChevronRight,
  Copy,
  ExternalLink,
  GitCommitHorizontal,
  Hash,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  VulnerabilityFinding,
} from '../core/types';
import {
  getSeverityBadgeClasses,
  parseCvssVectorMetrics,
  safeHttpUrl,
  SEVERITY_RANK,
} from './uiHelpers';

interface NodeInspectorDrawerProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  node: PackageNode | null;
  findings: VulnerabilityFinding[];
  onClose: () => void;
  onSelectNode: (nodeId: string) => void;
}

export function NodeInspectorDrawer({
  graph,
  metrics,
  node,
  findings,
  onClose,
  onSelectNode,
}: NodeInspectorDrawerProps) {
  const [copiedPurl, setCopiedPurl] = useState(false);

  if (!node) return null;

  const attackPath = metrics.attackPathsByNode[node.id] ?? [];
  const chokepoint = metrics.chokepoints.find((c) => c.packageId === node.id);
  const dupGroup = metrics.duplicatePackages.find(
    (d) => d.name === node.name && d.ecosystem === node.ecosystem,
  );

  const sortedFindings = [...findings].sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      (b.cvss31Score ?? -1) - (a.cvss31Score ?? -1),
  );

  const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));

  const handleCopyPurl = async () => {
    try {
      await navigator.clipboard.writeText(node.id);
      setCopiedPurl(true);
      window.setTimeout(() => setCopiedPurl(false), 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label={`Inspect package ${node.name}`}
      onClick={onClose}
    >
      <aside
        className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-slate-950 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                {node.ecosystem}
              </span>
              {node.isDirect ? (
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  direct
                </span>
              ) : (
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  transitive · depth {node.depth}
                </span>
              )}
              {node.isDev && (
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  dev
                </span>
              )}
              {node.isLocal && (
                <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                  local workspace/path
                </span>
              )}
              {dupGroup && (
                <span className="rounded border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                  duplicate ({dupGroup.versions.join(', ')})
                </span>
              )}
            </div>

            <h2 className="truncate text-lg font-semibold text-slate-100">
              {node.name}{' '}
              <span className="font-mono text-sm font-normal text-cyan-300">
                @{node.version}
              </span>
            </h2>

            <div className="flex items-center gap-2">
              <code className="truncate rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                {node.id}
              </code>
              <button
                type="button"
                onClick={handleCopyPurl}
                aria-label="Copy Package PURL"
                className="shrink-0 rounded border border-slate-800 bg-slate-900 p-1 text-slate-400 transition hover:border-slate-700 hover:text-slate-200"
              >
                {copiedPurl ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {/* Shortest Root-to-Package Attack Path */}
          <section className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <GitCommitHorizontal className="h-3.5 w-3.5 text-cyan-400" />
                <span>Shortest Root-to-Package Attack Path</span>
              </h3>
              <span className="font-mono text-[11px] text-slate-400">
                {attackPath.length > 0 ? `${attackPath.length} hop(s)` : 'Unreachable'}
              </span>
            </div>

            {attackPath.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 font-mono text-[11px] text-cyan-200">
                  {graph.rootName}@{graph.rootVersion}
                </span>
                {attackPath.map((hopId) => {
                  const hopNode = nodeMap.get(hopId);
                  const isCurrent = hopId === node.id;
                  return (
                    <span key={hopId} className="inline-flex items-center gap-1.5">
                      <ChevronRight className="h-3.5 w-3.5 text-slate-600" />
                      <button
                        type="button"
                        onClick={() => onSelectNode(hopId)}
                        className={`rounded-md border px-2 py-1 font-mono text-[11px] transition ${
                          isCurrent
                            ? 'border-amber-400/60 bg-amber-500/15 font-semibold text-amber-200'
                            : 'border-slate-700 bg-slate-950 text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200'
                        }`}
                      >
                        {hopNode
                          ? `${hopNode.name}@${hopNode.version}`
                          : hopId}
                      </button>
                    </span>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                No path from direct dependencies was found in the lockfile graph.
              </p>
            )}
          </section>

          {/* Package Metadata & Integrity */}
          <section className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-900/40 p-3.5">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Hash className="h-3.5 w-3.5 text-slate-400" />
              <span>Package Metadata &amp; Integrity</span>
            </h3>

            <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
              <MetaRow
                label="Blast Radius"
                value={
                  chokepoint
                    ? `${chokepoint.transitiveDependents} transitive · ${chokepoint.directDependents} direct dependents`
                    : '0 dependents'
                }
              />
              <MetaRow
                label="SPDX License"
                value={node.license ?? 'Not present in lockfile'}
                muted={!node.license}
              />
              <MetaRow
                label="SHA-512 Digest"
                value={
                  node.integritySha512
                    ? node.integritySha512
                    : 'Missing (not provided by lockfile)'
                }
                mono
                muted={!node.integritySha512}
                highlight={node.integritySha512 ? 'emerald' : 'amber'}
              />
              <MetaRow
                label="Other Checksum"
                value={node.checksumOther ?? 'None'}
                mono
                muted={!node.checksumOther}
              />
              <MetaRow
                label="Archive Filename"
                value={node.filename ?? 'Not determinable'}
                mono
                muted={!node.filename}
              />
              <MetaRow
                label="Resolved URL"
                value={node.resolvedUrl ?? 'None'}
                mono
                muted={!node.resolvedUrl}
              />
            </dl>
          </section>

          {/* Vulnerability Findings */}
          <section className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                {sortedFindings.length > 0 ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                )}
                <span>Vulnerabilities ({sortedFindings.length})</span>
              </h3>
            </div>

            {sortedFindings.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 text-xs text-slate-400">
                No vulnerability findings recorded for this package. If you
                haven&apos;t run an OSV scan yet, use{' '}
                <strong className="text-slate-200">
                  Scan Vulnerabilities via OSV.dev
                </strong>{' '}
                above.
              </div>
            ) : (
              <div className="space-y-3">
                {sortedFindings.map((finding) => {
                  const vectorMetrics = finding.cvss31Vector
                    ? parseCvssVectorMetrics(finding.cvss31Vector)
                    : [];

                  return (
                    <article
                      key={`${finding.packagePurl}:${finding.canonicalId}`}
                      className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-900/70 p-3.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-sm font-semibold text-slate-100">
                              {finding.canonicalId}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${getSeverityBadgeClasses(finding.severity)}`}
                            >
                              {finding.severity}
                              {finding.cvss31Score !== undefined
                                ? ` · ${finding.cvss31Score.toFixed(1)}`
                                : ''}
                            </span>
                          </div>
                          {finding.aliases.length > 0 && (
                            <div className="flex flex-wrap gap-1 font-mono text-[10px] text-slate-400">
                              <span>Aliases:</span>
                              {finding.aliases.map((alias) => (
                                <span
                                  key={alias}
                                  className="rounded bg-slate-950 px-1.5 py-0.2 text-slate-300"
                                >
                                  {alias}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        <a
                          href={safeHttpUrl(finding.sourceUrl)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] font-medium text-cyan-300 transition hover:border-cyan-500/50 hover:bg-slate-800"
                        >
                          <span>{finding.sourceAttribution}</span>
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>

                      <p className="text-xs leading-relaxed text-slate-300">
                        {finding.summary}
                      </p>

                      {finding.cvss31Vector && (
                        <div className="space-y-1.5 rounded-lg border border-slate-800/80 bg-slate-950/70 p-2.5">
                          <div className="truncate font-mono text-[10px] text-slate-400">
                            {finding.cvss31Vector}
                          </div>
                          {vectorMetrics.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {vectorMetrics.map((m) => (
                                <span
                                  key={m.code}
                                  title={`${m.label}: ${m.meaning}`}
                                  className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                                >
                                  <span className="text-slate-500">
                                    {m.code}:
                                  </span>
                                  {m.value}{' '}
                                  <span className="text-slate-400">
                                    ({m.meaning})
                                  </span>
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="text-slate-400">Fixed in:</span>
                        {finding.fixedVersions.length > 0 ? (
                          finding.fixedVersions.map((ver) => (
                            <span
                              key={ver}
                              className="rounded border border-emerald-500/30 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300"
                            >
                              {ver}
                            </span>
                          ))
                        ) : (
                          <span className="font-mono text-[11px] text-slate-500">
                            No fixed version published
                          </span>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}

function MetaRow({
  label,
  value,
  mono = false,
  muted = false,
  highlight,
}: {
  label: string;
  value: string;
  mono?: boolean;
  muted?: boolean;
  highlight?: 'emerald' | 'amber';
}) {
  const colorClass =
    highlight === 'emerald'
      ? 'text-emerald-300'
      : highlight === 'amber'
        ? 'text-amber-300'
        : muted
          ? 'text-slate-500'
          : 'text-slate-200';

  return (
    <div className="min-w-0 rounded-lg border border-slate-800/70 bg-slate-950/60 px-2.5 py-2">
      <dt className="text-[10px] uppercase tracking-wider text-slate-500">
        {label}
      </dt>
      <dd
        className={`mt-0.5 break-all text-xs ${mono ? 'font-mono text-[11px]' : ''} ${colorClass}`}
      >
        {value}
      </dd>
    </div>
  );
}
