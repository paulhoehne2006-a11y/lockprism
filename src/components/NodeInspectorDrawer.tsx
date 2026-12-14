import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Crosshair,
  ExternalLink,
  Flame,
  GitCommitHorizontal,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  X,
} from 'lucide-react';
import type {
  DependencyGraph,
  GraphMetrics,
  PackageNode,
  VulnerabilityFinding,
} from '../core/types';
import { calculateCvss31BaseScore } from '../core/security/cvss31';
import {
  buildUpgradeCommand,
  copyTextToClipboard,
  safeHttpUrl,
  SEVERITY_META,
  SEVERITY_RANK,
} from './uiHelpers';

export interface NodeInspectorDrawerProps {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  findings: VulnerabilityFinding[];
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string, flyToGraph?: boolean) => void;
  onClose: () => void;
  onNotify: (
    title: string,
    detail?: string,
    tone?: 'neutral' | 'success' | 'warning' | 'danger',
  ) => void;
}

interface CvssCellSpec {
  code: 'AV' | 'AC' | 'PR' | 'UI' | 'S' | 'C' | 'I' | 'A';
  shortLabel: string;
  fullLabel: string;
  values: Record<string, { text: string; risk: 'high' | 'med' | 'low' }>;
}

const CVSS_MATRIX_SPECS: CvssCellSpec[] = [
  {
    code: 'AV',
    shortLabel: 'AV',
    fullLabel: 'Attack Vector',
    values: {
      N: { text: 'Network', risk: 'high' },
      A: { text: 'Adjacent', risk: 'med' },
      L: { text: 'Local', risk: 'low' },
      P: { text: 'Physical', risk: 'low' },
    },
  },
  {
    code: 'AC',
    shortLabel: 'AC',
    fullLabel: 'Attack Complexity',
    values: {
      L: { text: 'Low', risk: 'high' },
      H: { text: 'High', risk: 'low' },
    },
  },
  {
    code: 'PR',
    shortLabel: 'PR',
    fullLabel: 'Privileges Required',
    values: {
      N: { text: 'None', risk: 'high' },
      L: { text: 'Low', risk: 'med' },
      H: { text: 'High', risk: 'low' },
    },
  },
  {
    code: 'UI',
    shortLabel: 'UI',
    fullLabel: 'User Interaction',
    values: {
      N: { text: 'None', risk: 'high' },
      R: { text: 'Required', risk: 'low' },
    },
  },
  {
    code: 'S',
    shortLabel: 'Scope',
    fullLabel: 'Scope',
    values: {
      U: { text: 'Unchanged', risk: 'low' },
      C: { text: 'Changed', risk: 'high' },
    },
  },
  {
    code: 'C',
    shortLabel: 'Conf',
    fullLabel: 'Confidentiality',
    values: {
      H: { text: 'High', risk: 'high' },
      L: { text: 'Low', risk: 'med' },
      N: { text: 'None', risk: 'low' },
    },
  },
  {
    code: 'I',
    shortLabel: 'Integ',
    fullLabel: 'Integrity',
    values: {
      H: { text: 'High', risk: 'high' },
      L: { text: 'Low', risk: 'med' },
      N: { text: 'None', risk: 'low' },
    },
  },
  {
    code: 'A',
    shortLabel: 'Avail',
    fullLabel: 'Availability',
    values: {
      H: { text: 'High', risk: 'high' },
      L: { text: 'Low', risk: 'med' },
      N: { text: 'None', risk: 'low' },
    },
  },
];

function compareLooseVersions(a: string, b: string): number {
  const pa = a
    .replace(/^v/i, '')
    .split(/[.+-]/)
    .map((s) => Number(s));
  const pb = b
    .replace(/^v/i, '')
    .split(/[.+-]/)
    .map((s) => Number(s));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const na = pa[i];
    const nb = pb[i];
    if (Number.isFinite(na) && Number.isFinite(nb)) {
      if (na !== nb) return na! - nb!;
    }
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

export function NodeInspectorDrawer({
  graph,
  metrics,
  findings,
  selectedNodeId,
  onSelectNode,
  onClose,
  onNotify,
}: NodeInspectorDrawerProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showAllParents, setShowAllParents] = useState(false);

  const nodeMap = useMemo(() => {
    const map = new Map<string, PackageNode>();
    for (const n of graph.nodes) {
      map.set(n.id, n);
    }
    return map;
  }, [graph.nodes]);

  const node = selectedNodeId ? (nodeMap.get(selectedNodeId) ?? null) : null;

  const nodeFindings = useMemo(() => {
    if (!selectedNodeId) return [];
    return findings
      .filter((f) => f.packagePurl === selectedNodeId)
      .sort(
        (a, b) =>
          (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
          (b.cvss31Score ?? -1) - (a.cvss31Score ?? -1),
      );
  }, [findings, selectedNodeId]);

  const directParentIds = useMemo(() => {
    if (!selectedNodeId) return [];
    const set = new Set<string>();
    for (const edge of graph.edges) {
      if (edge.to === selectedNodeId && edge.from !== selectedNodeId) {
        set.add(edge.from);
      }
    }
    return Array.from(set).sort();
  }, [graph.edges, selectedNodeId]);

  const remediationSummary = useMemo(() => {
    if (!node || nodeFindings.length === 0) return null;
    const allFixed = new Set<string>();
    for (const f of nodeFindings) {
      for (const v of f.fixedVersions) {
        if (v.trim()) allFixed.add(v.trim());
      }
    }
    if (allFixed.size === 0) return null;

    const sortedFixed = Array.from(allFixed).sort(compareLooseVersions);
    const recommendedVersion = sortedFixed[sortedFixed.length - 1]!;
    const command = buildUpgradeCommand(node, recommendedVersion);

    let clearedCount = 0;
    for (const f of nodeFindings) {
      if (
        f.fixedVersions.some(
          (v) => compareLooseVersions(v.trim(), recommendedVersion) <= 0,
        )
      ) {
        clearedCount++;
      }
    }

    return {
      recommendedVersion,
      command,
      clearedCount,
      totalFindings: nodeFindings.length,
    };
  }, [node, nodeFindings]);

  if (!node) return null;

  const attackPath = metrics.attackPathsByNode[node.id] ?? [];
  const chokepoint = metrics.chokepoints.find((c) => c.packageId === node.id);
  const dupGroup = metrics.duplicatePackages.find(
    (d) => d.name === node.name && d.ecosystem === node.ecosystem,
  );
  const nodeCycles = metrics.cyclesDetected.filter((cycle) =>
    cycle.includes(node.id),
  );

  const handleCopy = async (key: string, text: string, title: string) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      onNotify(title, text, 'success');
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1500);
    } else {
      onNotify('Clipboard unavailable', 'Copy manually from inspector', 'warning');
    }
  };

  const visibleParents = showAllParents
    ? directParentIds
    : directParentIds.slice(0, 8);

  const isCargoSha256Only =
    !node.integritySha512 &&
    (node.ecosystem === 'Cargo' ||
      Boolean(node.checksumOther?.toLowerCase().startsWith('sha256')));

  return (
    <>
      {/* Mobile / <lg Backdrop */}
      <div
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px] lg:hidden"
      />

      <aside
        role="region"
        aria-label={`Package Inspector: ${node.name}`}
        className="fixed inset-y-0 right-0 z-50 flex h-full w-full max-w-[390px] flex-col border-l border-white/[0.08] bg-[#0d0f14] text-[#f4f5f7] shadow-2xl lg:static lg:z-auto lg:w-[390px] lg:max-w-none lg:shrink-0 lg:shadow-none"
      >
        {/* Sticky Precision Header */}
        <header className="shrink-0 border-b border-white/[0.08] bg-[#0d0f14]/95 px-4 py-3.5 backdrop-blur-md">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1">
                <span className="rounded border border-white/[0.1] bg-[#12151c] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#9ca3af]">
                  {node.ecosystem}
                </span>
                {node.isDirect ? (
                  <span className="rounded border border-[#2dd4bf]/30 bg-[#2dd4bf]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#2dd4bf]">
                    direct · D1
                  </span>
                ) : (
                  <span className="rounded border border-white/[0.08] bg-[#12151c] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#9ca3af]">
                    transitive · D{node.depth >= 0 ? node.depth : '?'}
                  </span>
                )}
                {node.isDev && (
                  <span className="rounded border border-white/[0.08] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                    dev
                  </span>
                )}
                {node.isLocal && (
                  <span className="rounded border border-[#38bdf8]/30 bg-[#38bdf8]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#7dd3fc]">
                    local
                  </span>
                )}
                {dupGroup && (
                  <span className="rounded border border-[#eab308]/30 bg-[#eab308]/10 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#fde047]">
                    dup ×{dupGroup.versions.length}
                  </span>
                )}
              </div>

              <div className="flex items-baseline gap-1.5">
                <h2 className="truncate font-display text-[17px] font-semibold tracking-[-0.02em] text-[#f4f5f7]">
                  {node.name}
                </h2>
                <span className="shrink-0 font-mono text-[12px] tabular-nums text-[#2dd4bf]">
                  @{node.version}
                </span>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1">
              <button
                type="button"
                onClick={() => onSelectNode(node.id, true)}
                title="Fly to Node in Graph"
                aria-label="Fly to Node in Graph"
                className="inline-flex h-7 items-center gap-1 rounded border border-white/[0.09] bg-[#12151c] px-2 font-mono text-[10px] text-[#f4f5f7] transition hover:border-white/[0.2] hover:bg-[#181c26]"
              >
                <Crosshair className="h-3 w-3 text-[#2dd4bf]" />
                <span>Fly</span>
              </button>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close inspector"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-white/[0.09] bg-[#12151c] text-[#9ca3af] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* One-Click Copy PURL Strip */}
          <div className="mt-2.5 flex items-center gap-1.5 rounded border border-white/[0.07] bg-[#08090c] px-2 py-1">
            <code className="min-w-0 flex-1 truncate font-mono text-[10px] text-[#9ca3af]">
              {node.id}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy('purl', node.id, 'Copied PURL')}
              aria-label="Copy PURL"
              className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.08] bg-[#12151c] px-1.5 py-0.5 font-mono text-[10px] text-[#f4f5f7] transition hover:border-white/[0.16] hover:bg-[#181c26]"
            >
              {copiedKey === 'purl' ? (
                <>
                  <Check className="h-2.5 w-2.5 text-[#34d399]" />
                  <span className="text-[#34d399]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-2.5 w-2.5 text-[#9ca3af]" />
                  <span>PURL</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Scrollable Inspector Body */}
        <div className="flex-1 divide-y divide-white/[0.08] overflow-y-auto">
          {/* Section 1: Interactive Shortest Root-to-Package Attack Path Stepper */}
          <section className="px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[#9ca3af]">
                <GitCommitHorizontal className="h-3.5 w-3.5 text-[#2dd4bf]" />
                <span>Root-to-Package Attack Path</span>
              </h3>
              <span className="font-mono text-[10px] tabular-nums text-[#6b7280]">
                {attackPath.length > 0
                  ? `${attackPath.length} ${attackPath.length === 1 ? 'hop' : 'hops'}`
                  : 'Unreachable'}
              </span>
            </div>

            {nodeCycles.length > 0 && (
              <div className="mt-2.5 flex items-start gap-2 rounded border border-[#eab308]/30 bg-[#eab308]/10 px-2.5 py-2 text-[11px] text-[#fde047]">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#eab308]" />
                <div className="min-w-0">
                  <p className="font-medium">
                    Participates in {nodeCycles.length} dependency{' '}
                    {nodeCycles.length === 1 ? 'cycle' : 'cycles'}
                  </p>
                  <p className="mt-0.5 truncate font-mono text-[10px] text-[#fde047]/80">
                    {nodeCycles[0]!
                      .map((id) => nodeMap.get(id)?.name ?? id)
                      .join(' → ')}
                  </p>
                </div>
              </div>
            )}

            {attackPath.length > 0 ? (
              <ol className="mt-3 space-y-0">
                {/* Root Step */}
                <li className="relative flex items-start gap-2.5 pb-2.5">
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 left-[7px] top-4 w-px bg-white/[0.12]"
                  />
                  <span className="relative z-10 mt-1 h-[15px] w-[15px] shrink-0 rounded-full border border-white/35 bg-[#181c26] flex items-center justify-center">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#f4f5f7]" />
                  </span>
                  <div className="min-w-0 flex-1 rounded border border-white/[0.06] bg-[#12151c] px-2.5 py-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-medium text-[#f4f5f7]">
                        {graph.rootName}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] tabular-nums text-[#6b7280]">
                        ROOT · D0
                      </span>
                    </div>
                    <div className="font-mono text-[10px] tabular-nums text-[#6b7280]">
                      v{graph.rootVersion}
                    </div>
                  </div>
                </li>

                {/* Package Hops */}
                {attackPath.map((hopId, idx) => {
                  const hopNode = nodeMap.get(hopId);
                  const isTarget = hopId === node.id;
                  const isLast = idx === attackPath.length - 1;
                  const hopHasVuln = findings.some((f) => f.packagePurl === hopId);

                  return (
                    <li
                      key={hopId}
                      className={`relative flex items-start gap-2.5 ${
                        isLast ? '' : 'pb-2.5'
                      }`}
                    >
                      {!isLast && (
                        <span
                          aria-hidden="true"
                          className="absolute bottom-0 left-[7px] top-4 w-px bg-white/[0.12]"
                        />
                      )}
                      <span
                        className={`relative z-10 mt-1.5 flex h-[15px] w-[15px] shrink-0 items-center justify-center rounded-full border ${
                          isTarget
                            ? hopHasVuln
                              ? 'border-[#f43f5e] bg-[#f43f5e]/20'
                              : 'border-[#2dd4bf] bg-[#2dd4bf]/20'
                            : 'border-white/20 bg-[#12151c]'
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            isTarget
                              ? hopHasVuln
                                ? 'bg-[#f43f5e]'
                                : 'bg-[#2dd4bf]'
                              : hopHasVuln
                                ? 'bg-[#f43f5e]'
                                : 'bg-[#9ca3af]'
                          }`}
                        />
                      </span>

                      <button
                        type="button"
                        onClick={() => onSelectNode(hopId, true)}
                        className={`group flex min-w-0 flex-1 items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-left transition ${
                          isTarget
                            ? hopHasVuln
                              ? 'border-[#f43f5e]/45 bg-[#f43f5e]/[0.08]'
                              : 'border-[#2dd4bf]/45 bg-[#2dd4bf]/[0.08]'
                            : 'border-white/[0.08] bg-[#12151c] hover:border-white/[0.18] hover:bg-[#181c26]'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] font-medium text-[#f4f5f7]">
                            {hopNode ? hopNode.name : hopId}
                          </div>
                          <div className="font-mono text-[10px] tabular-nums text-[#9ca3af]">
                            {hopNode ? `v${hopNode.version}` : ''}
                            {hopHasVuln ? ' · vuln' : ''}
                          </div>
                        </div>
                        <span className="flex shrink-0 items-center gap-1 font-mono text-[10px] tabular-nums text-[#6b7280] group-hover:text-[#f4f5f7]">
                          <span>D{idx + 1}</span>
                          <ArrowUpRight className="h-3 w-3 opacity-60 group-hover:opacity-100" />
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ol>
            ) : (
              <p className="mt-2.5 rounded border border-white/[0.06] bg-[#12151c] px-2.5 py-2 text-[11px] text-[#9ca3af]">
                No shortest path from direct dependencies was resolved for this
                node.
              </p>
            )}
          </section>

          {/* Section 2: What-If Blast Radius & Remediation Advisor */}
          <section className="space-y-3 px-4 py-3.5">
            <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[#9ca3af]">
              <Flame className="h-3.5 w-3.5 text-[#f59e0b]" />
              <span>Blast Radius &amp; Remediation</span>
            </h3>

            {/* Transitive & Direct Dependents */}
            <div className="rounded border border-white/[0.08] bg-[#12151c] p-2.5">
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-[11px] text-[#9ca3af]">
                  Transitive Blast Radius
                </span>
                <span className="font-mono text-[12px] font-semibold tabular-nums text-[#f4f5f7]">
                  {chokepoint ? chokepoint.transitiveDependents : 0} dependents
                </span>
              </div>
              <div className="mt-0.5 flex items-center justify-between font-mono text-[10px] tabular-nums text-[#6b7280]">
                <span>Direct parents depending on this node</span>
                <span>{directParentIds.length} direct</span>
              </div>

              {directParentIds.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1 border-t border-white/[0.06] pt-2">
                  {visibleParents.map((parentId) => {
                    const pNode = nodeMap.get(parentId);
                    return (
                      <button
                        key={parentId}
                        type="button"
                        onClick={() => onSelectNode(parentId, true)}
                        className="inline-flex max-w-full items-center gap-1 rounded border border-white/[0.08] bg-[#08090c] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af] transition hover:border-white/[0.18] hover:text-[#f4f5f7]"
                      >
                        <span className="truncate">
                          {pNode ? `${pNode.name}@${pNode.version}` : parentId}
                        </span>
                      </button>
                    );
                  })}
                  {directParentIds.length > 8 && (
                    <button
                      type="button"
                      onClick={() => setShowAllParents((s) => !s)}
                      className="rounded border border-white/[0.08] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] text-[#2dd4bf] hover:bg-white/[0.08]"
                    >
                      {showAllParents
                        ? 'Show fewer'
                        : `+${directParentIds.length - 8} more`}
                    </button>
                  )}
                </div>
              )}
            </div>

            {/* Sibling Duplicate Versions */}
            {dupGroup && (
              <div className="rounded border border-[#eab308]/25 bg-[#eab308]/[0.05] p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#fde047]">
                    <Layers className="h-3 w-3" />
                    <span>Duplicate Versions ({dupGroup.versions.length})</span>
                  </span>
                  <span className="font-mono text-[10px] text-[#9ca3af]">
                    {dupGroup.name}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {dupGroup.nodeIds.map((dupId) => {
                    const dupNode = nodeMap.get(dupId);
                    const isSelf = dupId === node.id;
                    return (
                      <button
                        key={dupId}
                        type="button"
                        onClick={() => onSelectNode(dupId, true)}
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] tabular-nums transition ${
                          isSelf
                            ? 'border-[#eab308]/45 bg-[#eab308]/15 font-semibold text-[#fef08a]'
                            : 'border-white/[0.09] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.2] hover:text-[#f4f5f7]'
                        }`}
                      >
                        v{dupNode?.version ?? dupId}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Remediation Action Box */}
            {remediationSummary && (
              <div className="rounded border border-[#34d399]/30 bg-[#34d399]/[0.06] p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#6ee7b7]">
                    <Wrench className="h-3 w-3" />
                    <span>Remediation Advisor</span>
                  </span>
                  <span className="font-mono text-[10px] tabular-nums text-[#6ee7b7]">
                    Clears {remediationSummary.clearedCount} of{' '}
                    {remediationSummary.totalFindings}{' '}
                    {remediationSummary.totalFindings === 1
                      ? 'finding'
                      : 'findings'}
                  </span>
                </div>

                <div className="mt-2 flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#08090c] px-2 py-1.5">
                  <Terminal className="h-3 w-3 shrink-0 text-[#6ee7b7]" />
                  <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-[10px] text-[#f4f5f7]">
                    {remediationSummary.command}
                  </code>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopy(
                        'remediation',
                        remediationSummary.command,
                        'Copied remediation command',
                      )
                    }
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.1] bg-[#12151c] px-1.5 py-0.5 font-mono text-[10px] text-[#f4f5f7] transition hover:border-white/[0.2] hover:bg-[#181c26]"
                  >
                    {copiedKey === 'remediation' ? (
                      <Check className="h-2.5 w-2.5 text-[#34d399]" />
                    ) : (
                      <Copy className="h-2.5 w-2.5 text-[#9ca3af]" />
                    )}
                    <span>Copy</span>
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Section 3: Vulnerability Advisories & Visual FIRST CVSS v3.1 Matrix */}
          <section className="space-y-2.5 px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[#9ca3af]">
                {nodeFindings.length > 0 ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-[#f43f5e]" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 text-[#34d399]" />
                )}
                <span>Vulnerabilities ({nodeFindings.length})</span>
              </h3>
            </div>

            {nodeFindings.length === 0 ? (
              <div className="rounded border border-white/[0.07] bg-[#12151c] px-3 py-2.5 text-[11px] leading-relaxed text-[#9ca3af]">
                No vulnerability findings recorded for this package. Run{' '}
                <span className="font-mono text-[#f4f5f7]">OSV Scan</span> from
                the command bar to check OSV.dev advisories.
              </div>
            ) : (
              <div className="space-y-3">
                {nodeFindings.map((finding) => {
                  const sevMeta =
                    SEVERITY_META[finding.severity] ?? SEVERITY_META.UNKNOWN;
                  const cvssResult = finding.cvss31Vector
                    ? calculateCvss31BaseScore(finding.cvss31Vector)
                    : undefined;

                  return (
                    <article
                      key={`${finding.packagePurl}:${finding.canonicalId}`}
                      className="space-y-2.5 rounded border border-white/[0.08] bg-[#12151c] p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[12px] font-semibold text-[#f4f5f7]">
                              {finding.canonicalId}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${sevMeta.pillClass}`}
                            >
                              {finding.severity}
                              {finding.cvss31Score !== undefined
                                ? ` · ${finding.cvss31Score.toFixed(1)}`
                                : ''}
                            </span>
                          </div>

                          {finding.aliases.length > 0 && (
                            <div className="flex flex-wrap gap-1 font-mono text-[10px] text-[#6b7280]">
                              {finding.aliases.map((alias) => (
                                <span
                                  key={alias}
                                  className="rounded border border-white/[0.06] bg-[#08090c] px-1.5 py-0.2 text-[#9ca3af]"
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
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.09] bg-[#08090c] px-2 py-1 font-mono text-[10px] text-[#2dd4bf] transition hover:border-[#2dd4bf]/40 hover:bg-[#181c26]"
                        >
                          <span className="max-w-[110px] truncate">
                            {finding.sourceAttribution}
                          </span>
                          <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                        </a>
                      </div>

                      <p className="text-[11px] leading-relaxed text-[#9ca3af]">
                        {finding.summary}
                      </p>

                      {/* Visual 8-Metric CVSS v3.1 Matrix */}
                      {cvssResult ? (
                        <div className="space-y-1.5 rounded border border-white/[0.07] bg-[#08090c] p-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[9px] uppercase tracking-wider text-[#6b7280]">
                              FIRST CVSS v3.1 Vector Matrix
                            </span>
                            <span className="font-mono text-[10px] font-semibold tabular-nums text-[#f4f5f7]">
                              {cvssResult.baseScore.toFixed(1)}
                            </span>
                          </div>

                          <div className="grid grid-cols-4 gap-1">
                            {CVSS_MATRIX_SPECS.map((spec) => {
                              const rawVal = cvssResult.metrics[spec.code] ?? '';
                              const decoded = spec.values[rawVal];
                              const text = decoded?.text ?? rawVal;
                              const risk = decoded?.risk ?? 'low';
                              const valueColor =
                                risk === 'high'
                                  ? 'text-[#fda4af]'
                                  : risk === 'med'
                                    ? 'text-[#fde047]'
                                    : 'text-[#9ca3af]';

                              return (
                                <div
                                  key={spec.code}
                                  title={`${spec.fullLabel}: ${text} (${rawVal})`}
                                  className="rounded border border-white/[0.06] bg-[#12151c] px-1.5 py-1"
                                >
                                  <div className="font-mono text-[9px] text-[#6b7280]">
                                    {spec.shortLabel}
                                  </div>
                                  <div
                                    className={`truncate font-mono text-[10px] font-medium ${valueColor}`}
                                  >
                                    {text}
                                  </div>
                                </div>
                              );
                            })}
                          </div>

                          <div className="truncate font-mono text-[9px] text-[#6b7280]">
                            {cvssResult.vector}
                          </div>
                        </div>
                      ) : (
                        <div className="rounded border border-white/[0.06] bg-[#08090c] px-2.5 py-2 font-mono text-[10px] text-[#9ca3af]">
                          CVSS v3.1 score unavailable — using advisory severity
                          label
                          {finding.cvss31Vector ? (
                            <div className="mt-1 truncate text-[9px] text-[#6b7280]">
                              {finding.cvss31Vector}
                            </div>
                          ) : null}
                        </div>
                      )}

                      {/* Fixed Versions */}
                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px]">
                        <span className="font-mono text-[10px] text-[#6b7280]">
                          Fixed in:
                        </span>
                        {finding.fixedVersions.length > 0 ? (
                          finding.fixedVersions.map((ver) => (
                            <span
                              key={ver}
                              className="rounded border border-[#34d399]/30 bg-[#34d399]/10 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-[#6ee7b7]"
                            >
                              {ver}
                            </span>
                          ))
                        ) : (
                          <span className="font-mono text-[10px] text-[#6b7280]">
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

          {/* Section 4: Cryptographic Integrity & Provenance */}
          <section className="space-y-2.5 px-4 py-3.5">
            <h3 className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[#9ca3af]">
              Cryptographic Integrity &amp; Provenance
            </h3>

            <dl className="divide-y divide-white/[0.06] rounded border border-white/[0.08] bg-[#12151c] text-[11px]">
              {/* SHA-512 Digest */}
              <div className="px-2.5 py-2">
                <div className="flex items-center justify-between gap-2">
                  <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                    SHA-512 Digest
                  </dt>
                  {node.integritySha512 ? (
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopy(
                          'sha512',
                          node.integritySha512!,
                          'Copied SHA-512 digest',
                        )
                      }
                      className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#08090c] px-1.5 py-0.5 font-mono text-[9px] text-[#f4f5f7] hover:border-white/[0.16]"
                    >
                      {copiedKey === 'sha512' ? (
                        <Check className="h-2.5 w-2.5 text-[#34d399]" />
                      ) : (
                        <Copy className="h-2.5 w-2.5 text-[#9ca3af]" />
                      )}
                      <span>Copy</span>
                    </button>
                  ) : (
                    <span className="rounded border border-[#eab308]/25 bg-[#eab308]/10 px-1.5 py-0.2 font-mono text-[9px] text-[#fde047]">
                      BSI Gap
                    </span>
                  )}
                </div>
                <dd
                  className={`mt-1 break-all font-mono text-[10px] ${
                    node.integritySha512 ? 'text-[#6ee7b7]' : 'text-[#fde047]'
                  }`}
                >
                  {node.integritySha512
                    ? node.integritySha512
                    : isCargoSha256Only
                      ? 'Missing — Cargo.lock supplies SHA-256 only (BSI §5.2.2 prefers SHA-512)'
                      : 'Missing — not provided by lockfile'}
                </dd>
              </div>

              {/* Other Checksum (when present) */}
              {node.checksumOther && (
                <div className="px-2.5 py-2">
                  <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                    Other Checksum
                  </dt>
                  <dd className="mt-0.5 break-all font-mono text-[10px] text-[#9ca3af]">
                    {node.checksumOther}
                  </dd>
                </div>
              )}

              {/* SPDX License */}
              <div className="px-2.5 py-2">
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                  SPDX License
                </dt>
                <dd
                  className={`mt-0.5 font-mono text-[11px] ${
                    node.license ? 'text-[#f4f5f7]' : 'text-[#fde047]'
                  }`}
                >
                  {node.license ?? 'Missing — run deps.dev enrichment'}
                </dd>
              </div>

              {/* Distribution Filename */}
              <div className="px-2.5 py-2">
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                  Distribution Filename
                </dt>
                <dd
                  className={`mt-0.5 break-all font-mono text-[10px] ${
                    node.filename ? 'text-[#f4f5f7]' : 'text-[#6b7280]'
                  }`}
                >
                  {node.filename ?? 'Not determinable'}
                </dd>
              </div>

              {/* Resolved Tarball URL */}
              <div className="px-2.5 py-2">
                <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                  Resolved Tarball URL
                </dt>
                <dd
                  className={`mt-0.5 break-all font-mono text-[10px] ${
                    node.resolvedUrl ? 'text-[#9ca3af]' : 'text-[#6b7280]'
                  }`}
                >
                  {node.resolvedUrl ?? 'None'}
                </dd>
              </div>

              {/* deps.dev Repository URL */}
              {node.repositoryUrl && (
                <div className="px-2.5 py-2">
                  <dt className="font-mono text-[10px] uppercase tracking-wider text-[#6b7280]">
                    Repository URL (deps.dev)
                  </dt>
                  <dd className="mt-0.5">
                    <a
                      href={safeHttpUrl(node.repositoryUrl)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1 break-all font-mono text-[10px] text-[#2dd4bf] hover:underline"
                    >
                      <span>{node.repositoryUrl}</span>
                      <ExternalLink className="h-2.5 w-2.5 shrink-0" />
                    </a>
                  </dd>
                </div>
              )}
            </dl>
          </section>
        </div>
      </aside>
    </>
  );
}
