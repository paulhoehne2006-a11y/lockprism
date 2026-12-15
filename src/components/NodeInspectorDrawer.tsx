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
import { useT, type Messages } from '../i18n';
import { Badge, severityToBadgeTone } from './Badge';
import {
  buildUpgradeCommand,
  copyTextToClipboard,
  safeHttpUrl,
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

type CvssCode = 'AV' | 'AC' | 'PR' | 'UI' | 'S' | 'C' | 'I' | 'A';
type CvssValueKey = keyof Messages['inspector']['cvssValues'];

interface CvssCellSpec {
  code: CvssCode;
  values: Record<string, { key: CvssValueKey; risk: 'high' | 'med' | 'low' }>;
}

const CVSS_MATRIX_SPECS: CvssCellSpec[] = [
  {
    code: 'AV',
    values: {
      N: { key: 'network', risk: 'high' },
      A: { key: 'adjacent', risk: 'med' },
      L: { key: 'local', risk: 'low' },
      P: { key: 'physical', risk: 'low' },
    },
  },
  {
    code: 'AC',
    values: {
      L: { key: 'low', risk: 'high' },
      H: { key: 'high', risk: 'low' },
    },
  },
  {
    code: 'PR',
    values: {
      N: { key: 'none', risk: 'high' },
      L: { key: 'low', risk: 'med' },
      H: { key: 'high', risk: 'low' },
    },
  },
  {
    code: 'UI',
    values: {
      N: { key: 'none', risk: 'high' },
      R: { key: 'required', risk: 'low' },
    },
  },
  {
    code: 'S',
    values: {
      U: { key: 'unchanged', risk: 'low' },
      C: { key: 'changed', risk: 'high' },
    },
  },
  {
    code: 'C',
    values: {
      H: { key: 'high', risk: 'high' },
      L: { key: 'low', risk: 'med' },
      N: { key: 'none', risk: 'low' },
    },
  },
  {
    code: 'I',
    values: {
      H: { key: 'high', risk: 'high' },
      L: { key: 'low', risk: 'med' },
      N: { key: 'none', risk: 'low' },
    },
  },
  {
    code: 'A',
    values: {
      H: { key: 'high', risk: 'high' },
      L: { key: 'low', risk: 'med' },
      N: { key: 'none', risk: 'low' },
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
    if (Number.isFinite(na) && Number.isFinite(nb) && na !== nb) {
      return na! - nb!;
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
  const { t } = useT();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showAllParents, setShowAllParents] = useState(false);

  const nodeMap = useMemo(() => {
    const map = new Map<string, PackageNode>();
    for (const n of graph.nodes) map.set(n.id, n);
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
      onNotify(
        t.common.clipboardUnavailable,
        t.common.clipboardCopyHint,
        'warning',
      );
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
      <div
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px] lg:hidden"
      />

      <aside
        role="region"
        aria-label={t.inspector.regionAria(node.name)}
        className="fixed inset-y-0 right-0 z-50 flex h-full w-full max-w-[392px] flex-col border-l border-white/[0.08] bg-[#0e1015] text-[#f3f4f6] shadow-xl shadow-black/60 lg:static lg:z-auto lg:w-[392px] lg:max-w-none lg:shrink-0 lg:shadow-none"
      >
        {/* Header */}
        <header className="shrink-0 border-b border-white/[0.08] bg-[#0e1015] px-4 py-3.5">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1 space-y-2">
              <div className="flex flex-wrap items-center gap-1">
                <Badge tone="neutral">{node.ecosystem}</Badge>
                {node.isDirect ? (
                  <Badge tone="accent">{t.common.direct} · D1</Badge>
                ) : (
                  <Badge tone="neutral">
                    {t.common.transitive} · D{node.depth >= 0 ? node.depth : '?'}
                  </Badge>
                )}
                {node.isDev && <Badge tone="neutral">{t.common.dev}</Badge>}
                {node.isLocal && <Badge tone="neutral">{t.common.local}</Badge>}
                {dupGroup && (
                  <Badge tone="warning">
                    {t.inspector.dupBadge(dupGroup.versions.length)}
                  </Badge>
                )}
              </div>

              <div className="flex items-baseline gap-1.5">
                <h2 className="truncate !font-mono text-[15px] font-semibold text-[#f3f4f6]">
                  {node.name}
                </h2>
                <span className="shrink-0 font-mono text-xs text-[#62d4c5] tabular">
                  @{node.version}
                </span>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-1">
              <button
                type="button"
                onClick={() => onSelectNode(node.id, true)}
                title={t.inspector.focusInGraphTitle}
                aria-label={t.inspector.focusInGraphAria}
                className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-2 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6]"
              >
                <Crosshair className="h-3.5 w-3.5 text-[#9ca3af]" />
                <span>{t.inspector.focusButton}</span>
              </button>
              <button
                type="button"
                onClick={onClose}
                aria-label={t.inspector.closeAria}
                className="inline-flex h-7 w-7 items-center justify-center rounded-[6px] border border-white/[0.1] bg-[#13161d] text-[#9ca3af] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="mt-2.5 flex items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#090a0d] px-2 py-1">
            <code className="min-w-0 flex-1 truncate font-mono text-[10px] text-[#9ca3af]">
              {node.id}
            </code>
            <button
              type="button"
              onClick={() =>
                void handleCopy('purl', node.id, t.inspector.copiedPurlToast)
              }
              aria-label={t.inspector.copyPurlAria}
              className="inline-flex h-6 shrink-0 items-center gap-1 rounded-[4px] border border-white/[0.08] bg-[#13161d] px-1.5 text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.16] hover:bg-[#191d26] hover:text-[#f3f4f6]"
            >
              {copiedKey === 'purl' ? (
                <>
                  <Check className="h-3 w-3 text-[#26b5a4]" />
                  <span className="text-[#62d4c5]">{t.common.copied}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3 text-[#9ca3af]" />
                  <span>{t.common.copy}</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Body */}
        <div className="flex-1 divide-y divide-white/[0.08] overflow-y-auto">
          {/* Path from root */}
          <section className="px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-xs font-medium text-[#d1d5db]">
                <GitCommitHorizontal className="h-3.5 w-3.5 text-[#9ca3af]" />
                <span>{t.inspector.attackPathTitle}</span>
              </h3>
              <span className="text-[11px] text-[#717887] tabular">
                {attackPath.length > 0
                  ? t.inspector.hopsCount(attackPath.length)
                  : t.common.unreachable}
              </span>
            </div>

            {nodeCycles.length > 0 && (
              <div className="mt-2.5 flex items-start gap-2 rounded-[6px] border border-[#d99b26]/30 bg-[#d99b26]/10 px-2.5 py-2 text-[11px] text-[#e8be6b]">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#d99b26]" />
                <div className="min-w-0">
                  <p className="font-medium">
                    {t.inspector.cycleWarning(nodeCycles.length)}
                  </p>
                  <p className="mt-0.5 truncate font-mono text-[10px] text-[#e8be6b]/85">
                    {nodeCycles[0]!
                      .map((id) => nodeMap.get(id)?.name ?? id)
                      .join(' → ')}
                  </p>
                </div>
              </div>
            )}

            {attackPath.length > 0 ? (
              <ol className="mt-3 space-y-0">
                <li className="relative flex items-start gap-2.5 pb-2">
                  <span
                    aria-hidden="true"
                    className="absolute bottom-0 left-[6px] top-4 w-px bg-white/[0.12]"
                  />
                  <span className="relative z-10 mt-1.5 flex h-[13px] w-[13px] shrink-0 items-center justify-center rounded-full border border-white/30 bg-[#191d26]">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#f3f4f6]" />
                  </span>
                  <div className="min-w-0 flex-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 py-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-medium text-[#f3f4f6]">
                        {graph.rootName}
                      </span>
                      <span className="shrink-0 text-[10px] text-[#717887] tabular">
                        {t.common.root} · D0
                      </span>
                    </div>
                    <div className="font-mono text-[10px] text-[#717887] tabular">
                      v{graph.rootVersion}
                    </div>
                  </div>
                </li>

                {attackPath.map((hopId, idx) => {
                  const hopNode = nodeMap.get(hopId);
                  const isTarget = hopId === node.id;
                  const isLast = idx === attackPath.length - 1;
                  const hopHasVuln = findings.some(
                    (f) => f.packagePurl === hopId,
                  );

                  return (
                    <li
                      key={hopId}
                      className={`relative flex items-start gap-2.5 ${
                        isLast ? '' : 'pb-2'
                      }`}
                    >
                      {!isLast && (
                        <span
                          aria-hidden="true"
                          className="absolute bottom-0 left-[6px] top-4 w-px bg-white/[0.12]"
                        />
                      )}
                      <span
                        className={`relative z-10 mt-1.5 flex h-[13px] w-[13px] shrink-0 items-center justify-center rounded-full border ${
                          isTarget
                            ? hopHasVuln
                              ? 'border-[#dc4c64] bg-[#dc4c64]/15'
                              : 'border-[#26b5a4] bg-[#26b5a4]/15'
                            : 'border-white/20 bg-[#13161d]'
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            hopHasVuln
                              ? 'bg-[#dc4c64]'
                              : isTarget
                                ? 'bg-[#26b5a4]'
                                : 'bg-[#9ca3af]'
                          }`}
                        />
                      </span>

                      <button
                        type="button"
                        onClick={() => onSelectNode(hopId, true)}
                        className={`group flex min-w-0 flex-1 items-center justify-between gap-2 rounded-[6px] border px-2.5 py-1.5 text-left transition ${
                          isTarget
                            ? hopHasVuln
                              ? 'border-[#dc4c64]/45 bg-[#dc4c64]/[0.07]'
                              : 'border-[#26b5a4]/45 bg-[#26b5a4]/[0.07]'
                            : 'border-white/[0.08] bg-[#13161d] hover:border-white/[0.16] hover:bg-[#191d26]'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] font-medium text-[#f3f4f6]">
                            {hopNode ? hopNode.name : hopId}
                          </div>
                          <div className="flex items-center gap-1.5 text-[10px] text-[#9ca3af]">
                            <span className="font-mono tabular">
                              {hopNode ? `v${hopNode.version}` : ''}
                            </span>
                            {hopHasVuln && (
                              <span className="text-[#f18f9f]">
                                · {t.inspector.vulnShortTag}
                              </span>
                            )}
                          </div>
                        </div>
                        <span className="flex shrink-0 items-center gap-1 font-mono text-[10px] text-[#717887] group-hover:text-[#f3f4f6] tabular">
                          <span>D{idx + 1}</span>
                          <ArrowUpRight className="h-3 w-3 opacity-60 group-hover:opacity-100" />
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ol>
            ) : (
              <p className="mt-2.5 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-3 py-2 text-xs text-[#9ca3af]">
                {t.inspector.noPathResolved}
              </p>
            )}
          </section>

          {/* Impact & Remediation */}
          <section className="space-y-3 px-4 py-3.5">
            <h3 className="flex items-center gap-1.5 text-xs font-medium text-[#d1d5db]">
              <Flame className="h-3.5 w-3.5 text-[#9ca3af]" />
              <span>{t.inspector.impactTitle}</span>
            </h3>

            <div className="rounded-[8px] border border-white/[0.08] bg-[#13161d] p-3">
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="text-[#9ca3af]">
                  {t.inspector.transitiveDependentsLabel}
                </span>
                <span className="font-mono font-semibold text-[#f3f4f6] tabular">
                  {t.inspector.dependentsCount(
                    chokepoint ? chokepoint.transitiveDependents : 0,
                  )}
                </span>
              </div>
              <div className="mt-1 flex items-center justify-between text-[11px] text-[#717887] tabular">
                <span>{t.inspector.directParentsLabel}</span>
                <span className="font-mono">{directParentIds.length}</span>
              </div>

              {directParentIds.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1 border-t border-white/[0.06] pt-2.5">
                  {visibleParents.map((parentId) => {
                    const pNode = nodeMap.get(parentId);
                    return (
                      <button
                        key={parentId}
                        type="button"
                        onClick={() => onSelectNode(parentId, true)}
                        className="inline-flex h-6 max-w-full items-center rounded-[4px] border border-white/[0.08] bg-[#090a0d] px-1.5 font-mono text-[10px] text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f3f4f6]"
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
                      className="inline-flex h-6 items-center rounded-[4px] border border-white/[0.08] bg-white/[0.04] px-2 text-[11px] text-[#62d4c5] hover:bg-white/[0.08]"
                    >
                      {showAllParents
                        ? t.common.showFewer
                        : t.common.moreCount(directParentIds.length - 8)}
                    </button>
                  )}
                </div>
              )}
            </div>

            {dupGroup && (
              <div className="rounded-[8px] border border-[#d99b26]/30 bg-[#13161d] p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-xs font-medium text-[#e8be6b]">
                    <Layers className="h-3.5 w-3.5" />
                    <span>
                      {t.inspector.duplicateVersionsTitle(
                        dupGroup.versions.length,
                      )}
                    </span>
                  </span>
                  <span className="font-mono text-[11px] text-[#9ca3af]">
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
                        className={`inline-flex h-6 items-center rounded-[4px] border px-2 font-mono text-[10px] transition tabular ${
                          isSelf
                            ? 'border-[#d99b26]/45 bg-[#d99b26]/10 font-semibold text-[#e8be6b]'
                            : 'border-white/[0.08] bg-[#0e1015] text-[#9ca3af] hover:border-white/[0.16] hover:text-[#f3f4f6]'
                        }`}
                      >
                        v{dupNode?.version ?? dupId}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {remediationSummary && (
              <div className="rounded-[8px] border border-[#26b5a4]/30 bg-[#13161d] p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-xs font-medium text-[#62d4c5]">
                    <Wrench className="h-3.5 w-3.5" />
                    <span>{t.inspector.remediationTitle}</span>
                  </span>
                  <span className="text-[11px] text-[#9ca3af] tabular">
                    {t.inspector.remediationClears(
                      remediationSummary.clearedCount,
                      remediationSummary.totalFindings,
                    )}
                  </span>
                </div>

                <div className="mt-2 flex items-center gap-1.5 rounded-[6px] border border-white/[0.08] bg-[#090a0d] px-2 py-1.5">
                  <Terminal className="h-3 w-3 shrink-0 text-[#26b5a4]" />
                  <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-[10px] text-[#f3f4f6]">
                    {remediationSummary.command}
                  </code>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopy(
                        'remediation',
                        remediationSummary.command,
                        t.inspector.copiedRemediationToast,
                      )
                    }
                    className="inline-flex h-6 shrink-0 items-center gap-1 rounded-[4px] border border-white/[0.1] bg-[#13161d] px-1.5 text-[11px] font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6]"
                  >
                    {copiedKey === 'remediation' ? (
                      <Check className="h-3 w-3 text-[#26b5a4]" />
                    ) : (
                      <Copy className="h-3 w-3 text-[#9ca3af]" />
                    )}
                    <span>{t.common.copy}</span>
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Vulnerabilities */}
          <section className="space-y-2.5 px-4 py-3.5">
            <h3 className="flex items-center gap-1.5 text-xs font-medium text-[#d1d5db]">
              {nodeFindings.length > 0 ? (
                <ShieldAlert className="h-3.5 w-3.5 text-[#dc4c64]" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5 text-[#9ca3af]" />
              )}
              <span>{t.inspector.vulnerabilitiesTitle(nodeFindings.length)}</span>
            </h3>

            {nodeFindings.length === 0 ? (
              <div className="rounded-[8px] border border-white/[0.08] bg-[#13161d] px-3 py-2.5 text-xs leading-relaxed text-[#9ca3af]">
                {t.inspector.noVulnerabilitiesBefore}
                <span className="font-medium text-[#f3f4f6]">
                  {t.header.osvScanLabel}
                </span>
                {t.inspector.noVulnerabilitiesAfter}
              </div>
            ) : (
              <div className="space-y-2.5">
                {nodeFindings.map((finding) => {
                  const cvssResult = finding.cvss31Vector
                    ? calculateCvss31BaseScore(finding.cvss31Vector)
                    : undefined;

                  return (
                    <article
                      key={`${finding.packagePurl}:${finding.canonicalId}`}
                      className="space-y-2.5 rounded-[8px] border border-white/[0.08] bg-[#13161d] p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-xs font-semibold text-[#f3f4f6]">
                              {finding.canonicalId}
                            </span>
                            <Badge tone={severityToBadgeTone(finding.severity)}>
                              {t.severity[finding.severity]}
                              {finding.cvss31Score !== undefined
                                ? ` · ${finding.cvss31Score.toFixed(1)}`
                                : ''}
                            </Badge>
                          </div>

                          {finding.aliases.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {finding.aliases.map((alias) => (
                                <Badge key={alias} tone="neutral" mono>
                                  {alias}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </div>

                        <a
                          href={safeHttpUrl(finding.sourceUrl)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex h-6 shrink-0 items-center gap-1 rounded-[4px] border border-white/[0.1] bg-[#0e1015] px-2 text-[11px] font-medium text-[#62d4c5] transition hover:border-[#26b5a4]/40 hover:bg-[#191d26]"
                        >
                          <span className="max-w-[100px] truncate">
                            {finding.sourceAttribution}
                          </span>
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                      </div>

                      <p className="text-xs leading-relaxed text-[#9ca3af]">
                        {finding.summary}
                      </p>

                      {cvssResult ? (
                        <div className="space-y-1.5 rounded-[6px] border border-white/[0.08] bg-[#090a0d] p-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-medium text-[#9ca3af]">
                              {t.inspector.cvssMatrixTitle}
                            </span>
                            <span className="font-mono text-[11px] font-semibold text-[#f3f4f6] tabular">
                              {cvssResult.baseScore.toFixed(1)}
                            </span>
                          </div>

                          <div className="grid grid-cols-4 gap-1">
                            {CVSS_MATRIX_SPECS.map((spec) => {
                              const rawVal = cvssResult.metrics[spec.code] ?? '';
                              const decoded = spec.values[rawVal];
                              const metricText = t.inspector.cvssMetrics[spec.code];
                              const valueLabel = decoded
                                ? t.inspector.cvssValues[decoded.key]
                                : rawVal;
                              const risk = decoded?.risk ?? 'low';
                              const valueColor =
                                risk === 'high'
                                  ? 'text-[#f18f9f]'
                                  : risk === 'med'
                                    ? 'text-[#e8be6b]'
                                    : 'text-[#9ca3af]';

                              return (
                                <div
                                  key={spec.code}
                                  title={`${metricText.label}: ${valueLabel} (${rawVal})`}
                                  className="rounded-[4px] border border-white/[0.06] bg-[#13161d] px-1.5 py-1"
                                >
                                  <div className="font-mono text-[9px] text-[#717887]">
                                    {metricText.short}
                                  </div>
                                  <div
                                    className={`truncate text-[10px] font-medium ${valueColor}`}
                                  >
                                    {valueLabel}
                                  </div>
                                </div>
                              );
                            })}
                          </div>

                          <div className="truncate font-mono text-[9px] text-[#717887]">
                            {cvssResult.vector}
                          </div>
                        </div>
                      ) : (
                        <div className="rounded-[6px] border border-white/[0.08] bg-[#090a0d] px-2.5 py-2 text-[11px] text-[#9ca3af]">
                          {t.inspector.cvssUnavailable}
                          {finding.cvss31Vector ? (
                            <div className="mt-1 truncate font-mono text-[10px] text-[#717887]">
                              {finding.cvss31Vector}
                            </div>
                          ) : null}
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px]">
                        <span className="text-[#717887]">
                          {t.inspector.fixedIn}:
                        </span>
                        {finding.fixedVersions.length > 0 ? (
                          finding.fixedVersions.map((ver) => (
                            <Badge key={ver} tone="accent" mono>
                              {ver}
                            </Badge>
                          ))
                        ) : (
                          <span className="text-[#9ca3af]">
                            {t.inspector.noFixedVersion}
                          </span>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          {/* Integrity & Provenance */}
          <section className="space-y-2.5 px-4 py-3.5">
            <h3 className="text-xs font-medium text-[#d1d5db]">
              {t.inspector.integrityTitle}
            </h3>

            <dl className="divide-y divide-white/[0.06] rounded-[8px] border border-white/[0.08] bg-[#13161d] text-xs">
              <div className="px-3 py-2.5">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[11px] font-medium text-[#9ca3af]">
                    {t.inspector.sha512Label}
                  </dt>
                  {node.integritySha512 ? (
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopy(
                          'sha512',
                          node.integritySha512!,
                          t.inspector.copiedShaToast,
                        )
                      }
                      className="inline-flex h-6 items-center gap-1 rounded-[4px] border border-white/[0.08] bg-[#0e1015] px-1.5 text-[11px] text-[#d1d5db] hover:border-white/[0.16] hover:text-[#f3f4f6]"
                    >
                      {copiedKey === 'sha512' ? (
                        <Check className="h-3 w-3 text-[#26b5a4]" />
                      ) : (
                        <Copy className="h-3 w-3 text-[#9ca3af]" />
                      )}
                      <span>{t.common.copy}</span>
                    </button>
                  ) : (
                    <Badge tone="warning">{t.inspector.bsiGapBadge}</Badge>
                  )}
                </div>
                <dd
                  className={`mt-1 break-all text-[11px] ${
                    node.integritySha512
                      ? 'font-mono text-[#d1d5db]'
                      : 'text-[#e8be6b]'
                  }`}
                >
                  {node.integritySha512
                    ? node.integritySha512
                    : isCargoSha256Only
                      ? t.inspector.sha512MissingCargo
                      : t.inspector.sha512MissingGeneric}
                </dd>
              </div>

              {node.checksumOther && (
                <div className="px-3 py-2.5">
                  <dt className="text-[11px] font-medium text-[#9ca3af]">
                    {t.inspector.otherChecksumLabel}
                  </dt>
                  <dd className="mt-1 break-all font-mono text-[10px] text-[#9ca3af]">
                    {node.checksumOther}
                  </dd>
                </div>
              )}

              <div className="px-3 py-2.5">
                <dt className="text-[11px] font-medium text-[#9ca3af]">
                  {t.inspector.spdxLicenseLabel}
                </dt>
                <dd
                  className={`mt-1 text-xs ${
                    node.license ? 'font-mono text-[#f3f4f6]' : 'text-[#e8be6b]'
                  }`}
                >
                  {node.license ?? t.inspector.licenseMissing}
                </dd>
              </div>

              <div className="px-3 py-2.5">
                <dt className="text-[11px] font-medium text-[#9ca3af]">
                  {t.inspector.filenameLabel}
                </dt>
                <dd
                  className={`mt-1 break-all text-[11px] ${
                    node.filename
                      ? 'font-mono text-[#f3f4f6]'
                      : 'text-[#717887]'
                  }`}
                >
                  {node.filename ?? t.common.notDeterminable}
                </dd>
              </div>

              <div className="px-3 py-2.5">
                <dt className="text-[11px] font-medium text-[#9ca3af]">
                  {t.inspector.resolvedUrlLabel}
                </dt>
                <dd
                  className={`mt-1 break-all text-[11px] ${
                    node.resolvedUrl
                      ? 'font-mono text-[#9ca3af]'
                      : 'text-[#717887]'
                  }`}
                >
                  {node.resolvedUrl ?? t.common.none}
                </dd>
              </div>

              {node.repositoryUrl && (
                <div className="px-3 py-2.5">
                  <dt className="text-[11px] font-medium text-[#9ca3af]">
                    {t.inspector.repositoryUrlLabel}
                  </dt>
                  <dd className="mt-1">
                    <a
                      href={safeHttpUrl(node.repositoryUrl)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-center gap-1 break-all font-mono text-[10px] text-[#62d4c5] hover:underline"
                    >
                      <span>{node.repositoryUrl}</span>
                      <ExternalLink className="h-3 w-3 shrink-0" />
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
