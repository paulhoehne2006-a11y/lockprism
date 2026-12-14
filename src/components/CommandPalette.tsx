import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  FileCode2,
  GitCompareArrows,
  Keyboard,
  Network,
  Package,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Table2,
  Tags,
} from 'lucide-react';
import type { DependencyGraph, VulnerabilityFinding } from '../core/types';
import type { DemoKind } from './WelcomeStage';
import { getHighestSeverity, SEVERITY_META, SEVERITY_RANK } from './uiHelpers';

export type WorkspaceViewId = 'graph' | 'table' | 'bsi' | 'studio' | 'diff';

export interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  graph: DependencyGraph | null;
  findings: VulnerabilityFinding[];
  activeView: WorkspaceViewId;
  onNavigateView: (view: WorkspaceViewId) => void;
  onSelectNode: (nodeId: string, focusInGraph?: boolean) => void;
  onLoadDemo: (kind: DemoKind) => void;
  onTriggerOsvScan: () => void;
  onTriggerDepsDevEnrich: () => void;
  onDownloadSbom: () => void;
  onDownloadVex: () => void;
  onOpenDiffDemo: () => void;
  onOpenShortcuts: () => void;
}

type PaletteCategory = 'Views' | 'Actions' | 'Vulnerabilities' | 'Packages';

interface PaletteItem {
  id: string;
  category: PaletteCategory;
  title: string;
  subtitle: string;
  keywords: string;
  badgeText?: string;
  badgeClass?: string;
  isActiveView?: boolean;
  scoreBoost?: number;
  icon: 'view' | 'action' | 'vuln' | 'pkg';
  subIcon?: WorkspaceViewId | 'osv' | 'deps' | 'sbom' | 'vex' | 'demo' | 'diff' | 'keys';
  run: () => void;
}

function fuzzyScore(query: string, target: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const text = target.toLowerCase();

  const exactIdx = text.indexOf(q);
  if (exactIdx === 0) return 100;
  if (exactIdx > 0) return 75 - Math.min(30, exactIdx);

  // Ordered subsequence match
  let qi = 0;
  let gaps = 0;
  let lastMatch = -1;
  for (let i = 0; i < text.length && qi < q.length; i++) {
    if (text[i] === q[qi]) {
      if (lastMatch !== -1 && i - lastMatch > 1) {
        gaps += i - lastMatch - 1;
      }
      lastMatch = i;
      qi++;
    }
  }
  if (qi < q.length) return 0;
  return Math.max(10, 55 - gaps);
}

export function CommandPalette({
  isOpen,
  onClose,
  graph,
  findings,
  activeView,
  onNavigateView,
  onSelectNode,
  onLoadDemo,
  onTriggerOsvScan,
  onTriggerDepsDevEnrich,
  onDownloadSbom,
  onDownloadVex,
  onOpenDiffDemo,
  onOpenShortcuts,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    if (!isOpen) return;
    setQuery('');
    setActiveIndex(0);
    const raf = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [isOpen]);

  const findingsByPurl = useMemo(() => {
    const map = new Map<string, VulnerabilityFinding[]>();
    for (const f of findings) {
      const list = map.get(f.packagePurl);
      if (list) {
        list.push(f);
      } else {
        map.set(f.packagePurl, [f]);
      }
    }
    return map;
  }, [findings]);

  const allItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [];

    const viewDefs: Array<{
      id: WorkspaceViewId;
      title: string;
      subtitle: string;
      keywords: string;
    }> = [
      {
        id: 'graph',
        title: 'Supply Chain Graph',
        subtitle: 'Interactive attack-path DAG & chokepoint overlay',
        keywords: 'view graph dag attack path react flow 1',
      },
      {
        id: 'table',
        title: 'Explorer & Chokepoints',
        subtitle: 'Filterable package inventory, blast radius & duplicates',
        keywords: 'view table explorer packages chokepoints duplicates 2',
      },
      {
        id: 'bsi',
        title: 'BSI / EU CRA Audit',
        subtitle: 'BSI TR-03183-2 v2.1.0 readiness checks & gap breakdown',
        keywords: 'view bsi audit compliance eu cra tr-03183-2 3',
      },
      {
        id: 'studio',
        title: 'SBOM / VEX Studio',
        subtitle: 'Live separated CycloneDX 1.6 SBOM & VEX JSON preview',
        keywords: 'view studio cyclonedx sbom vex json 8.1.14 4',
      },
      {
        id: 'diff',
        title: 'Compare Lockfiles',
        subtitle: 'Structural lockfile diff, depth delta & duplicate shifts',
        keywords: 'view diff compare lockfile pr delta 5',
      },
    ];

    for (const v of viewDefs) {
      items.push({
        id: `view:${v.id}`,
        category: 'Views',
        title: v.title,
        subtitle: v.subtitle,
        keywords: v.keywords,
        isActiveView: activeView === v.id,
        scoreBoost: 15,
        icon: 'view',
        subIcon: v.id,
        run: () => {
          onNavigateView(v.id);
          onClose();
        },
      });
    }

    if (graph) {
      items.push(
        {
          id: 'action:osv',
          category: 'Actions',
          title: 'Scan Vulnerabilities via OSV.dev',
          subtitle: `Query ${graph.nodes.length} PURLs via api.osv.dev (0 raw lockfile bytes)`,
          keywords: 'scan osv vulnerability cve ghsa advisory check',
          scoreBoost: 14,
          icon: 'action',
          subIcon: 'osv',
          run: () => {
            onTriggerOsvScan();
            onClose();
          },
        },
        {
          id: 'action:depsdev',
          category: 'Actions',
          title: 'Enrich Licenses & Repo URLs via deps.dev',
          subtitle: 'Opt-in SPDX license & VCS metadata enrichment',
          keywords: 'enrich deps.dev license spdx repository metadata',
          scoreBoost: 12,
          icon: 'action',
          subIcon: 'deps',
          run: () => {
            onTriggerDepsDevEnrich();
            onClose();
          },
        },
        {
          id: 'action:sbom',
          category: 'Actions',
          title: 'Download CycloneDX 1.6 SBOM',
          subtitle: 'BSI §8.1.14 compliant SBOM JSON (vulnerabilities omitted)',
          keywords: 'download export cyclonedx sbom json',
          scoreBoost: 12,
          icon: 'action',
          subIcon: 'sbom',
          run: () => {
            onDownloadSbom();
            onClose();
          },
        },
        {
          id: 'action:vex',
          category: 'Actions',
          title: 'Download Separate VEX JSON',
          subtitle: `Linked CycloneDX 1.6 VEX document (${findings.length} findings)`,
          keywords: 'download export cyclonedx vex vulnerabilities json',
          scoreBoost: 11,
          icon: 'action',
          subIcon: 'vex',
          run: () => {
            onDownloadVex();
            onClose();
          },
        },
      );
    }

    items.push(
      {
        id: 'action:demo-npm',
        category: 'Actions',
        title: 'Load npm Vulnerable API Demo',
        subtitle: 'package-lock.json v3 with multi-hop path & duplicate semver',
        keywords: 'demo fixture npm package-lock vulnerable lodash',
        scoreBoost: 8,
        icon: 'action',
        subIcon: 'demo',
        run: () => {
          onLoadDemo('npm');
          onClose();
        },
      },
      {
        id: 'action:demo-pnpm',
        category: 'Actions',
        title: 'Load pnpm v9 Workspace Demo',
        subtitle: 'pnpm-lock.yaml v9 with importers & snapshot edges',
        keywords: 'demo fixture pnpm workspace yaml',
        scoreBoost: 8,
        icon: 'action',
        subIcon: 'demo',
        run: () => {
          onLoadDemo('pnpm');
          onClose();
        },
      },
      {
        id: 'action:demo-cargo',
        category: 'Actions',
        title: 'Load Rust Cargo.lock Demo',
        subtitle: 'Cargo.lock with local path crate & dual syn versions',
        keywords: 'demo fixture rust cargo toml',
        scoreBoost: 8,
        icon: 'action',
        subIcon: 'demo',
        run: () => {
          onLoadDemo('cargo');
          onClose();
        },
      },
      {
        id: 'action:demo-diff',
        category: 'Actions',
        title: 'Run Demo PR Diff',
        subtitle: 'Compare baseline vs upgraded lockfile delta',
        keywords: 'demo pr diff compare lockfile',
        scoreBoost: 8,
        icon: 'action',
        subIcon: 'diff',
        run: () => {
          onOpenDiffDemo();
          onClose();
        },
      },
      {
        id: 'action:shortcuts',
        category: 'Actions',
        title: 'Keyboard Shortcuts',
        subtitle: 'View global navigation & command palette hotkeys',
        keywords: 'keyboard shortcuts hotkeys help ?',
        scoreBoost: 6,
        icon: 'action',
        subIcon: 'keys',
        run: () => {
          onClose();
          onOpenShortcuts();
        },
      },
    );

    // Findings
    const sortedFindings = [...findings].sort(
      (a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0),
    );
    for (const f of sortedFindings) {
      const meta = SEVERITY_META[f.severity] ?? SEVERITY_META.UNKNOWN;
      items.push({
        id: `vuln:${f.canonicalId}:${f.packagePurl}`,
        category: 'Vulnerabilities',
        title: `${f.canonicalId} · ${f.packagePurl}`,
        subtitle: f.summary || f.sourceAttribution,
        keywords: `${f.canonicalId} ${f.aliases.join(' ')} ${f.packagePurl} ${f.summary} ${f.severity}`,
        badgeText:
          f.cvss31Score !== undefined
            ? `${meta.shortLabel} ${f.cvss31Score.toFixed(1)}`
            : meta.shortLabel,
        badgeClass: meta.pillClass,
        scoreBoost: (SEVERITY_RANK[f.severity] ?? 0) * 3,
        icon: 'vuln',
        run: () => {
          onSelectNode(f.packagePurl, true);
          onClose();
        },
      });
    }

    // Packages
    if (graph) {
      const sortedNodes = [...graph.nodes].sort((a, b) => {
        const aVulns = findingsByPurl.get(a.id)?.length ?? 0;
        const bVulns = findingsByPurl.get(b.id)?.length ?? 0;
        if (bVulns !== aVulns) return bVulns - aVulns;
        if (a.isDirect !== b.isDirect) return a.isDirect ? -1 : 1;
        return a.name.localeCompare(b.name);
      });

      for (const node of sortedNodes) {
        const nodeFindings = findingsByPurl.get(node.id) ?? [];
        const highest = getHighestSeverity(nodeFindings);
        const meta = highest ? SEVERITY_META[highest] : null;
        const depthLabel = node.depth >= 0 ? `d${node.depth}` : 'unlinked';

        items.push({
          id: `pkg:${node.id}`,
          category: 'Packages',
          title: `${node.name}@${node.version}`,
          subtitle: `${node.ecosystem} · ${depthLabel}${node.isDirect ? ' · Direct' : ''}${
            node.license ? ` · ${node.license}` : ''
          }`,
          keywords: `${node.name} ${node.version} ${node.id} ${node.license ?? ''} ${
            node.isDirect ? 'direct' : 'transitive'
          }`,
          badgeText:
            nodeFindings.length > 0 && meta
              ? `${nodeFindings.length} ${meta.shortLabel}`
              : node.isDirect
                ? 'Direct'
                : undefined,
          badgeClass:
            nodeFindings.length > 0 && meta
              ? meta.pillClass
              : 'bg-white/[0.05] text-[#9ca3af] border-white/[0.08]',
          scoreBoost: nodeFindings.length > 0 ? 10 : node.isDirect ? 4 : 0,
          icon: 'pkg',
          run: () => {
            onSelectNode(node.id, true);
            onClose();
          },
        });
      }
    }

    return items;
  }, [
    activeView,
    findings,
    findingsByPurl,
    graph,
    onClose,
    onDownloadSbom,
    onDownloadVex,
    onLoadDemo,
    onNavigateView,
    onOpenDiffDemo,
    onOpenShortcuts,
    onSelectNode,
    onTriggerDepsDevEnrich,
    onTriggerOsvScan,
  ]);

  const filteredItems = useMemo(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      return allItems.slice(0, 32);
    }

    const scored: Array<{ item: PaletteItem; score: number }> = [];
    for (const item of allItems) {
      const titleScore = fuzzyScore(trimmed, item.title) * 1.4;
      const kwScore = fuzzyScore(trimmed, `${item.subtitle} ${item.keywords}`);
      const best = Math.max(titleScore, kwScore);
      if (best > 0) {
        scored.push({
          item,
          score: best + (item.scoreBoost ?? 0),
        });
      }
    }
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, 40).map((s) => s.item);
  }, [allItems, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    const el = itemRefs.current[activeIndex];
    if (el) {
      el.scrollIntoView({ block: 'nearest' });
    }
  }, [activeIndex, filteredItems.length]);

  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setActiveIndex((prev) =>
          filteredItems.length === 0 ? 0 : (prev + 1) % filteredItems.length,
        );
        return;
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        setActiveIndex((prev) =>
          filteredItems.length === 0
            ? 0
            : (prev - 1 + filteredItems.length) % filteredItems.length,
        );
        return;
      }
      if (event.key === 'Enter') {
        const chosen = filteredItems[activeIndex];
        if (chosen) {
          event.preventDefault();
          chosen.run();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [activeIndex, filteredItems, isOpen, onClose]);

  if (!isOpen) return null;

  const renderItemIcon = (item: PaletteItem) => {
    if (item.icon === 'view') {
      switch (item.subIcon) {
        case 'graph':
          return <Network className="h-3.5 w-3.5 text-[#9ca3af]" />;
        case 'table':
          return <Table2 className="h-3.5 w-3.5 text-[#9ca3af]" />;
        case 'bsi':
          return <ShieldCheck className="h-3.5 w-3.5 text-[#9ca3af]" />;
        case 'studio':
          return <FileCode2 className="h-3.5 w-3.5 text-[#9ca3af]" />;
        case 'diff':
          return <GitCompareArrows className="h-3.5 w-3.5 text-[#9ca3af]" />;
      }
    }
    if (item.icon === 'vuln') {
      return <ShieldAlert className="h-3.5 w-3.5 text-[#f43f5e]" />;
    }
    if (item.icon === 'pkg') {
      return <Package className="h-3.5 w-3.5 text-[#9ca3af]" />;
    }
    switch (item.subIcon) {
      case 'osv':
        return <ShieldAlert className="h-3.5 w-3.5 text-[#2dd4bf]" />;
      case 'deps':
        return <Tags className="h-3.5 w-3.5 text-[#2dd4bf]" />;
      case 'sbom':
      case 'vex':
        return <Download className="h-3.5 w-3.5 text-[#9ca3af]" />;
      case 'diff':
        return <GitCompareArrows className="h-3.5 w-3.5 text-[#9ca3af]" />;
      case 'keys':
        return <Keyboard className="h-3.5 w-3.5 text-[#9ca3af]" />;
      default:
        return <Sparkles className="h-3.5 w-3.5 text-[#9ca3af]" />;
    }
  };

  let lastCategory: PaletteCategory | null = null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global Command Palette"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#08090c]/75 px-4 pt-[12vh] backdrop-blur-sm"
    >
      <div className="animate-lp-fade-up w-full max-w-2xl overflow-hidden rounded-xl border border-white/[0.12] bg-[#12151c]/95 shadow-2xl backdrop-blur-xl hairline-top">
        {/* Search Input Bar */}
        <div className="flex items-center gap-3 border-b border-white/[0.08] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[#6b7280]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search packages, CVE / GHSA IDs, views, or actions…"
            aria-label="Command palette search"
            className="w-full bg-transparent text-sm text-[#f4f5f7] placeholder:text-[#6b7280] focus:outline-none"
          />
          <kbd className="shrink-0 rounded border border-white/[0.1] bg-[#181c26] px-1.5 py-0.5 font-mono text-[10px] text-[#6b7280]">
            Esc
          </kbd>
        </div>

        {/* Results */}
        <div className="max-h-[54vh] overflow-y-auto p-1.5">
          {filteredItems.length === 0 ? (
            <div className="px-4 py-10 text-center">
              <p className="text-xs font-medium text-[#f4f5f7]">
                No matching packages, advisories, or commands
              </p>
              <p className="mt-1 text-[11px] text-[#6b7280]">
                Try searching a package name, CVE/GHSA identifier, or view name.
              </p>
            </div>
          ) : (
            filteredItems.map((item, idx) => {
              const showGroupHeader = item.category !== lastCategory;
              lastCategory = item.category;
              const isSelected = idx === activeIndex;

              return (
                <div key={item.id}>
                  {showGroupHeader && (
                    <div className="px-2.5 pb-1 pt-2 font-mono text-[10px] uppercase tracking-[0.12em] text-[#6b7280]">
                      {item.category}
                    </div>
                  )}
                  <button
                    ref={(el) => {
                      itemRefs.current[idx] = el;
                    }}
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => item.run()}
                    className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition ${
                      isSelected
                        ? 'bg-[#181c26] text-[#f4f5f7]'
                        : 'text-[#9ca3af] hover:bg-white/[0.04]'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/[0.08] bg-[#0d0f14]">
                        {renderItemIcon(item)}
                      </span>
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs font-medium text-[#f4f5f7]">
                          {item.title}
                        </p>
                        <p className="truncate text-[11px] text-[#6b7280]">
                          {item.subtitle}
                        </p>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {item.isActiveView && (
                        <span className="rounded border border-[#2dd4bf]/30 bg-[#2dd4bf]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#2dd4bf]">
                          Active
                        </span>
                      )}
                      {item.badgeText && (
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium tabular ${
                            item.badgeClass ?? ''
                          }`}
                        >
                          {item.badgeText}
                        </span>
                      )}
                    </div>
                  </button>
                </div>
              );
            })
          )}
        </div>

        {/* Footer keycaps */}
        <div className="flex items-center justify-between border-t border-white/[0.08] bg-[#0d0f14]/80 px-4 py-2 text-[11px] text-[#6b7280]">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-white/[0.1] bg-[#181c26] px-1 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                ↑↓
              </kbd>
              <span>Navigate</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-white/[0.1] bg-[#181c26] px-1 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                ↵
              </kbd>
              <span>Execute</span>
            </span>
          </div>
          <span className="font-mono text-[10px] tabular">
            {filteredItems.length} results
          </span>
        </div>
      </div>
    </div>
  );
}
