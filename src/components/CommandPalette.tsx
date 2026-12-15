import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  FileCode2,
  FolderGit2,
  GitCompareArrows,
  Keyboard,
  Network,
  Package,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  Table2,
  Tags,
} from 'lucide-react';
import type { GitHubUser } from '../core/github';
import type { DependencyGraph, VulnerabilityFinding } from '../core/types';
import { useT } from '../i18n';
import { Badge, severityToBadgeTone, type BadgeTone } from './Badge';
import type { DemoKind } from './WelcomeStage';
import { getHighestSeverity, SEVERITY_RANK } from './uiHelpers';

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
  githubUser: GitHubUser | null;
  onOpenGitHub: () => void;
}

type PaletteCategory = 'Views' | 'Actions' | 'Vulnerabilities' | 'Packages';

interface PaletteItem {
  id: string;
  category: PaletteCategory;
  title: string;
  subtitle: string;
  monoTitle?: boolean;
  keywords: string;
  badgeText?: string;
  badgeTone?: BadgeTone;
  badgeMono?: boolean;
  isActiveView?: boolean;
  scoreBoost?: number;
  icon: 'view' | 'action' | 'vuln' | 'pkg';
  subIcon?:
    | WorkspaceViewId
    | 'osv'
    | 'deps'
    | 'sbom'
    | 'vex'
    | 'demo'
    | 'diff'
    | 'github'
    | 'keys';
  run: () => void;
}

function fuzzyScore(query: string, target: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const text = target.toLowerCase();

  const exactIdx = text.indexOf(q);
  if (exactIdx === 0) return 100;
  if (exactIdx > 0) return 75 - Math.min(30, exactIdx);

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
  githubUser,
  onOpenGitHub,
}: CommandPaletteProps) {
  const { t } = useT();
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
      if (list) list.push(f);
      else map.set(f.packagePurl, [f]);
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
        title: t.views.graph,
        subtitle: t.palette.views.graphSub,
        keywords: 'view graph dag path abhängigkeit pfad 1',
      },
      {
        id: 'table',
        title: t.views.table,
        subtitle: t.palette.views.tableSub,
        keywords: 'view table explorer packages duplicates tabelle pakete duplikate 2',
      },
      {
        id: 'bsi',
        title: t.views.bsi,
        subtitle: t.palette.views.bsiSub,
        keywords: 'view bsi audit compliance eu cra tr-03183-2 prüfung 3',
      },
      {
        id: 'studio',
        title: t.views.studio,
        subtitle: t.palette.views.studioSub,
        keywords: 'view studio cyclonedx sbom vex json 8.1.14 4',
      },
      {
        id: 'diff',
        title: t.views.diff,
        subtitle: t.palette.views.diffSub,
        keywords: 'view diff compare lockfile pr vergleichen 5',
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
          title: t.palette.actions.osvTitle,
          subtitle: t.palette.actions.osvSub(graph.nodes.length),
          keywords: 'scan osv vulnerability cve ghsa advisory check schwachstelle prüfen',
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
          title: t.palette.actions.depsTitle,
          subtitle: t.palette.actions.depsSub,
          keywords: 'enrich deps.dev license spdx repository metadata lizenz',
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
          title: t.palette.actions.sbomTitle,
          subtitle: t.palette.actions.sbomSub,
          keywords: 'download export cyclonedx sbom json herunterladen',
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
          title: t.palette.actions.vexTitle,
          subtitle: t.palette.actions.vexSub(findings.length),
          keywords: 'download export cyclonedx vex vulnerabilities json herunterladen',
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
        id: 'action:github',
        category: 'Actions',
        title: t.palette.actions.githubTitle,
        subtitle: githubUser
          ? t.palette.actions.githubSubConnected(githubUser.login)
          : t.palette.actions.githubSubDisconnected,
        keywords:
          'github repo repository private public token pat browse open öffnen verbinden',
        scoreBoost: 10,
        icon: 'action',
        subIcon: 'github',
        run: () => {
          onClose();
          onOpenGitHub();
        },
      },
      {
        id: 'action:demo-npm',
        category: 'Actions',
        title: t.palette.actions.demoNpmTitle,
        subtitle: t.palette.actions.demoNpmSub,
        keywords: 'demo example beispiel npm package-lock',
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
        title: t.palette.actions.demoPnpmTitle,
        subtitle: t.palette.actions.demoPnpmSub,
        keywords: 'demo example beispiel pnpm workspace yaml',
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
        title: t.palette.actions.demoCargoTitle,
        subtitle: t.palette.actions.demoCargoSub,
        keywords: 'demo example beispiel rust cargo toml',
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
        title: t.palette.actions.demoDiffTitle,
        subtitle: t.palette.actions.demoDiffSub,
        keywords: 'demo example beispiel pr diff compare lockfile vergleich',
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
        title: t.palette.actions.shortcutsTitle,
        subtitle: t.palette.actions.shortcutsSub,
        keywords: 'keyboard shortcuts hotkeys help tastenkürzel hilfe ?',
        scoreBoost: 6,
        icon: 'action',
        subIcon: 'keys',
        run: () => {
          onClose();
          onOpenShortcuts();
        },
      },
    );

    const sortedFindings = [...findings].sort(
      (a, b) =>
        (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0),
    );
    for (const f of sortedFindings) {
      const shortSev = t.severityShort[f.severity] ?? t.severityShort.UNKNOWN;
      items.push({
        id: `vuln:${f.canonicalId}:${f.packagePurl}`,
        category: 'Vulnerabilities',
        title: `${f.canonicalId} · ${f.packagePurl}`,
        subtitle: f.summary || f.sourceAttribution,
        monoTitle: true,
        keywords: `${f.canonicalId} ${f.aliases.join(' ')} ${f.packagePurl} ${f.summary} ${f.severity}`,
        badgeText:
          f.cvss31Score !== undefined
            ? `${shortSev} ${f.cvss31Score.toFixed(1)}`
            : shortSev,
        badgeTone: severityToBadgeTone(f.severity),
        badgeMono: true,
        scoreBoost: (SEVERITY_RANK[f.severity] ?? 0) * 3,
        icon: 'vuln',
        run: () => {
          onSelectNode(f.packagePurl, true);
          onClose();
        },
      });
    }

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
        const depthLabel =
          node.depth >= 0 ? `D${node.depth}` : t.common.unlinked;

        items.push({
          id: `pkg:${node.id}`,
          category: 'Packages',
          title: `${node.name}@${node.version}`,
          subtitle: `${node.ecosystem} · ${depthLabel}${
            node.isDirect ? ` · ${t.common.direct}` : ''
          }${node.license ? ` · ${node.license}` : ''}`,
          monoTitle: true,
          keywords: `${node.name} ${node.version} ${node.id} ${node.license ?? ''} ${
            node.isDirect ? 'direct direkt' : 'transitive transitiv'
          }`,
          badgeText:
            nodeFindings.length > 0 && highest
              ? `${nodeFindings.length} ${t.severityShort[highest]}`
              : node.isDirect
                ? t.common.direct
                : undefined,
          badgeTone:
            nodeFindings.length > 0 && highest
              ? severityToBadgeTone(highest)
              : 'neutral',
          badgeMono: nodeFindings.length > 0,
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
    githubUser,
    graph,
    onClose,
    onDownloadSbom,
    onDownloadVex,
    onLoadDemo,
    onNavigateView,
    onOpenDiffDemo,
    onOpenGitHub,
    onOpenShortcuts,
    onSelectNode,
    onTriggerDepsDevEnrich,
    onTriggerOsvScan,
    t,
  ]);

  const filteredItems = useMemo(() => {
    const trimmed = query.trim();
    if (!trimmed) return allItems.slice(0, 32);

    const scored: Array<{ item: PaletteItem; score: number }> = [];
    for (const item of allItems) {
      const titleScore = fuzzyScore(trimmed, item.title) * 1.4;
      const kwScore = fuzzyScore(trimmed, `${item.subtitle} ${item.keywords}`);
      const best = Math.max(titleScore, kwScore);
      if (best > 0) {
        scored.push({ item, score: best + (item.scoreBoost ?? 0) });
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
    if (el) el.scrollIntoView({ block: 'nearest' });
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
    const cls = 'h-3.5 w-3.5 text-[#9ca3af]';
    if (item.icon === 'view') {
      switch (item.subIcon) {
        case 'graph':
          return <Network className={cls} />;
        case 'table':
          return <Table2 className={cls} />;
        case 'bsi':
          return <ShieldCheck className={cls} />;
        case 'studio':
          return <FileCode2 className={cls} />;
        case 'diff':
          return <GitCompareArrows className={cls} />;
      }
    }
    if (item.icon === 'vuln') {
      return <ShieldAlert className="h-3.5 w-3.5 text-[#dc4c64]" />;
    }
    if (item.icon === 'pkg') {
      return <Package className={cls} />;
    }
    switch (item.subIcon) {
      case 'osv':
        return <Radar className={cls} />;
      case 'deps':
        return <Tags className={cls} />;
      case 'sbom':
      case 'vex':
        return <Download className={cls} />;
      case 'diff':
        return <GitCompareArrows className={cls} />;
      case 'github':
        return <FolderGit2 className={cls} />;
      case 'keys':
        return <Keyboard className={cls} />;
      default:
        return <FileCode2 className={cls} />;
    }
  };

  let lastCategory: PaletteCategory | null = null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t.palette.dialogAria}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#090a0d]/80 px-4 pt-[12vh] backdrop-blur-sm"
    >
      <div className="animate-lp-fade-up w-full max-w-2xl overflow-hidden rounded-[8px] border border-white/[0.12] bg-[#13161d] shadow-xl shadow-black/60">
        <div className="flex items-center gap-3 border-b border-white/[0.08] px-4 py-3 focus-within:border-[#26b5a4]/60">
          <Search className="h-4 w-4 shrink-0 text-[#717887]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t.palette.placeholder}
            aria-label={t.palette.searchAria}
            className="w-full bg-transparent text-sm text-[#f3f4f6] placeholder:text-[#717887] focus:outline-none"
          />
          <kbd className="shrink-0 rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1.5 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
            Esc
          </kbd>
        </div>

        <div className="max-h-[54vh] overflow-y-auto p-1.5">
          {filteredItems.length === 0 ? (
            <div className="px-4 py-10 text-center">
              <p className="text-xs font-medium text-[#f3f4f6]">
                {t.palette.emptyTitle}
              </p>
              <p className="mt-1 text-xs text-[#717887]">
                {t.palette.emptyBody}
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
                    <div className="px-2.5 pb-1 pt-2.5 text-[11px] font-medium text-[#717887] first:pt-1.5">
                      {t.palette.categories[item.category]}
                    </div>
                  )}
                  <button
                    ref={(el) => {
                      itemRefs.current[idx] = el;
                    }}
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => item.run()}
                    className={`flex w-full items-center justify-between gap-3 rounded-[6px] px-2.5 py-2 text-left transition ${
                      isSelected
                        ? 'bg-[#191d26] text-[#f3f4f6]'
                        : 'text-[#9ca3af] hover:bg-white/[0.04]'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] border border-white/[0.08] bg-[#0e1015]">
                        {renderItemIcon(item)}
                      </span>
                      <div className="min-w-0">
                        <p
                          className={`truncate text-xs font-medium text-[#f3f4f6] ${
                            item.monoTitle ? 'font-mono' : ''
                          }`}
                        >
                          {item.title}
                        </p>
                        <p className="truncate text-[11px] text-[#717887]">
                          {item.subtitle}
                        </p>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {item.isActiveView && (
                        <Badge tone="accent">{t.common.active}</Badge>
                      )}
                      {item.badgeText && (
                        <Badge
                          tone={item.badgeTone ?? 'neutral'}
                          mono={item.badgeMono}
                        >
                          {item.badgeText}
                        </Badge>
                      )}
                    </div>
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-white/[0.08] bg-[#0e1015] px-4 py-2 text-[11px] text-[#717887]">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <kbd className="rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                ↑↓
              </kbd>
              <span>{t.palette.footerNavigate}</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <kbd className="rounded-[4px] border border-white/[0.1] bg-[#191d26] px-1 py-0.5 font-mono text-[10px] leading-none text-[#9ca3af]">
                ↵
              </kbd>
              <span>{t.palette.footerExecute}</span>
            </span>
          </div>
          <span className="tabular">
            {t.palette.resultsCount(filteredItems.length)}
          </span>
        </div>
      </div>
    </div>
  );
}
