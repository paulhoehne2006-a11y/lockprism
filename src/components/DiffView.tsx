import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownRight,
  ArrowLeftRight,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileCode2,
  GitCompareArrows,
  Layers,
  MinusCircle,
  PlusCircle,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { diffLockfileContents } from '../core/graph/diffEngine';
import type {
  DependencyGraph,
  LockfileDiffResult,
  PackageNode,
  PackageVersionChange,
  VersionChangeDirection,
} from '../core/types';
import {
  DEMO_NPM_VULNERABLE_FILENAME,
  DEMO_NPM_VULNERABLE_LOCKFILE,
} from '../fixtures/demoNpmVulnerable';
import { buildDemoPrHeadLockfile } from '../fixtures/demoNpmPrHead';
import { ErrorBanner } from './ErrorBanner';
import { classifySemverBump, type SemverBumpKind } from './uiHelpers';

export interface DiffViewProps {
  activeGraph?: DependencyGraph | null;
  activeRawContent?: string | null;
  activeFilename?: string | null;
  autoLoadDemoToken?: number;
}

type DiffSectionFilter = 'all' | 'changed' | 'added' | 'removed' | 'breaking-major';
type ChangeDirectionFilter = 'all' | VersionChangeDirection;

function formatSignedDelta(delta: number, suffix = ''): string {
  if (delta > 0) return `+${delta}${suffix}`;
  return `${delta}${suffix}`;
}

export function DiffView({
  activeGraph,
  activeRawContent,
  activeFilename,
  autoLoadDemoToken = 0,
}: DiffViewProps) {
  const [baseContent, setBaseContent] = useState('');
  const [baseFilename, setBaseFilename] = useState('');
  const [headContent, setHeadContent] = useState('');
  const [headFilename, setHeadFilename] = useState('');
  const [inputsExpanded, setInputsExpanded] = useState(true);

  const [sectionFilter, setSectionFilter] = useState<DiffSectionFilter>('all');
  const [directionFilter, setDirectionFilter] =
    useState<ChangeDirectionFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const lastAutoTokenRef = useRef(0);
  const hadDiffResultRef = useRef(false);

  const { diffResult, diffError } = useMemo<{
    diffResult: LockfileDiffResult | null;
    diffError: string | null;
  }>(() => {
    if (!baseContent.trim() || !headContent.trim()) {
      return { diffResult: null, diffError: null };
    }
    try {
      const result = diffLockfileContents(
        baseContent,
        headContent,
        baseFilename.trim() || undefined,
        headFilename.trim() || undefined,
      );
      return { diffResult: result, diffError: null };
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Failed to parse and compare lockfiles.';
      return { diffResult: null, diffError: msg };
    }
  }, [baseContent, baseFilename, headContent, headFilename]);

  // Auto-collapse input editors once a valid diff is computed so results command the viewport
  useEffect(() => {
    const hasResult = diffResult !== null;
    if (hasResult && !hadDiffResultRef.current) {
      setInputsExpanded(false);
    } else if (!hasResult && hadDiffResultRef.current) {
      setInputsExpanded(true);
    }
    hadDiffResultRef.current = hasResult;
  }, [diffResult]);

  const handleLoadDemoPrDiff = useCallback(() => {
    setBaseContent(DEMO_NPM_VULNERABLE_LOCKFILE);
    setBaseFilename(DEMO_NPM_VULNERABLE_FILENAME);
    setHeadContent(buildDemoPrHeadLockfile());
    setHeadFilename(DEMO_NPM_VULNERABLE_FILENAME);
    setSectionFilter('all');
    setDirectionFilter('all');
    setSearchQuery('');
  }, []);

  useEffect(() => {
    if (autoLoadDemoToken > 0 && autoLoadDemoToken !== lastAutoTokenRef.current) {
      lastAutoTokenRef.current = autoLoadDemoToken;
      handleLoadDemoPrDiff();
    }
  }, [autoLoadDemoToken, handleLoadDemoPrDiff]);

  const handleUseActiveAsBase = useCallback(() => {
    if (!activeRawContent) return;
    setBaseContent(activeRawContent);
    setBaseFilename(
      activeFilename ||
        (activeGraph ? `${activeGraph.rootName}.lock` : 'active-lockfile'),
    );
    if (!headContent.trim()) {
      setInputsExpanded(true);
    }
  }, [activeFilename, activeGraph, activeRawContent, headContent]);

  const handleSwapSides = useCallback(() => {
    setBaseContent(headContent);
    setBaseFilename(headFilename);
    setHeadContent(baseContent);
    setHeadFilename(baseFilename);
  }, [baseContent, baseFilename, headContent, headFilename]);

  const handleClearAll = useCallback(() => {
    setBaseContent('');
    setBaseFilename('');
    setHeadContent('');
    setHeadFilename('');
    setSearchQuery('');
    setSectionFilter('all');
    setDirectionFilter('all');
    setInputsExpanded(true);
  }, []);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const changedWithBump = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.changed.map((item) => ({
      item,
      bump: classifySemverBump(item.fromVersion, item.toVersion),
    }));
  }, [diffResult]);

  const breakingMajorCount = useMemo(
    () => changedWithBump.filter((entry) => entry.bump === 'major').length,
    [changedWithBump],
  );

  const filteredChanged = useMemo(() => {
    return changedWithBump.filter(({ item, bump }) => {
      if (sectionFilter === 'breaking-major' && bump !== 'major') {
        return false;
      }
      if (directionFilter !== 'all' && item.direction !== directionFilter) {
        return false;
      }
      if (normalizedQuery) {
        const hay =
          `${item.name} ${item.fromVersion} ${item.toVersion} ${item.ecosystem} ${bump}`.toLowerCase();
        if (!hay.includes(normalizedQuery)) return false;
      }
      return true;
    });
  }, [changedWithBump, directionFilter, normalizedQuery, sectionFilter]);

  const filteredAdded = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.added.filter((node) => {
      if (!normalizedQuery) return true;
      const hay =
        `${node.name} ${node.version} ${node.ecosystem} ${node.license ?? ''}`.toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [diffResult, normalizedQuery]);

  const filteredRemoved = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.removed.filter((node) => {
      if (!normalizedQuery) return true;
      const hay =
        `${node.name} ${node.version} ${node.ecosystem} ${node.license ?? ''}`.toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [diffResult, normalizedQuery]);

  const showChanged =
    sectionFilter === 'all' ||
    sectionFilter === 'changed' ||
    sectionFilter === 'breaking-major';
  const showAdded = sectionFilter === 'all' || sectionFilter === 'added';
  const showRemoved = sectionFilter === 'all' || sectionFilter === 'removed';

  const hasActiveLockfile = Boolean(activeRawContent && activeRawContent.trim());
  const duplicatesDelta = diffResult
    ? diffResult.summary.newDuplicatePackages.length -
      diffResult.summary.resolvedDuplicatePackages.length
    : 0;

  return (
    <div className="min-w-0 max-w-full space-y-4">
      {/* Top Workbench Header & Input Container */}
      <section className="rounded-lg border border-white/[0.08] bg-[#12151c]">
        <div className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 space-y-0.5">
            <h2 className="flex items-center gap-2 font-display text-sm font-semibold tracking-tight text-[#f4f5f7]">
              <GitCompareArrows className="h-4 w-4 shrink-0 text-[#2dd4bf]" />
              <span>PR Lockfile Diff Workbench</span>
            </h2>
            <p className="text-xs text-[#9ca3af]">
              Compare Base vs Head lockfiles locally — SemVer bump severity,
              depth shifts, duplicates, and BSI integrity deltas.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleLoadDemoPrDiff}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#f4f5f7] px-3 py-1.5 text-xs font-medium text-[#08090c] transition hover:bg-white"
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>Demo PR Diff</span>
            </button>

            <button
              type="button"
              disabled={!hasActiveLockfile}
              onClick={handleUseActiveAsBase}
              title={
                hasActiveLockfile
                  ? `Load ${activeFilename || activeGraph?.rootName || 'active lockfile'} into Base`
                  : 'Load a lockfile first to compare it as Base'
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] bg-[#181c26] px-2.5 py-1.5 text-xs font-medium text-[#f4f5f7] transition hover:border-white/[0.2] hover:bg-[#1e2330] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FileCode2 className="h-3.5 w-3.5 text-[#2dd4bf]" />
              <span>Use Active Lockfile as Base</span>
            </button>

            <button
              type="button"
              disabled={!baseContent && !headContent}
              onClick={handleSwapSides}
              title="Swap Base and Head lockfiles"
              aria-label="Swap Base and Head lockfiles"
              className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#0d0f14] px-2.5 py-1.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ArrowLeftRight className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Swap</span>
            </button>

            {(baseContent || headContent) && (
              <button
                type="button"
                onClick={handleClearAll}
                title="Clear diff inputs"
                aria-label="Clear diff inputs"
                className="inline-flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#0d0f14] px-2.5 py-1.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#fda4af]"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Clear</span>
              </button>
            )}
          </div>
        </div>

        {/* Compact Collapsed Summary Strip when Diff is Active */}
        {diffResult && !inputsExpanded && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] bg-[#0d0f14]/80 px-4 py-2 text-xs">
            <div className="flex min-w-0 flex-wrap items-center gap-2 font-mono text-[11px]">
              <span className="text-[#6b7280]">BASE</span>
              <span className="truncate font-medium text-[#f4f5f7]">
                {diffResult.baseName}
              </span>
              {baseFilename && (
                <span className="rounded border border-white/[0.08] bg-[#12151c] px-1.5 py-0.5 text-[10px] text-[#9ca3af]">
                  {baseFilename}
                </span>
              )}
              <ArrowRight className="h-3 w-3 shrink-0 text-[#6b7280]" />
              <span className="text-[#6b7280]">HEAD</span>
              <span className="truncate font-medium text-[#2dd4bf]">
                {diffResult.headName}
              </span>
              {headFilename && (
                <span className="rounded border border-white/[0.08] bg-[#12151c] px-1.5 py-0.5 text-[10px] text-[#9ca3af]">
                  {headFilename}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={() => setInputsExpanded(true)}
              className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#12151c] px-2 py-1 text-[11px] font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7]"
            >
              <span>Edit Inputs</span>
              <ChevronDown className="h-3 w-3" />
            </button>
          </div>
        )}

        {/* Dual Lockfile Input Dropzones + Paste Editors */}
        {inputsExpanded && (
          <div className="border-t border-white/[0.08] bg-[#0d0f14]/50 p-3 sm:p-4">
            {diffResult && (
              <div className="mb-2.5 flex items-center justify-between">
                <span className="text-[11px] text-[#9ca3af]">
                  Drop, upload, or paste lockfiles to update comparison live
                </span>
                <button
                  type="button"
                  onClick={() => setInputsExpanded(false)}
                  className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#12151c] px-2 py-0.5 text-[11px] font-medium text-[#9ca3af] transition hover:border-white/[0.16] hover:text-[#f4f5f7]"
                >
                  <span>Collapse</span>
                  <ChevronUp className="h-3 w-3" />
                </button>
              </div>
            )}

            <div className="grid gap-3 lg:grid-cols-2">
              <LockfileSideInput
                label="Base Lockfile (Before / main)"
                accent="neutral"
                content={baseContent}
                filename={baseFilename}
                onChange={(nextContent, nextFilename) => {
                  setBaseContent(nextContent);
                  if (nextFilename !== undefined) setBaseFilename(nextFilename);
                }}
              />
              <LockfileSideInput
                label="Head Lockfile (After / PR)"
                accent="teal"
                content={headContent}
                filename={headFilename}
                onChange={(nextContent, nextFilename) => {
                  setHeadContent(nextContent);
                  if (nextFilename !== undefined) setHeadFilename(nextFilename);
                }}
              />
            </div>
          </div>
        )}
      </section>

      {diffError && (
        <ErrorBanner
          title="Lockfile Diff Parse Error"
          message={diffError}
          tone="error"
        />
      )}

      {diffResult && (
        <>
          {/* Single-Row Hairline KPI Strip */}
          <section
            aria-label="Lockfile Diff Summary"
            className="overflow-hidden rounded-lg border border-white/[0.08] bg-[#12151c]"
          >
            <div className="grid grid-cols-2 divide-y divide-white/[0.08] sm:grid-cols-3 lg:grid-cols-6 lg:divide-y-0 lg:divide-x">
              <DiffKpiCell
                label="Changed"
                value={`${diffResult.summary.changedCount}`}
                detail={`${diffResult.summary.upgradedCount}↑ · ${diffResult.summary.downgradedCount}↓`}
                tone="default"
              />
              <DiffKpiCell
                label="Added / Removed"
                value={`+${diffResult.summary.addedCount} / -${diffResult.summary.removedCount}`}
                detail={`${diffResult.summary.baseTotal} → ${diffResult.summary.headTotal} pkgs`}
                tone={
                  diffResult.summary.addedCount > 0 ||
                  diffResult.summary.removedCount > 0
                    ? 'amber'
                    : 'default'
                }
              />
              <DiffKpiCell
                label="Max Depth Delta"
                value={formatSignedDelta(diffResult.summary.maxDepthDelta)}
                detail={`D${diffResult.summary.maxDepthBase} → D${diffResult.summary.maxDepthHead}`}
                tone={
                  diffResult.summary.maxDepthDelta > 0
                    ? 'amber'
                    : diffResult.summary.maxDepthDelta < 0
                      ? 'emerald'
                      : 'default'
                }
              />
              <DiffKpiCell
                label="SHA-512 Delta"
                value={formatSignedDelta(
                  diffResult.summary.sha512CoverageDeltaPercent,
                  '%',
                )}
                detail={`${diffResult.summary.sha512CoverageBasePercent}% → ${diffResult.summary.sha512CoverageHeadPercent}%`}
                tone={
                  diffResult.summary.sha512CoverageDeltaPercent > 0
                    ? 'emerald'
                    : diffResult.summary.sha512CoverageDeltaPercent < 0
                      ? 'rose'
                      : 'default'
                }
              />
              <DiffKpiCell
                label="License Delta"
                value={formatSignedDelta(
                  diffResult.summary.licenseCoverageDeltaPercent,
                  '%',
                )}
                detail={`${diffResult.summary.licenseCoverageBasePercent}% → ${diffResult.summary.licenseCoverageHeadPercent}%`}
                tone={
                  diffResult.summary.licenseCoverageDeltaPercent > 0
                    ? 'emerald'
                    : diffResult.summary.licenseCoverageDeltaPercent < 0
                      ? 'rose'
                      : 'default'
                }
              />
              <DiffKpiCell
                label="Duplicates Delta"
                value={formatSignedDelta(duplicatesDelta)}
                detail={`+${diffResult.summary.newDuplicatePackages.length} new · -${diffResult.summary.resolvedDuplicatePackages.length} fixed`}
                tone={
                  diffResult.summary.newDuplicatePackages.length > 0
                    ? 'amber'
                    : diffResult.summary.resolvedDuplicatePackages.length > 0
                      ? 'emerald'
                      : 'default'
                }
              />
            </div>

            {/* Duplicate Package Transitions Inline Sub-Strip */}
            {(diffResult.summary.newDuplicatePackages.length > 0 ||
              diffResult.summary.resolvedDuplicatePackages.length > 0) && (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-white/[0.08] bg-[#0d0f14]/70 px-4 py-2 text-[11px]">
                {diffResult.summary.newDuplicatePackages.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 font-medium text-[#fde047]">
                      <Layers className="h-3 w-3" />
                      New Duplicates:
                    </span>
                    {diffResult.summary.newDuplicatePackages.map((name) => (
                      <span
                        key={name}
                        className="rounded border border-[#eab308]/25 bg-[#eab308]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#fde047]"
                      >
                        {name}
                      </span>
                    ))}
                  </div>
                )}

                {diffResult.summary.resolvedDuplicatePackages.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 font-medium text-[#6ee7b7]">
                      <CheckCircle2 className="h-3 w-3" />
                      Resolved Duplicates:
                    </span>
                    {diffResult.summary.resolvedDuplicatePackages.map((name) => (
                      <span
                        key={name}
                        className="rounded border border-[#34d399]/25 bg-[#34d399]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#6ee7b7]"
                      >
                        {name}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Filter & Search Toolbar */}
          <section className="flex flex-col gap-2.5 rounded-lg border border-white/[0.08] bg-[#12151c] p-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-1">
              {(
                [
                  {
                    id: 'all',
                    label: 'All',
                    count:
                      diffResult.summary.changedCount +
                      diffResult.summary.addedCount +
                      diffResult.summary.removedCount,
                  },
                  {
                    id: 'changed',
                    label: 'Changed',
                    count: diffResult.summary.changedCount,
                  },
                  {
                    id: 'added',
                    label: 'Added',
                    count: diffResult.summary.addedCount,
                  },
                  {
                    id: 'removed',
                    label: 'Removed',
                    count: diffResult.summary.removedCount,
                  },
                  {
                    id: 'breaking-major',
                    label: 'Breaking Major',
                    count: breakingMajorCount,
                  },
                ] as const
              ).map((tab) => {
                const isActive = sectionFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setSectionFilter(tab.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition tabular ${
                      isActive
                        ? 'border-white/[0.18] bg-[#181c26] text-[#f4f5f7]'
                        : 'border-transparent bg-transparent text-[#9ca3af] hover:bg-white/[0.04] hover:text-[#f4f5f7]'
                    }`}
                  >
                    {tab.id === 'breaking-major' && (
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          breakingMajorCount > 0 ? 'bg-[#f43f5e]' : 'bg-[#6b7280]'
                        }`}
                      />
                    )}
                    <span>{tab.label}</span>
                    <span className="font-mono text-[10px] text-[#6b7280]">
                      {tab.count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {showChanged && (
                <select
                  aria-label="Filter version change direction"
                  value={directionFilter}
                  onChange={(e) =>
                    setDirectionFilter(e.target.value as ChangeDirectionFilter)
                  }
                  className="rounded-md border border-white/[0.08] bg-[#0d0f14] px-2.5 py-1 text-xs text-[#f4f5f7] focus:border-[#2dd4bf]/60 focus:outline-none"
                >
                  <option value="all">All directions</option>
                  <option value="upgraded">Upgraded only</option>
                  <option value="downgraded">Downgraded only</option>
                  <option value="changed">Changed (other)</option>
                </select>
              )}

              <div className="relative min-w-0 flex-1 sm:w-52 sm:flex-initial">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#6b7280]" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter packages..."
                  aria-label="Filter diff packages"
                  className="w-full rounded-md border border-white/[0.08] bg-[#0d0f14] py-1 pr-3 pl-8 text-xs text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
                />
              </div>
            </div>
          </section>

          {/* Changed Packages Section */}
          {showChanged && (
            <DiffChangedSection
              items={filteredChanged}
              title={
                sectionFilter === 'breaking-major'
                  ? 'Breaking Major Version Changes'
                  : 'Version Changes'
              }
            />
          )}

          {/* Added Packages Section */}
          {showAdded && (
            <DiffNodeListSection
              title="Added Packages"
              kind="added"
              items={filteredAdded}
            />
          )}

          {/* Removed Packages Section */}
          {showRemoved && (
            <DiffNodeListSection
              title="Removed Packages"
              kind="removed"
              items={filteredRemoved}
            />
          )}
        </>
      )}
    </div>
  );
}

interface LockfileSideInputProps {
  label: string;
  accent: 'neutral' | 'teal';
  content: string;
  filename: string;
  onChange: (content: string, filename?: string) => void;
}

function LockfileSideInput({
  label,
  accent,
  content,
  filename,
  onChange,
}: LockfileSideInputProps) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);

  const handleFile = async (file: File) => {
    const text = await file.text();
    onChange(text, file.name);
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        e.stopPropagation();
        setDragging(true);
      }}
      onDragLeave={(e) => {
        e.stopPropagation();
        setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        e.stopPropagation();
        setDragging(false);
        const file = e.dataTransfer.files[0];
        if (file) {
          void handleFile(file);
        }
      }}
      className={`flex min-w-0 flex-col gap-2 rounded-md border p-3 transition ${
        dragging
          ? 'border-[#2dd4bf]/60 bg-[#2dd4bf]/[0.06]'
          : 'border-white/[0.08] bg-[#12151c]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-xs font-medium text-[#f4f5f7]">
          <FileCode2
            className={`h-3.5 w-3.5 shrink-0 ${
              accent === 'teal' ? 'text-[#2dd4bf]' : 'text-[#9ca3af]'
            }`}
          />
          <span>{label}</span>
        </span>

        <div className="flex items-center gap-1.5">
          {filename && (
            <span className="max-w-[140px] truncate rounded border border-white/[0.08] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
              {filename}
            </span>
          )}
          <input
            ref={fileRef}
            type="file"
            accept=".json,.yaml,.yml,.lock,application/json,text/yaml"
            className="sr-only"
            aria-label={`Upload ${label}`}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                void handleFile(file);
                e.target.value = '';
              }
            }}
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-[#181c26] px-2 py-1 text-[11px] font-medium text-[#f4f5f7] transition hover:border-white/[0.2] hover:bg-[#1e2330]"
          >
            <Upload className="h-3 w-3 text-[#2dd4bf]" />
            <span>Choose File</span>
          </button>
        </div>
      </div>

      <textarea
        value={content}
        onChange={(e) => onChange(e.target.value)}
        placeholder="Drop a lockfile here or paste package-lock.json / pnpm-lock.yaml / Cargo.lock..."
        rows={4}
        spellCheck={false}
        aria-label={`${label} content`}
        className="w-full resize-y rounded border border-white/[0.08] bg-[#08090c] p-2 font-mono text-[11px] text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
      />
    </div>
  );
}

function DiffKpiCell({
  label,
  value,
  detail,
  tone,
}: {
  label: string;
  value: string;
  detail: string;
  tone: 'default' | 'emerald' | 'amber' | 'rose';
}) {
  const valueColor =
    tone === 'emerald'
      ? 'text-[#34d399]'
      : tone === 'amber'
        ? 'text-[#fde047]'
        : tone === 'rose'
          ? 'text-[#fda4af]'
          : 'text-[#f4f5f7]';

  return (
    <div className="min-w-0 px-3.5 py-2.5">
      <div className="truncate text-[11px] font-medium text-[#9ca3af]">
        {label}
      </div>
      <div
        className={`mt-0.5 truncate font-mono text-base font-semibold tabular ${valueColor}`}
      >
        {value}
      </div>
      <div className="truncate font-mono text-[10px] text-[#6b7280] tabular">
        {detail}
      </div>
    </div>
  );
}

function SemverBumpBadge({ bump }: { bump: SemverBumpKind }) {
  if (bump === 'major') {
    return (
      <span className="inline-flex items-center rounded border border-[#f43f5e]/30 bg-[#f43f5e]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#fda4af]">
        MAJOR
      </span>
    );
  }
  if (bump === 'minor') {
    return (
      <span className="inline-flex items-center rounded border border-[#eab308]/30 bg-[#eab308]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#fde047]">
        MINOR
      </span>
    );
  }
  if (bump === 'patch') {
    return (
      <span className="inline-flex items-center rounded border border-[#34d399]/30 bg-[#34d399]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#6ee7b7]">
        PATCH
      </span>
    );
  }
  if (bump === 'prerelease') {
    return (
      <span className="inline-flex items-center rounded border border-[#38bdf8]/30 bg-[#38bdf8]/12 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#7dd3fc]">
        PRE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-white/[0.1] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#9ca3af]">
      OTHER
    </span>
  );
}

function DirectionBadge({ direction }: { direction: VersionChangeDirection }) {
  if (direction === 'upgraded') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-[#34d399]/25 bg-[#34d399]/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-[#6ee7b7]">
        <ArrowUpRight className="h-3 w-3" />
        Upgraded
      </span>
    );
  }
  if (direction === 'downgraded') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-[#f43f5e]/25 bg-[#f43f5e]/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-[#fda4af]">
        <ArrowDownRight className="h-3 w-3" />
        Downgraded
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-[#9ca3af]">
      <RefreshCw className="h-3 w-3" />
      Changed
    </span>
  );
}

function DiffChangedSection({
  items,
  title,
}: {
  items: Array<{ item: PackageVersionChange; bump: SemverBumpKind }>;
  title: string;
}) {
  return (
    <section className="min-w-0 max-w-full overflow-hidden rounded-lg border border-white/[0.08] bg-[#12151c]">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0d0f14]/60 px-4 py-2">
        <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#9ca3af] tabular">
          {title} ({items.length})
        </h3>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-[#6b7280]">
          No version changes match the active filter.
        </p>
      ) : (
        <div className="w-full overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] bg-[#0d0f14] text-[10px] uppercase tracking-wider text-[#6b7280]">
                <th className="px-4 py-2 font-medium">Package</th>
                <th className="px-3 py-2 font-medium">Version Delta</th>
                <th className="px-3 py-2 font-medium">SemVer</th>
                <th className="px-3 py-2 font-medium">Direction</th>
                <th className="px-3 py-2 font-medium">Depth</th>
                <th className="px-4 py-2 font-medium">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {items.map(({ item, bump }) => (
                <tr
                  key={`${item.fromPurl}->${item.toPurl}`}
                  className="transition-colors hover:bg-white/[0.03]"
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-[#f4f5f7]">
                        {item.name}
                      </span>
                      <span className="rounded border border-white/[0.08] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                        {item.ecosystem}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular">
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="text-[#9ca3af]">{item.fromVersion}</span>
                      <ArrowRight className="h-3 w-3 text-[#6b7280]" />
                      <span className="font-medium text-[#f4f5f7]">
                        {item.toVersion}
                      </span>
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <SemverBumpBadge bump={bump} />
                  </td>
                  <td className="px-3 py-2.5">
                    <DirectionBadge direction={item.direction} />
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular">
                    <span className="text-[#9ca3af]">
                      D{item.fromDepth} → D{item.toDepth}
                    </span>{' '}
                    <span
                      className={`ml-1 rounded px-1 py-0.5 text-[10px] ${
                        item.depthDelta > 0
                          ? 'bg-[#eab308]/12 text-[#fde047]'
                          : item.depthDelta < 0
                            ? 'bg-[#34d399]/10 text-[#6ee7b7]'
                            : 'bg-white/[0.04] text-[#6b7280]'
                      }`}
                    >
                      {formatSignedDelta(item.depthDelta)}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          item.isDirect
                            ? 'border-[#2dd4bf]/25 bg-[#2dd4bf]/10 text-[#2dd4bf]'
                            : 'border-white/[0.08] bg-white/[0.03] text-[#9ca3af]'
                        }`}
                      >
                        {item.isDirect ? 'direct' : 'transitive'}
                      </span>
                      {item.isDev && (
                        <span className="rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 text-[#9ca3af]">
                          dev
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function DiffNodeListSection({
  title,
  kind,
  items,
}: {
  title: string;
  kind: 'added' | 'removed';
  items: PackageNode[];
}) {
  return (
    <section className="min-w-0 max-w-full overflow-hidden rounded-lg border border-white/[0.08] bg-[#12151c]">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0d0f14]/60 px-4 py-2">
        <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#9ca3af] tabular">
          {kind === 'added' ? (
            <PlusCircle className="h-3.5 w-3.5 text-[#34d399]" />
          ) : (
            <MinusCircle className="h-3.5 w-3.5 text-[#f43f5e]" />
          )}
          <span>
            {title} ({items.length})
          </span>
        </h3>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-[#6b7280]">
          No {kind} packages match the active filter.
        </p>
      ) : (
        <div className="w-full overflow-x-auto">
          <table className="w-full min-w-[560px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] bg-[#0d0f14] text-[10px] uppercase tracking-wider text-[#6b7280]">
                <th className="px-4 py-2 font-medium">Package</th>
                <th className="px-3 py-2 font-medium">Version</th>
                <th className="px-3 py-2 font-medium">Depth</th>
                <th className="px-3 py-2 font-medium">Integrity / License</th>
                <th className="px-4 py-2 font-medium">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {items.map((node) => (
                <tr
                  key={node.id}
                  className="transition-colors hover:bg-white/[0.03]"
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-[#f4f5f7]">
                        {node.name}
                      </span>
                      <span className="rounded border border-white/[0.08] bg-[#0d0f14] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                        {node.ecosystem}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular">
                    <span
                      className={`rounded border px-1.5 py-0.5 ${
                        kind === 'added'
                          ? 'border-[#34d399]/25 bg-[#34d399]/10 text-[#6ee7b7]'
                          : 'border-[#f43f5e]/25 bg-[#f43f5e]/10 text-[#fda4af]'
                      }`}
                    >
                      {kind === 'added' ? '+' : '-'}
                      {node.version}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-[#9ca3af] tabular">
                    {node.depth >= 1 ? `D${node.depth}` : 'unreachable'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[10px]">
                    <div className="flex flex-wrap gap-1">
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          node.integritySha512
                            ? 'border-[#34d399]/25 bg-[#34d399]/10 text-[#6ee7b7]'
                            : 'border-[#eab308]/25 bg-[#eab308]/10 text-[#fde047]'
                        }`}
                      >
                        {node.integritySha512 ? 'SHA-512' : 'No SHA-512'}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          node.license
                            ? 'border-[#2dd4bf]/25 bg-[#2dd4bf]/10 text-[#2dd4bf]'
                            : 'border-white/[0.08] bg-white/[0.03] text-[#6b7280]'
                        }`}
                      >
                        {node.license ?? 'No license'}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          node.isDirect
                            ? 'border-[#2dd4bf]/25 bg-[#2dd4bf]/10 text-[#2dd4bf]'
                            : 'border-white/[0.08] bg-white/[0.03] text-[#9ca3af]'
                        }`}
                      >
                        {node.isDirect ? 'direct' : 'transitive'}
                      </span>
                      {node.isDev && (
                        <span className="rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 text-[#9ca3af]">
                          dev
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
