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
import { useT } from '../i18n';
import { Badge } from './Badge';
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
  const { t } = useT();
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
        err instanceof Error ? err.message : t.diff.parseErrorFallback;
      return { diffResult: null, diffError: msg };
    }
  }, [
    baseContent,
    baseFilename,
    headContent,
    headFilename,
    t.diff.parseErrorFallback,
  ]);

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
    if (!headContent.trim()) setInputsExpanded(true);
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
      if (sectionFilter === 'breaking-major' && bump !== 'major') return false;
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
      {/* Header & Inputs */}
      <section className="overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#13161d]">
        <div className="flex flex-col gap-3 bg-[#0e1015] px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 space-y-0.5">
            <h1 className="flex items-center gap-2 font-display text-base font-semibold tracking-tight text-[#f3f4f6]">
              <GitCompareArrows className="h-4 w-4 shrink-0 text-[#9ca3af]" />
              <span>{t.diff.title}</span>
            </h1>
            <p className="text-xs text-[#9ca3af]">{t.diff.subtitle}</p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={handleLoadDemoPrDiff}
              className="inline-flex h-8 items-center gap-1.5 rounded-[6px] bg-[#f3f4f6] px-3 text-xs font-semibold text-[#090a0d] transition hover:bg-white"
            >
              <span>{t.diff.loadExample}</span>
            </button>

            <button
              type="button"
              disabled={!hasActiveLockfile}
              onClick={handleUseActiveAsBase}
              title={
                hasActiveLockfile
                  ? t.diff.useActiveTitleReady(
                      activeFilename || activeGraph?.rootName || 'lockfile',
                    )
                  : t.diff.useActiveTitleDisabled
              }
              className="inline-flex h-8 items-center gap-1.5 rounded-[6px] border border-white/[0.1] bg-[#13161d] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:bg-[#191d26] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FileCode2 className="h-3.5 w-3.5 text-[#9ca3af]" />
              <span>{t.diff.useActive}</span>
            </button>

            <button
              type="button"
              disabled={!baseContent && !headContent}
              onClick={handleSwapSides}
              title={t.diff.swapTitle}
              aria-label={t.diff.swapTitle}
              className="inline-flex h-8 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ArrowLeftRight className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{t.diff.swap}</span>
            </button>

            {(baseContent || headContent) && (
              <button
                type="button"
                onClick={handleClearAll}
                title={t.diff.clearTitle}
                aria-label={t.diff.clearTitle}
                className="inline-flex h-8 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f18f9f]"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">{t.common.clear}</span>
              </button>
            )}
          </div>
        </div>

        {/* Collapsed Summary Strip */}
        {diffResult && !inputsExpanded && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] bg-[#090a0d] px-4 py-2 text-xs">
            <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
              <span className="text-[#717887]">{t.diff.baseTag}</span>
              <span className="truncate font-mono text-[11px] font-medium text-[#f3f4f6]">
                {diffResult.baseName}
              </span>
              {baseFilename && (
                <Badge tone="neutral" mono>
                  {baseFilename}
                </Badge>
              )}
              <ArrowRight className="h-3 w-3 shrink-0 text-[#717887]" />
              <span className="text-[#717887]">{t.diff.headTag}</span>
              <span className="truncate font-mono text-[11px] font-medium text-[#62d4c5]">
                {diffResult.headName}
              </span>
              {headFilename && (
                <Badge tone="neutral" mono>
                  {headFilename}
                </Badge>
              )}
            </div>

            <button
              type="button"
              onClick={() => setInputsExpanded(true)}
              className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f3f4f6]"
            >
              <span>{t.diff.editInputs}</span>
              <ChevronDown className="h-3 w-3" />
            </button>
          </div>
        )}

        {/* Dual Inputs */}
        {inputsExpanded && (
          <div className="border-t border-white/[0.08] bg-[#090a0d] p-4">
            {diffResult && (
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs text-[#9ca3af]">
                  {t.diff.inputsHint}
                </span>
                <button
                  type="button"
                  onClick={() => setInputsExpanded(false)}
                  className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2.5 text-xs font-medium text-[#9ca3af] transition hover:border-white/[0.15] hover:text-[#f3f4f6]"
                >
                  <span>{t.diff.collapse}</span>
                  <ChevronUp className="h-3 w-3" />
                </button>
              </div>
            )}

            <div className="grid gap-3 lg:grid-cols-2">
              <LockfileSideInput
                label={t.diff.baseLabel}
                chooseFileLabel={t.diff.chooseFile}
                uploadAria={t.diff.uploadAria(t.diff.baseLabel)}
                placeholder={t.diff.textareaPlaceholder}
                textareaAria={t.diff.textareaAria(t.diff.baseLabel)}
                content={baseContent}
                filename={baseFilename}
                onChange={(nextContent, nextFilename) => {
                  setBaseContent(nextContent);
                  if (nextFilename !== undefined) setBaseFilename(nextFilename);
                }}
              />
              <LockfileSideInput
                label={t.diff.headLabel}
                chooseFileLabel={t.diff.chooseFile}
                uploadAria={t.diff.uploadAria(t.diff.headLabel)}
                placeholder={t.diff.textareaPlaceholder}
                textareaAria={t.diff.textareaAria(t.diff.headLabel)}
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
          title={t.diff.parseErrorTitle}
          message={diffError}
          tone="error"
        />
      )}

      {diffResult && (
        <>
          {/* KPI Strip */}
          <section
            aria-label={t.diff.summaryAria}
            className="overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#13161d]"
          >
            <div className="grid grid-cols-2 divide-y divide-white/[0.08] sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0">
              <DiffKpiCell
                label={t.diff.kpiChanged}
                value={`${diffResult.summary.changedCount}`}
                detail={`${diffResult.summary.upgradedCount}↑ · ${diffResult.summary.downgradedCount}↓`}
                tone="default"
              />
              <DiffKpiCell
                label={t.diff.kpiAddedRemoved}
                value={`+${diffResult.summary.addedCount} / -${diffResult.summary.removedCount}`}
                detail={`${diffResult.summary.baseTotal} → ${diffResult.summary.headTotal}`}
                tone="default"
              />
              <DiffKpiCell
                label={t.diff.kpiDepthDelta}
                value={formatSignedDelta(diffResult.summary.maxDepthDelta)}
                detail={`D${diffResult.summary.maxDepthBase} → D${diffResult.summary.maxDepthHead}`}
                tone={
                  diffResult.summary.maxDepthDelta > 0
                    ? 'warning'
                    : diffResult.summary.maxDepthDelta < 0
                      ? 'accent'
                      : 'default'
                }
              />
              <DiffKpiCell
                label={t.diff.kpiShaDelta}
                value={formatSignedDelta(
                  diffResult.summary.sha512CoverageDeltaPercent,
                  '%',
                )}
                detail={`${diffResult.summary.sha512CoverageBasePercent}% → ${diffResult.summary.sha512CoverageHeadPercent}%`}
                tone={
                  diffResult.summary.sha512CoverageDeltaPercent > 0
                    ? 'accent'
                    : diffResult.summary.sha512CoverageDeltaPercent < 0
                      ? 'danger'
                      : 'default'
                }
              />
              <DiffKpiCell
                label={t.diff.kpiLicenseDelta}
                value={formatSignedDelta(
                  diffResult.summary.licenseCoverageDeltaPercent,
                  '%',
                )}
                detail={`${diffResult.summary.licenseCoverageBasePercent}% → ${diffResult.summary.licenseCoverageHeadPercent}%`}
                tone={
                  diffResult.summary.licenseCoverageDeltaPercent > 0
                    ? 'accent'
                    : diffResult.summary.licenseCoverageDeltaPercent < 0
                      ? 'danger'
                      : 'default'
                }
              />
              <DiffKpiCell
                label={t.diff.kpiDuplicates}
                value={formatSignedDelta(duplicatesDelta)}
                detail={t.diff.kpiDuplicatesDetail(
                  diffResult.summary.newDuplicatePackages.length,
                  diffResult.summary.resolvedDuplicatePackages.length,
                )}
                tone={
                  diffResult.summary.newDuplicatePackages.length > 0
                    ? 'warning'
                    : diffResult.summary.resolvedDuplicatePackages.length > 0
                      ? 'accent'
                      : 'default'
                }
              />
            </div>

            {(diffResult.summary.newDuplicatePackages.length > 0 ||
              diffResult.summary.resolvedDuplicatePackages.length > 0) && (
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-white/[0.08] bg-[#0e1015] px-4 py-2.5 text-xs">
                {diffResult.summary.newDuplicatePackages.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 font-medium text-[#e8be6b]">
                      <Layers className="h-3 w-3" />
                      {t.diff.newDuplicates}:
                    </span>
                    {diffResult.summary.newDuplicatePackages.map((name) => (
                      <Badge key={name} tone="warning" mono>
                        {name}
                      </Badge>
                    ))}
                  </div>
                )}

                {diffResult.summary.resolvedDuplicatePackages.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 font-medium text-[#62d4c5]">
                      <CheckCircle2 className="h-3 w-3" />
                      {t.diff.resolvedDuplicates}:
                    </span>
                    {diffResult.summary.resolvedDuplicatePackages.map((name) => (
                      <Badge key={name} tone="accent" mono>
                        {name}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Filter Toolbar */}
          <section className="flex flex-col gap-2.5 rounded-[8px] border border-white/[0.08] bg-[#0e1015] p-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-1">
              {(
                [
                  {
                    id: 'all',
                    label: t.diff.tabAll,
                    count:
                      diffResult.summary.changedCount +
                      diffResult.summary.addedCount +
                      diffResult.summary.removedCount,
                  },
                  {
                    id: 'changed',
                    label: t.diff.tabChanged,
                    count: diffResult.summary.changedCount,
                  },
                  {
                    id: 'added',
                    label: t.diff.tabAdded,
                    count: diffResult.summary.addedCount,
                  },
                  {
                    id: 'removed',
                    label: t.diff.tabRemoved,
                    count: diffResult.summary.removedCount,
                  },
                  {
                    id: 'breaking-major',
                    label: t.diff.tabMajor,
                    count: breakingMajorCount,
                  },
                ] as const
              ).map((tab) => {
                const isActive = sectionFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={isActive}
                    onClick={() => setSectionFilter(tab.id)}
                    className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition tabular ${
                      isActive
                        ? 'border-white/[0.16] bg-[#191d26] text-[#f3f4f6]'
                        : 'border-transparent text-[#9ca3af] hover:bg-white/[0.04] hover:text-[#f3f4f6]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    <span className="font-mono text-[10px] text-[#717887]">
                      {tab.count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {showChanged && (
                <select
                  aria-label={t.diff.directionAria}
                  data-focus-ring="inset"
                  value={directionFilter}
                  onChange={(e) =>
                    setDirectionFilter(e.target.value as ChangeDirectionFilter)
                  }
                  className="h-7 rounded-[6px] border border-white/[0.08] bg-[#13161d] px-2 text-xs text-[#f3f4f6] focus:border-[#26b5a4]"
                >
                  <option value="all">{t.diff.dirAll}</option>
                  <option value="upgraded">{t.diff.dirUpgraded}</option>
                  <option value="downgraded">{t.diff.dirDowngraded}</option>
                  <option value="changed">{t.diff.dirChanged}</option>
                </select>
              )}

              <div className="relative min-w-0 flex-1 sm:w-52 sm:flex-initial">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#717887]" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t.diff.searchPlaceholder}
                  aria-label={t.diff.searchAria}
                  data-focus-ring="inset"
                  className="h-7 w-full rounded-[6px] border border-white/[0.08] bg-[#090a0d] pl-8 pr-3 text-xs text-[#f3f4f6] placeholder:text-[#717887] focus:border-[#26b5a4]"
                />
              </div>
            </div>
          </section>

          {showChanged && (
            <DiffChangedSection
              items={filteredChanged}
              title={
                sectionFilter === 'breaking-major'
                  ? t.diff.sectionMajor
                  : t.diff.sectionChanged
              }
            />
          )}

          {showAdded && (
            <DiffNodeListSection
              title={t.diff.sectionAdded}
              kind="added"
              items={filteredAdded}
            />
          )}

          {showRemoved && (
            <DiffNodeListSection
              title={t.diff.sectionRemoved}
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
  chooseFileLabel: string;
  uploadAria: string;
  placeholder: string;
  textareaAria: string;
  content: string;
  filename: string;
  onChange: (content: string, filename?: string) => void;
}

function LockfileSideInput({
  label,
  chooseFileLabel,
  uploadAria,
  placeholder,
  textareaAria,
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
        if (file) void handleFile(file);
      }}
      className={`flex min-w-0 flex-col gap-2 rounded-[8px] border p-3 transition ${
        dragging
          ? 'border-[#26b5a4] bg-[#131d1d]'
          : 'border-white/[0.08] bg-[#13161d]'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-xs font-medium text-[#f3f4f6]">
          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#9ca3af]" />
          <span>{label}</span>
        </span>

        <div className="flex items-center gap-1.5">
          {filename && (
            <Badge tone="neutral" mono className="max-w-[140px] truncate">
              {filename}
            </Badge>
          )}
          <input
            ref={fileRef}
            type="file"
            accept=".json,.yaml,.yml,.lock,application/json,text/yaml"
            className="sr-only"
            aria-label={uploadAria}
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
            className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-white/[0.1] bg-[#191d26] px-2.5 text-xs font-medium text-[#d1d5db] transition hover:border-white/[0.18] hover:text-[#f3f4f6]"
          >
            <Upload className="h-3 w-3 text-[#9ca3af]" />
            <span>{chooseFileLabel}</span>
          </button>
        </div>
      </div>

      <textarea
        value={content}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        rows={4}
        spellCheck={false}
        aria-label={textareaAria}
        data-focus-ring="inset"
        className="w-full resize-y rounded-[6px] border border-white/[0.08] bg-[#090a0d] p-2.5 font-mono text-[11px] text-[#f3f4f6] placeholder:font-sans placeholder:text-[#717887] focus:border-[#26b5a4]"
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
  tone: 'default' | 'accent' | 'warning' | 'danger';
}) {
  const valueColor =
    tone === 'accent'
      ? 'text-[#62d4c5]'
      : tone === 'warning'
        ? 'text-[#e8be6b]'
        : tone === 'danger'
          ? 'text-[#f18f9f]'
          : 'text-[#f3f4f6]';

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
      <div className="truncate text-[11px] text-[#717887] tabular">{detail}</div>
    </div>
  );
}

function SemverBumpBadge({ bump }: { bump: SemverBumpKind }) {
  const { t } = useT();
  return (
    <Badge tone={bump === 'major' ? 'warning' : 'neutral'}>
      {t.diff.bump[bump]}
    </Badge>
  );
}

function DirectionBadge({ direction }: { direction: VersionChangeDirection }) {
  const { t } = useT();
  if (direction === 'upgraded') {
    return (
      <Badge tone="accent">
        <ArrowUpRight className="h-3 w-3" />
        {t.diff.direction.upgraded}
      </Badge>
    );
  }
  if (direction === 'downgraded') {
    return (
      <Badge tone="warning">
        <ArrowDownRight className="h-3 w-3" />
        {t.diff.direction.downgraded}
      </Badge>
    );
  }
  return (
    <Badge tone="neutral">
      <RefreshCw className="h-3 w-3" />
      {t.diff.direction.changed}
    </Badge>
  );
}

function DiffChangedSection({
  items,
  title,
}: {
  items: Array<{ item: PackageVersionChange; bump: SemverBumpKind }>;
  title: string;
}) {
  const { t } = useT();
  return (
    <section className="min-w-0 max-w-full overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#13161d]">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0e1015] px-4 py-2.5">
        <h2 className="font-display text-xs font-semibold text-[#f3f4f6] tabular">
          {title} ({items.length})
        </h2>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-[#717887]">
          {t.diff.emptyChanged}
        </p>
      ) : (
        <div className="w-full overflow-x-auto bg-[#090a0d]">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] bg-[#0e1015] text-[11px] font-medium text-[#9ca3af]">
                <th className="px-4 py-2 font-medium">{t.diff.colPackage}</th>
                <th className="px-3 py-2 font-medium">
                  {t.diff.colVersionDelta}
                </th>
                <th className="px-3 py-2 font-medium">{t.diff.colSemver}</th>
                <th className="px-3 py-2 font-medium">{t.diff.colDirection}</th>
                <th className="px-3 py-2 font-medium">{t.diff.colDepth}</th>
                <th className="px-4 py-2 font-medium">{t.diff.colScope}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {items.map(({ item, bump }) => (
                <tr
                  key={`${item.fromPurl}->${item.toPurl}`}
                  className="transition-colors hover:bg-[#13161d]"
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-[#f3f4f6]">
                        {item.name}
                      </span>
                      <Badge tone="neutral">{item.ecosystem}</Badge>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular">
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="text-[#9ca3af]">{item.fromVersion}</span>
                      <ArrowRight className="h-3 w-3 text-[#717887]" />
                      <span className="font-medium text-[#f3f4f6]">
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
                    <span className="inline-flex items-center gap-1.5">
                      <span className="text-[#9ca3af]">
                        D{item.fromDepth} → D{item.toDepth}
                      </span>
                      <Badge
                        tone={
                          item.depthDelta > 0
                            ? 'warning'
                            : item.depthDelta < 0
                              ? 'accent'
                              : 'neutral'
                        }
                        mono
                      >
                        {formatSignedDelta(item.depthDelta)}
                      </Badge>
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      <Badge tone={item.isDirect ? 'accent' : 'neutral'}>
                        {item.isDirect ? t.common.direct : t.common.transitive}
                      </Badge>
                      {item.isDev && <Badge tone="neutral">{t.common.dev}</Badge>}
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
  const { t } = useT();
  return (
    <section className="min-w-0 max-w-full overflow-hidden rounded-[8px] border border-white/[0.08] bg-[#13161d]">
      <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0e1015] px-4 py-2.5">
        <h2 className="flex items-center gap-1.5 font-display text-xs font-semibold text-[#f3f4f6] tabular">
          {kind === 'added' ? (
            <PlusCircle className="h-3.5 w-3.5 text-[#26b5a4]" />
          ) : (
            <MinusCircle className="h-3.5 w-3.5 text-[#dc4c64]" />
          )}
          <span>
            {title} ({items.length})
          </span>
        </h2>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-[#717887]">
          {kind === 'added' ? t.diff.emptyAdded : t.diff.emptyRemoved}
        </p>
      ) : (
        <div className="w-full overflow-x-auto bg-[#090a0d]">
          <table className="w-full min-w-[560px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] bg-[#0e1015] text-[11px] font-medium text-[#9ca3af]">
                <th className="px-4 py-2 font-medium">{t.diff.colPackage}</th>
                <th className="px-3 py-2 font-medium">{t.diff.colVersion}</th>
                <th className="px-3 py-2 font-medium">{t.diff.colDepth}</th>
                <th className="px-3 py-2 font-medium">
                  {t.diff.colIntegrityLicense}
                </th>
                <th className="px-4 py-2 font-medium">{t.diff.colScope}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {items.map((node) => (
                <tr
                  key={node.id}
                  className="transition-colors hover:bg-[#13161d]"
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-[#f3f4f6]">
                        {node.name}
                      </span>
                      <Badge tone="neutral">{node.ecosystem}</Badge>
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <Badge tone={kind === 'added' ? 'accent' : 'danger'} mono>
                      {kind === 'added' ? '+' : '-'}
                      {node.version}
                    </Badge>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-[#9ca3af] tabular">
                    {node.depth >= 1 ? `D${node.depth}` : t.common.unreachable}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      <Badge
                        tone={node.integritySha512 ? 'neutral' : 'warning'}
                        mono={Boolean(node.integritySha512)}
                      >
                        {node.integritySha512 ? 'SHA-512' : t.diff.noSha512}
                      </Badge>
                      <Badge tone="neutral" mono={Boolean(node.license)}>
                        {node.license ?? t.diff.noLicense}
                      </Badge>
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      <Badge tone={node.isDirect ? 'accent' : 'neutral'}>
                        {node.isDirect ? t.common.direct : t.common.transitive}
                      </Badge>
                      {node.isDev && <Badge tone="neutral">{t.common.dev}</Badge>}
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
