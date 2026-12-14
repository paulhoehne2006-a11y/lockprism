import { useMemo, useRef, useState } from 'react';
import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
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
  LockfileDiffResult,
  PackageNode,
  PackageVersionChange,
  VersionChangeDirection,
} from '../core/types';
import {
  DEMO_NPM_VULNERABLE_FILENAME,
  DEMO_NPM_VULNERABLE_LOCKFILE,
} from '../fixtures/demoNpmVulnerable';
import { ErrorBanner } from './ErrorBanner';

type DiffSectionFilter = 'all' | 'changed' | 'added' | 'removed';
type ChangeDirectionFilter = 'all' | VersionChangeDirection;

const PLACEHOLDER_SHA512_A =
  'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==';
const PLACEHOLDER_SHA512_B =
  'sha512-5K7R8K9P2Qm3T6W1X4Y7Z0A3B6C9D2E5F8G1H4J7K0L3M6N9P2Q5R8S1T4U7V0W3X6Y9Z2A5B8C1D4E7F0G1H==';

function buildDemoPrHeadLockfile(): string {
  const doc = JSON.parse(DEMO_NPM_VULNERABLE_LOCKFILE) as {
    name: string;
    version: string;
    lockfileVersion: number;
    requires: boolean;
    packages: Record<string, Record<string, unknown>>;
  };

  const rootPkg = doc.packages[''];
  if (rootPkg && typeof rootPkg === 'object') {
    rootPkg['version'] = '1.5.0-pr.42';
    const deps = (rootPkg['dependencies'] ?? {}) as Record<string, string>;
    deps['compression'] = '^1.7.5';
    rootPkg['dependencies'] = deps;
  }
  doc.version = '1.5.0-pr.42';

  // Upgrade lodash 4.17.15 -> 4.17.21 (security fix)
  doc.packages['node_modules/lodash'] = {
    version: '4.17.21',
    resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
  };

  // Upgrade fast-uri 3.1.8 -> 3.1.9
  doc.packages['node_modules/fast-uri'] = {
    version: '3.1.9',
    resolved: 'https://registry.npmjs.org/fast-uri/-/fast-uri-3.1.9.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'BSD-3-Clause',
  };

  // Upgrade negotiator 0.6.3 -> 0.6.4 AND supply missing SHA-512 + SPDX license
  doc.packages['node_modules/negotiator'] = {
    version: '0.6.4',
    resolved: 'https://registry.npmjs.org/negotiator/-/negotiator-0.6.4.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
  };
  if (doc.packages['node_modules/accepts']) {
    doc.packages['node_modules/accepts']['dependencies'] = {
      negotiator: '0.6.4',
    };
  }

  // Upgrade make-dir 3.1.0 -> 4.0.0 and resolve nested semver@6.3.1 duplicate
  doc.packages['node_modules/make-dir'] = {
    version: '4.0.0',
    resolved: 'https://registry.npmjs.org/make-dir/-/make-dir-4.0.0.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
    dependencies: {
      semver: '^7.6.3',
    },
  };
  delete doc.packages['node_modules/make-dir/node_modules/semver'];

  // Downgrade dev dependency tinybench 2.9.0 -> 2.8.0
  doc.packages['node_modules/tinybench'] = {
    version: '2.8.0',
    resolved: 'https://registry.npmjs.org/tinybench/-/tinybench-2.8.0.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    dev: true,
    license: 'MIT',
  };
  if (doc.packages['node_modules/vitest']) {
    doc.packages['node_modules/vitest']['dependencies'] = {
      tinybench: '^2.8.0',
    };
  }

  // Add express -> nested ms@2.1.2 (introduces ms duplicate alongside debug -> ms@2.1.3)
  if (doc.packages['node_modules/express']) {
    doc.packages['node_modules/express']['dependencies'] = {
      accepts: '~1.3.8',
      ms: '2.1.2',
      semver: '^7.6.3',
    };
  }
  doc.packages['node_modules/express/node_modules/ms'] = {
    version: '2.1.2',
    resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.2.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };

  // Add new direct dep compression@1.7.5 -> debug@4.3.7 -> supports-color@9.4.0 -> has-flag@4.0.0 (depth 4)
  doc.packages['node_modules/compression'] = {
    version: '1.7.5',
    resolved: 'https://registry.npmjs.org/compression/-/compression-1.7.5.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      bytes: '3.1.2',
      debug: '^4.3.7',
    },
  };
  doc.packages['node_modules/bytes'] = {
    version: '3.1.2',
    resolved: 'https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };
  doc.packages['node_modules/debug'] = {
    version: '4.3.7',
    resolved: 'https://registry.npmjs.org/debug/-/debug-4.3.7.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      ms: '2.1.3',
      'supports-color': '^9.4.0',
    },
  };
  doc.packages['node_modules/ms'] = {
    version: '2.1.3',
    resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };
  doc.packages['node_modules/supports-color'] = {
    version: '9.4.0',
    resolved: 'https://registry.npmjs.org/supports-color/-/supports-color-9.4.0.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      'has-flag': '^4.0.0',
    },
  };
  doc.packages['node_modules/has-flag'] = {
    version: '4.0.0',
    resolved: 'https://registry.npmjs.org/has-flag/-/has-flag-4.0.0.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };

  return JSON.stringify(doc, null, 2);
}

function formatSignedDelta(delta: number, suffix = ''): string {
  if (delta > 0) return `+${delta}${suffix}`;
  return `${delta}${suffix}`;
}

export function DiffView() {
  const [baseContent, setBaseContent] = useState('');
  const [baseFilename, setBaseFilename] = useState('');
  const [headContent, setHeadContent] = useState('');
  const [headFilename, setHeadFilename] = useState('');

  const [sectionFilter, setSectionFilter] = useState<DiffSectionFilter>('all');
  const [directionFilter, setDirectionFilter] =
    useState<ChangeDirectionFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');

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

  const handleLoadDemoPrDiff = () => {
    setBaseContent(DEMO_NPM_VULNERABLE_LOCKFILE);
    setBaseFilename(DEMO_NPM_VULNERABLE_FILENAME);
    setHeadContent(buildDemoPrHeadLockfile());
    setHeadFilename(DEMO_NPM_VULNERABLE_FILENAME);
    setSectionFilter('all');
    setDirectionFilter('all');
    setSearchQuery('');
  };

  const handleClearAll = () => {
    setBaseContent('');
    setBaseFilename('');
    setHeadContent('');
    setHeadFilename('');
    setSearchQuery('');
  };

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredChanged = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.changed.filter((item) => {
      if (directionFilter !== 'all' && item.direction !== directionFilter) {
        return false;
      }
      if (normalizedQuery) {
        const hay = `${item.name} ${item.fromVersion} ${item.toVersion} ${item.ecosystem}`.toLowerCase();
        if (!hay.includes(normalizedQuery)) return false;
      }
      return true;
    });
  }, [diffResult, directionFilter, normalizedQuery]);

  const filteredAdded = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.added.filter((node) => {
      if (!normalizedQuery) return true;
      const hay = `${node.name} ${node.version} ${node.ecosystem} ${node.license ?? ''}`.toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [diffResult, normalizedQuery]);

  const filteredRemoved = useMemo(() => {
    if (!diffResult) return [];
    return diffResult.removed.filter((node) => {
      if (!normalizedQuery) return true;
      const hay = `${node.name} ${node.version} ${node.ecosystem} ${node.license ?? ''}`.toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [diffResult, normalizedQuery]);

  const showChanged = sectionFilter === 'all' || sectionFilter === 'changed';
  const showAdded = sectionFilter === 'all' || sectionFilter === 'added';
  const showRemoved = sectionFilter === 'all' || sectionFilter === 'removed';

  return (
    <div className="min-w-0 space-y-4">
      {/* Header & Preset Action Bar */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 space-y-1">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <GitCompareArrows className="h-4 w-4 shrink-0 text-cyan-400" />
              <span>Compare Lockfiles (PR / Release Diff)</span>
            </h2>
            <p className="text-xs text-slate-400">
              Compare any two npm, pnpm v9, or Cargo.lock snapshots locally in
              your browser to audit version upgrades, depth changes, duplicate
              introductions, and BSI SHA-512 / SPDX license coverage deltas.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleLoadDemoPrDiff}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-100 transition hover:bg-cyan-500/25"
            >
              <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
              <span>Demo PR Diff</span>
            </button>
            {(baseContent || headContent) && (
              <button
                type="button"
                onClick={handleClearAll}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-slate-100"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear</span>
              </button>
            )}
          </div>
        </div>

        {/* Dual Lockfile Input Dropzones + Paste Editors */}
        <div className="mt-4 grid gap-3 lg:grid-cols-2">
          <LockfileSideInput
            label="Base Lockfile (Before / main)"
            accent="slate"
            content={baseContent}
            filename={baseFilename}
            onChange={(nextContent, nextFilename) => {
              setBaseContent(nextContent);
              if (nextFilename !== undefined) setBaseFilename(nextFilename);
            }}
          />
          <LockfileSideInput
            label="Head Lockfile (After / PR)"
            accent="cyan"
            content={headContent}
            filename={headFilename}
            onChange={(nextContent, nextFilename) => {
              setHeadContent(nextContent);
              if (nextFilename !== undefined) setHeadFilename(nextFilename);
            }}
          />
        </div>
      </section>

      {diffError && (
        <ErrorBanner
          title="Lockfile Diff Parse Error"
          message={diffError}
          variant="error"
        />
      )}

      {diffResult && (
        <>
          {/* Summary KPI Cards */}
          <section
            aria-label="Lockfile Diff Summary"
            className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5"
          >
            <DiffKpiCard
              title="Packages Changed"
              primary={`${diffResult.summary.changedCount}`}
              detail={`${diffResult.summary.upgradedCount} upgraded · ${diffResult.summary.downgradedCount} downgraded`}
              badge={`${diffResult.summary.baseTotal} → ${diffResult.summary.headTotal} total`}
              tone="cyan"
            />
            <DiffKpiCard
              title="Added / Removed"
              primary={`+${diffResult.summary.addedCount} / -${diffResult.summary.removedCount}`}
              detail={`${diffResult.summary.addedCount} new · ${diffResult.summary.removedCount} removed`}
              tone={
                diffResult.summary.addedCount > 0 ||
                diffResult.summary.removedCount > 0
                  ? 'amber'
                  : 'neutral'
              }
            />
            <DiffKpiCard
              title="Max Depth Delta"
              primary={formatSignedDelta(diffResult.summary.maxDepthDelta)}
              detail={`Base ${diffResult.summary.maxDepthBase} → Head ${diffResult.summary.maxDepthHead}`}
              tone={
                diffResult.summary.maxDepthDelta > 0
                  ? 'amber'
                  : diffResult.summary.maxDepthDelta < 0
                    ? 'emerald'
                    : 'neutral'
              }
            />
            <DiffKpiCard
              title="SHA-512 Coverage"
              primary={formatSignedDelta(
                diffResult.summary.sha512CoverageDeltaPercent,
                '%',
              )}
              detail={`${diffResult.summary.sha512CoverageBasePercent}% → ${diffResult.summary.sha512CoverageHeadPercent}%`}
              tone={
                diffResult.summary.sha512CoverageDeltaPercent > 0
                  ? 'emerald'
                  : diffResult.summary.sha512CoverageDeltaPercent < 0
                    ? 'rose'
                    : 'neutral'
              }
            />
            <DiffKpiCard
              title="License Coverage"
              primary={formatSignedDelta(
                diffResult.summary.licenseCoverageDeltaPercent,
                '%',
              )}
              detail={`${diffResult.summary.licenseCoverageBasePercent}% → ${diffResult.summary.licenseCoverageHeadPercent}%`}
              tone={
                diffResult.summary.licenseCoverageDeltaPercent > 0
                  ? 'emerald'
                  : diffResult.summary.licenseCoverageDeltaPercent < 0
                    ? 'rose'
                    : 'neutral'
              }
            />
          </section>

          {/* Duplicate Package Transitions Banner */}
          {(diffResult.summary.newDuplicatePackages.length > 0 ||
            diffResult.summary.resolvedDuplicatePackages.length > 0) && (
            <section className="grid gap-3 md:grid-cols-2">
              <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-amber-200">
                    <Layers className="h-4 w-4 text-amber-400" />
                    New Duplicate Packages
                  </span>
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                    {diffResult.summary.newDuplicatePackages.length}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {diffResult.summary.newDuplicatePackages.length > 0 ? (
                    diffResult.summary.newDuplicatePackages.map((name) => (
                      <span
                        key={name}
                        className="rounded border border-amber-500/35 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-amber-200"
                      >
                        {name}
                      </span>
                    ))
                  ) : (
                    <span className="text-xs text-slate-400">
                      No new multi-version duplicates introduced.
                    </span>
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-emerald-200">
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    Resolved Duplicate Packages
                  </span>
                  <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200">
                    {diffResult.summary.resolvedDuplicatePackages.length}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {diffResult.summary.resolvedDuplicatePackages.length > 0 ? (
                    diffResult.summary.resolvedDuplicatePackages.map((name) => (
                      <span
                        key={name}
                        className="rounded border border-emerald-500/35 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-emerald-200"
                      >
                        {name}
                      </span>
                    ))
                  ) : (
                    <span className="text-xs text-slate-400">
                      No existing duplicates consolidated.
                    </span>
                  )}
                </div>
              </div>
            </section>
          )}

          {/* Filter Toolbar */}
          <section className="flex flex-col gap-2.5 rounded-xl border border-slate-800 bg-slate-900/60 p-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  {
                    id: 'all',
                    label: `All (${diffResult.summary.changedCount + diffResult.summary.addedCount + diffResult.summary.removedCount})`,
                  },
                  {
                    id: 'changed',
                    label: `Changed (${diffResult.summary.changedCount})`,
                  },
                  {
                    id: 'added',
                    label: `Added (${diffResult.summary.addedCount})`,
                  },
                  {
                    id: 'removed',
                    label: `Removed (${diffResult.summary.removedCount})`,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setSectionFilter(tab.id)}
                  className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                    sectionFilter === tab.id
                      ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-100'
                      : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {showChanged && (
                <select
                  aria-label="Filter version change direction"
                  value={directionFilter}
                  onChange={(e) =>
                    setDirectionFilter(e.target.value as ChangeDirectionFilter)
                  }
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="all">All directions</option>
                  <option value="upgraded">Upgraded only</option>
                  <option value="downgraded">Downgraded only</option>
                  <option value="changed">Changed (other)</option>
                </select>
              )}

              <div className="relative min-w-0 flex-1 sm:w-56 sm:flex-initial">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter packages..."
                  aria-label="Filter diff packages"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          </section>

          {/* Changed Packages Section */}
          {showChanged && (
            <DiffChangedSection items={filteredChanged} />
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
  accent: 'slate' | 'cyan';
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
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const file = e.dataTransfer.files[0];
        if (file) {
          void handleFile(file);
        }
      }}
      className={`flex min-w-0 flex-col gap-2 rounded-lg border p-3 transition ${
        dragging
          ? 'border-cyan-400 bg-cyan-500/10'
          : accent === 'cyan'
            ? 'border-slate-800 bg-slate-950/70'
            : 'border-slate-800 bg-slate-950/70'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
          <FileCode2
            className={`h-3.5 w-3.5 shrink-0 ${
              accent === 'cyan' ? 'text-cyan-400' : 'text-slate-400'
            }`}
          />
          <span>{label}</span>
        </span>

        <div className="flex items-center gap-1.5">
          {filename && (
            <span className="max-w-[140px] truncate rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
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
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500/50 hover:bg-slate-800"
          >
            <Upload className="h-3 w-3 text-cyan-400" />
            <span>Choose File</span>
          </button>
        </div>
      </div>

      <textarea
        value={content}
        onChange={(e) => onChange(e.target.value)}
        placeholder="Drop a lockfile above or paste package-lock.json / pnpm-lock.yaml / Cargo.lock..."
        rows={4}
        spellCheck={false}
        aria-label={`${label} content`}
        className="w-full resize-y rounded-md border border-slate-800 bg-slate-900/80 p-2 font-mono text-[11px] text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
      />
    </div>
  );
}

function DiffKpiCard({
  title,
  primary,
  detail,
  badge,
  tone,
}: {
  title: string;
  primary: string;
  detail: string;
  badge?: string;
  tone: 'cyan' | 'emerald' | 'amber' | 'rose' | 'neutral';
}) {
  const color =
    tone === 'cyan'
      ? 'text-cyan-300'
      : tone === 'emerald'
        ? 'text-emerald-300'
        : tone === 'amber'
          ? 'text-amber-300'
          : tone === 'rose'
            ? 'text-rose-300'
            : 'text-slate-100';

  return (
    <div className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/60 px-3.5 py-2.5">
      <div className="flex items-center justify-between gap-1">
        <span className="truncate text-[11px] text-slate-400">{title}</span>
        {badge && (
          <span className="shrink-0 rounded bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            {badge}
          </span>
        )}
      </div>
      <div className={`mt-0.5 truncate font-mono text-lg font-bold ${color}`}>
        {primary}
      </div>
      <div className="truncate font-mono text-[10px] text-slate-400">
        {detail}
      </div>
    </div>
  );
}

function DirectionBadge({ direction }: { direction: VersionChangeDirection }) {
  if (direction === 'upgraded') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
        <ArrowUpRight className="h-3 w-3" />
        Upgraded
      </span>
    );
  }
  if (direction === 'downgraded') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
        <ArrowDownRight className="h-3 w-3" />
        Downgraded
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-300">
      <RefreshCw className="h-3 w-3" />
      Changed
    </span>
  );
}

function DiffChangedSection({ items }: { items: PackageVersionChange[] }) {
  return (
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Version Changes ({items.length})
        </h3>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-slate-400">
          No version changes match the active filter.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5 font-medium">Package</th>
                <th className="px-3 py-2.5 font-medium">Version Delta</th>
                <th className="px-3 py-2.5 font-medium">Direction</th>
                <th className="px-3 py-2.5 font-medium">Depth</th>
                <th className="px-4 py-2.5 font-medium">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {items.map((item) => (
                <tr
                  key={`${item.fromPurl}->${item.toPurl}`}
                  className="hover:bg-slate-800/30"
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-slate-100">
                        {item.name}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        {item.ecosystem}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px]">
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="text-slate-400">{item.fromVersion}</span>
                      <ArrowRight className="h-3 w-3 text-slate-500" />
                      <span className="font-semibold text-cyan-200">
                        {item.toVersion}
                      </span>
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <DirectionBadge direction={item.direction} />
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px]">
                    <span className="text-slate-300">
                      {item.fromDepth} → {item.toDepth}
                    </span>{' '}
                    <span
                      className={`rounded px-1 py-0.5 text-[10px] ${
                        item.depthDelta > 0
                          ? 'bg-amber-500/15 text-amber-300'
                          : item.depthDelta < 0
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {formatSignedDelta(item.depthDelta)}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          item.isDirect
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {item.isDirect ? 'direct' : 'transitive'}
                      </span>
                      {item.isDev && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">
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
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
          {kind === 'added' ? (
            <PlusCircle className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <MinusCircle className="h-3.5 w-3.5 text-rose-400" />
          )}
          <span>
            {title} ({items.length})
          </span>
        </h3>
      </div>

      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-xs text-slate-400">
          No {kind} packages match the active filter.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[540px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-2.5 font-medium">Package</th>
                <th className="px-3 py-2.5 font-medium">Version</th>
                <th className="px-3 py-2.5 font-medium">Depth</th>
                <th className="px-3 py-2.5 font-medium">Integrity / License</th>
                <th className="px-4 py-2.5 font-medium">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {items.map((node) => (
                <tr key={node.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium text-slate-100">
                        {node.name}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        {node.ecosystem}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px]">
                    <span
                      className={`rounded border px-1.5 py-0.5 ${
                        kind === 'added'
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                          : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                      }`}
                    >
                      {kind === 'added' ? '+' : '-'}
                      {node.version}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                    {node.depth >= 1 ? `depth ${node.depth}` : 'unreachable'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[10px]">
                    <div className="flex flex-wrap gap-1">
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          node.integritySha512
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {node.integritySha512 ? 'SHA-512' : 'No SHA-512'}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          node.license
                            ? 'bg-cyan-500/15 text-cyan-200'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {node.license ?? 'No license'}
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                      <span
                        className={`rounded px-1.5 py-0.5 ${
                          node.isDirect
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {node.isDirect ? 'direct' : 'transitive'}
                      </span>
                      {node.isDev && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">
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
