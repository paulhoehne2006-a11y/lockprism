import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FileWarning,
  GitCompareArrows,
  Loader2,
  Network,
  ShieldCheck,
  StopCircle,
  Table2,
  Tags,
  UploadCloud,
} from 'lucide-react';
import type {
  BsiAuditReport,
  DependencyGraph,
  DepsDevEnrichmentResult,
  GraphMetrics,
  OsvScanProgress,
  OsvScanResult,
} from './core/types';
import { fetchPublicGitHubLockfile } from './core/parsers/githubRawLoader';
import { scanOsvVulnerabilities } from './core/security/osvClient';
import {
  applyDepsDevEnrichment,
  enrichWithDepsDev,
  type DepsDevEnrichProgress,
} from './core/security/depsDevClient';
import { auditBsiCompliance } from './core/compliance/bsiAuditor';
import {
  exportCycloneDxSbom,
  exportCycloneDxVex,
} from './core/compliance/cyclonedxExporter';
import {
  DEMO_NPM_VULNERABLE_FILENAME,
  DEMO_NPM_VULNERABLE_LOCKFILE,
} from './fixtures/demoNpmVulnerable';
import {
  DEMO_PNPM_V9_FILENAME,
  DEMO_PNPM_V9_LOCKFILE,
} from './fixtures/demoPnpmV9';
import {
  DEMO_CARGO_FILENAME,
  DEMO_CARGO_LOCKFILE,
} from './fixtures/demoCargo';
import { useAnalysisWorker } from './workers/useAnalysisWorker';
import { HeaderBar } from './components/HeaderBar';
import {
  LockfileInputBar,
  type DemoKind,
} from './components/LockfileInputBar';
import { OsvScanControls } from './components/OsvScanControls';
import { SupplyChainGraph } from './components/SupplyChainGraph';
import { PackagesTable } from './components/PackagesTable';
import { BsiAuditPanel } from './components/BsiAuditPanel';
import { DiffView } from './components/DiffView';
import { NodeInspectorDrawer } from './components/NodeInspectorDrawer';
import { ErrorBanner } from './components/ErrorBanner';
import {
  sanitizeFilenameSegment,
  triggerJsonDownload,
} from './components/uiHelpers';

export type WorkspaceTabId = 'graph' | 'table' | 'bsi' | 'diff';

interface WorkspaceTab {
  id: WorkspaceTabId;
  label: string;
  shortLabel: string;
}

const WORKSPACE_TABS: WorkspaceTab[] = [
  { id: 'graph', label: 'Supply Chain Graph', shortLabel: 'Graph' },
  { id: 'table', label: 'Chokepoints & Table', shortLabel: 'Table' },
  {
    id: 'bsi',
    label: 'EU CRA / BSI TR-03183-2 Audit',
    shortLabel: 'BSI Audit',
  },
  { id: 'diff', label: 'Compare Lockfiles', shortLabel: 'Compare' },
];

export default function App() {
  const {
    isAnalyzing,
    workerError,
    analyzeLockfile,
    reauditGraph,
    clearWorkerError,
  } = useAnalysisWorker();

  const [sourceLabel, setSourceLabel] = useState<string | null>(null);
  const [graph, setGraph] = useState<DependencyGraph | null>(null);
  const [metrics, setMetrics] = useState<GraphMetrics | null>(null);
  const [auditReport, setAuditReport] = useState<BsiAuditReport | null>(null);
  const [inputError, setInputError] = useState<string | null>(null);

  const [isFetchingGitHub, setIsFetchingGitHub] = useState(false);
  const githubAbortRef = useRef<AbortController | null>(null);

  const [sbomCreator, setSbomCreator] = useState('');
  const [activeTab, setActiveTab] = useState<WorkspaceTabId>('graph');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  // Explicit opt-in OSV scan state (never runs automatically on lockfile load)
  const [isScanningOsv, setIsScanningOsv] = useState(false);
  const [osvProgress, setOsvProgress] = useState<OsvScanProgress | null>(null);
  const [osvResult, setOsvResult] = useState<OsvScanResult | null>(null);
  const [osvError, setOsvError] = useState<string | null>(null);
  const osvAbortRef = useRef<AbortController | null>(null);

  // Explicit opt-in deps.dev metadata enrichment state (never runs automatically)
  const [isEnrichingDepsDev, setIsEnrichingDepsDev] = useState(false);
  const [depsDevProgress, setDepsDevProgress] =
    useState<DepsDevEnrichProgress | null>(null);
  const [depsDevResult, setDepsDevResult] =
    useState<DepsDevEnrichmentResult | null>(null);
  const [depsDevError, setDepsDevError] = useState<string | null>(null);
  const depsDevAbortRef = useRef<AbortController | null>(null);

  const resetRemoteLookups = useCallback(() => {
    if (osvAbortRef.current) {
      osvAbortRef.current.abort();
      osvAbortRef.current = null;
    }
    setIsScanningOsv(false);
    setOsvProgress(null);
    setOsvResult(null);
    setOsvError(null);

    if (depsDevAbortRef.current) {
      depsDevAbortRef.current.abort();
      depsDevAbortRef.current = null;
    }
    setIsEnrichingDepsDev(false);
    setDepsDevProgress(null);
    setDepsDevResult(null);
    setDepsDevError(null);
  }, []);

  const runAnalysis = useCallback(
    async (content: string, filename: string, label: string) => {
      setInputError(null);
      clearWorkerError();
      resetRemoteLookups();
      setSelectedNodeId(null);

      try {
        const result = await analyzeLockfile(
          content,
          filename,
          sbomCreator.trim() || undefined,
        );
        setGraph(result.graph);
        setMetrics(result.metrics);
        setAuditReport(result.auditReport);
        setSourceLabel(label);
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : 'Failed to parse or analyze lockfile.';
        setInputError(msg);
      }
    },
    [analyzeLockfile, clearWorkerError, resetRemoteLookups, sbomCreator],
  );

  // Re-run BSI compliance audit in Web Worker whenever sbomCreator changes
  useEffect(() => {
    if (!graph) return;
    let cancelled = false;

    void reauditGraph(graph, sbomCreator.trim() || undefined)
      .then((report) => {
        if (!cancelled) {
          setAuditReport(report);
        }
      })
      .catch(() => {
        // Ignore stale reaudit errors during rapid typing or unmount
      });

    return () => {
      cancelled = true;
    };
  }, [graph, reauditGraph, sbomCreator]);

  // Cleanup any in-flight AbortControllers on unmount
  useEffect(() => {
    return () => {
      osvAbortRef.current?.abort();
      depsDevAbortRef.current?.abort();
      githubAbortRef.current?.abort();
    };
  }, []);

  const handleFileSelected = useCallback(
    async (file: File) => {
      try {
        const content = await file.text();
        await runAnalysis(content, file.name, file.name);
      } catch (err) {
        setInputError(
          err instanceof Error
            ? `Failed to read "${file.name}": ${err.message}`
            : `Failed to read "${file.name}".`,
        );
      }
    },
    [runAnalysis],
  );

  const handleLoadDemo = useCallback(
    async (kind: DemoKind) => {
      if (kind === 'npm') {
        await runAnalysis(
          DEMO_NPM_VULNERABLE_LOCKFILE,
          DEMO_NPM_VULNERABLE_FILENAME,
          `demo/${DEMO_NPM_VULNERABLE_FILENAME}`,
        );
      } else if (kind === 'pnpm') {
        await runAnalysis(
          DEMO_PNPM_V9_LOCKFILE,
          DEMO_PNPM_V9_FILENAME,
          `demo/${DEMO_PNPM_V9_FILENAME}`,
        );
      } else {
        await runAnalysis(
          DEMO_CARGO_LOCKFILE,
          DEMO_CARGO_FILENAME,
          `demo/${DEMO_CARGO_FILENAME}`,
        );
      }
    },
    [runAnalysis],
  );

  const handleLoadGitHub = useCallback(
    async (repoInput: string) => {
      githubAbortRef.current?.abort();
      const controller = new AbortController();
      githubAbortRef.current = controller;

      setIsFetchingGitHub(true);
      setInputError(null);
      clearWorkerError();

      try {
        const fetched = await fetchPublicGitHubLockfile(repoInput, {
          signal: controller.signal,
        });
        await runAnalysis(
          fetched.content,
          fetched.filename,
          `${repoInput} (${fetched.branch}/${fetched.filename})`,
        );
      } catch (err) {
        if (controller.signal.aborted) return;
        const msg =
          err instanceof Error
            ? err.message
            : 'Unable to fetch lockfile from raw.githubusercontent.com.';
        setInputError(msg);
      } finally {
        if (githubAbortRef.current === controller) {
          githubAbortRef.current = null;
        }
        setIsFetchingGitHub(false);
      }
    },
    [clearWorkerError, runAnalysis],
  );

  const handleStartOsvScan = useCallback(async () => {
    if (!graph || graph.nodes.length === 0 || isScanningOsv) return;

    osvAbortRef.current?.abort();
    const controller = new AbortController();
    osvAbortRef.current = controller;

    setIsScanningOsv(true);
    setOsvError(null);
    setOsvProgress({
      phase: 'querybatch',
      completed: 0,
      total: Math.max(1, Math.ceil(graph.nodes.length / 1000)),
    });

    try {
      const result = await scanOsvVulnerabilities(graph.nodes, {
        signal: controller.signal,
        onProgress: (p) => {
          if (!controller.signal.aborted) {
            setOsvProgress(p);
          }
        },
      });

      if (!controller.signal.aborted) {
        setOsvResult(result);
      }
    } catch (err) {
      if (controller.signal.aborted) {
        setOsvError('OSV vulnerability scan was aborted.');
      } else {
        const msg =
          err instanceof Error
            ? err.message
            : 'Network error while contacting api.osv.dev.';
        setOsvError(msg);
      }
    } finally {
      if (osvAbortRef.current === controller) {
        osvAbortRef.current = null;
      }
      setIsScanningOsv(false);
    }
  }, [graph, isScanningOsv]);

  const handleAbortOsvScan = useCallback(() => {
    osvAbortRef.current?.abort();
    osvAbortRef.current = null;
    setIsScanningOsv(false);
    setOsvError('OSV vulnerability scan cancelled by user.');
  }, []);

  const handleStartDepsDevEnrich = useCallback(async () => {
    if (!graph || graph.nodes.length === 0 || isEnrichingDepsDev) return;

    depsDevAbortRef.current?.abort();
    const controller = new AbortController();
    depsDevAbortRef.current = controller;

    setIsEnrichingDepsDev(true);
    setDepsDevError(null);
    setDepsDevProgress({ completed: 0, total: graph.nodes.length });

    try {
      const result = await enrichWithDepsDev(graph.nodes, {
        signal: controller.signal,
        onProgress: (p) => {
          if (!controller.signal.aborted) {
            setDepsDevProgress(p);
          }
        },
      });

      if (!controller.signal.aborted) {
        const updatedGraph = applyDepsDevEnrichment(graph, result);
        setGraph(updatedGraph);
        setAuditReport(
          auditBsiCompliance(updatedGraph, {
            creator: sbomCreator.trim() || undefined,
          }),
        );
        setDepsDevResult(result);
      }
    } catch (err) {
      if (controller.signal.aborted) {
        setDepsDevError('deps.dev enrichment was cancelled.');
      } else {
        const msg =
          err instanceof Error
            ? err.message
            : 'Network error while contacting api.deps.dev.';
        setDepsDevError(msg);
      }
    } finally {
      if (depsDevAbortRef.current === controller) {
        depsDevAbortRef.current = null;
      }
      setIsEnrichingDepsDev(false);
    }
  }, [graph, isEnrichingDepsDev, sbomCreator]);

  const handleAbortDepsDevEnrich = useCallback(() => {
    depsDevAbortRef.current?.abort();
    depsDevAbortRef.current = null;
    setIsEnrichingDepsDev(false);
    setDepsDevError('deps.dev enrichment cancelled by user.');
  }, []);

  const findings = useMemo(
    () => osvResult?.findings ?? [],
    [osvResult?.findings],
  );

  // One stable SBOM serial per loaded graph so the separately downloaded VEX can BOM-Link to it.
  const sbomSerialNumber = useMemo(() => `urn:uuid:${crypto.randomUUID()}`, [graph]);

  const handleDownloadSbom = useCallback(() => {
    if (!graph) return;
    const sbom = exportCycloneDxSbom(graph, {
      creator: sbomCreator.trim() || undefined,
      serialNumber: sbomSerialNumber,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    triggerJsonDownload(`${base}.cdx.sbom.json`, sbom);
  }, [graph, sbomCreator, sbomSerialNumber]);

  const handleDownloadVex = useCallback(() => {
    if (!graph) return;
    const vex = exportCycloneDxVex(graph, findings, {
      creator: sbomCreator.trim() || undefined,
      sbomSerialNumber,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    triggerJsonDownload(`${base}.cdx.vex.json`, vex);
  }, [findings, graph, sbomCreator, sbomSerialNumber]);

  const selectedNode = useMemo(() => {
    if (!graph || !selectedNodeId) return null;
    return graph.nodes.find((n) => n.id === selectedNodeId) ?? null;
  }, [graph, selectedNodeId]);

  const selectedNodeFindings = useMemo(() => {
    if (!selectedNodeId) return [];
    return findings.filter((f) => f.packagePurl === selectedNodeId);
  }, [findings, selectedNodeId]);

  const activeError = inputError ?? workerError;

  const depsDevPct =
    depsDevProgress && depsDevProgress.total > 0
      ? Math.min(
          100,
          Math.round((depsDevProgress.completed / depsDevProgress.total) * 100),
        )
      : 0;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <HeaderBar
        hasGraph={Boolean(graph)}
        vulnCount={findings.length}
        onDownloadSbom={handleDownloadSbom}
        onDownloadVex={handleDownloadVex}
      />

      <main className="mx-auto max-w-[1600px] space-y-4 px-4 py-4 sm:px-6 sm:py-5">
        <LockfileInputBar
          isAnalyzing={isAnalyzing}
          isFetchingGitHub={isFetchingGitHub}
          sourceLabel={sourceLabel}
          graph={graph}
          metrics={metrics}
          auditReport={auditReport}
          vulnCount={findings.length}
          hasScannedOsv={osvResult !== null}
          onFileSelected={handleFileSelected}
          onLoadDemo={handleLoadDemo}
          onLoadGitHub={handleLoadGitHub}
        />

        {activeError && (
          <ErrorBanner
            title="Lockfile Load / Parse Error"
            message={activeError}
            variant="error"
            onDismiss={() => {
              setInputError(null);
              clearWorkerError();
            }}
          />
        )}

        {graph && graph.parseWarnings.length > 0 && (
          <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-950/25 px-3.5 py-2.5 text-xs text-amber-200">
            <FileWarning className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div className="min-w-0 flex-1 space-y-0.5">
              <p className="font-medium">
                Parser Notices ({graph.parseWarnings.length})
              </p>
              <p className="break-words text-[11px] text-amber-200/85">
                {graph.parseWarnings.slice(0, 3).join(' · ')}
                {graph.parseWarnings.length > 3
                  ? ` (+${graph.parseWarnings.length - 3} more)`
                  : ''}
              </p>
            </div>
          </div>
        )}

        {graph && (
          <div className="space-y-2.5">
            <OsvScanControls
              hasGraph={Boolean(graph)}
              packageCount={graph.nodes.length}
              isScanning={isScanningOsv}
              progress={osvProgress}
              scanResult={osvResult}
              scanError={osvError}
              onStartScan={handleStartOsvScan}
              onAbortScan={handleAbortOsvScan}
              onDismissError={() => setOsvError(null)}
            />

            {/* Explicit Opt-In deps.dev Metadata Enrichment Control */}
            <section
              aria-label="Opt-In deps.dev Metadata Enrichment"
              className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3"
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    disabled={graph.nodes.length === 0 || isEnrichingDepsDev}
                    onClick={handleStartDepsDevEnrich}
                    className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900 disabled:text-slate-500"
                  >
                    {isEnrichingDepsDev ? (
                      <Loader2 className="h-4 w-4 animate-spin text-cyan-300" />
                    ) : (
                      <Tags className="h-4 w-4 text-cyan-300" />
                    )}
                    <span>Enrich Licenses &amp; Repo URLs via deps.dev</span>
                  </button>

                  {isEnrichingDepsDev && (
                    <button
                      type="button"
                      onClick={handleAbortDepsDevEnrich}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25"
                    >
                      <StopCircle className="h-4 w-4 text-rose-300" />
                      <span>Cancel / Abort</span>
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  {isEnrichingDepsDev && depsDevProgress && (
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-cyan-300">
                        deps.dev {depsDevProgress.completed}/
                        {depsDevProgress.total}
                      </span>
                      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className="h-full bg-cyan-400 transition-all duration-200"
                          style={{ width: `${depsDevPct}%` }}
                        />
                      </div>
                    </div>
                  )}

                  {!isEnrichingDepsDev && depsDevResult && (
                    <div className="flex flex-wrap items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-2.5 py-1 font-mono text-[11px] text-slate-300">
                      <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
                      <span>
                        {depsDevResult.queriedCount} queried ·{' '}
                        <strong className="text-slate-100">
                          {depsDevResult.enrichedCount}
                        </strong>{' '}
                        enriched · +
                        {Object.keys(depsDevResult.enrichedLicenses).length}{' '}
                        licenses · +
                        {Object.keys(depsDevResult.enrichedRepoUrls).length}{' '}
                        repos
                      </span>
                    </div>
                  )}

                  {!isEnrichingDepsDev && !depsDevResult && (
                    <span className="text-[11px] text-slate-500">
                      Optional opt-in only. Updates BSI SPDX license coverage &amp;
                      CycloneDX SBOM VCS links without overwriting lockfile
                      licenses.
                    </span>
                  )}
                </div>
              </div>

              {depsDevError && (
                <ErrorBanner
                  title="deps.dev Enrichment Notice"
                  message={depsDevError}
                  variant="error"
                  onDismiss={() => setDepsDevError(null)}
                />
              )}

              {!isEnrichingDepsDev &&
                depsDevResult &&
                depsDevResult.warnings.length > 0 && (
                  <ErrorBanner
                    title={`deps.dev Lookup Notices (${depsDevResult.warnings.length})`}
                    message={
                      depsDevResult.warnings.slice(0, 3).join(' · ') +
                      (depsDevResult.warnings.length > 3
                        ? ` (+${depsDevResult.warnings.length - 3} more)`
                        : '')
                    }
                    variant="warning"
                  />
                )}
            </section>
          </div>
        )}

        <section aria-label="Workspace" className="space-y-3">
          {/* Responsive Tab Bar — always visible so Compare Lockfiles is reachable immediately */}
          <div
            role="tablist"
            aria-label="Analysis Views"
            className="flex flex-wrap items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/60 p-1.5"
          >
            {WORKSPACE_TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              const Icon =
                tab.id === 'graph'
                  ? Network
                  : tab.id === 'table'
                    ? Table2
                    : tab.id === 'bsi'
                      ? ShieldCheck
                      : GitCompareArrows;

              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium transition ${
                    isActive
                      ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-100 shadow-sm'
                      : 'border border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span className="hidden sm:inline">{tab.label}</span>
                  <span className="sm:hidden">{tab.shortLabel}</span>
                  {tab.id === 'bsi' && auditReport && (
                    <span className="rounded bg-slate-950 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
                      {auditReport.overallScore}%
                    </span>
                  )}
                  {tab.id === 'table' && graph && (
                    <span className="rounded bg-slate-950 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
                      {graph.nodes.length}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {activeTab === 'diff' ? (
            <DiffView />
          ) : graph && metrics && auditReport ? (
            <>
              {activeTab === 'graph' && (
                <SupplyChainGraph
                  graph={graph}
                  metrics={metrics}
                  findings={findings}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={setSelectedNodeId}
                />
              )}

              {activeTab === 'table' && (
                <PackagesTable
                  graph={graph}
                  metrics={metrics}
                  findings={findings}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={setSelectedNodeId}
                />
              )}

              {activeTab === 'bsi' && (
                <BsiAuditPanel
                  graph={graph}
                  auditReport={auditReport}
                  findings={findings}
                  sbomCreator={sbomCreator}
                  onSbomCreatorChange={setSbomCreator}
                />
              )}
            </>
          ) : (
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 px-6 py-14 text-center">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-900 text-cyan-400">
                <UploadCloud className="h-6 w-6" />
              </div>
              <h2 className="mt-4 text-base font-semibold text-slate-100">
                Load a lockfile to map supply-chain paths &amp; audit EU CRA
                readiness
              </h2>
              <p className="mt-1.5 max-w-xl text-xs leading-relaxed text-slate-400">
                Everything parses locally inside a dedicated Web Worker. Try{' '}
                <strong className="text-amber-300">npm Vulnerable Demo</strong>,{' '}
                <strong className="text-cyan-300">pnpm v9 Demo</strong>, or{' '}
                <strong className="text-emerald-300">Cargo.lock Demo</strong>{' '}
                above, drop your own lockfile, load a public GitHub repository,
                or open <strong className="text-cyan-300">Compare Lockfiles</strong>{' '}
                above.
              </p>
            </div>
          )}
        </section>
      </main>

      {graph && metrics && (
        <NodeInspectorDrawer
          graph={graph}
          metrics={metrics}
          node={selectedNode}
          findings={selectedNodeFindings}
          onClose={() => setSelectedNodeId(null)}
          onSelectNode={setSelectedNodeId}
        />
      )}
    </div>
  );
}
