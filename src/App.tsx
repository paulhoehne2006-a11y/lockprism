import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FileWarning,
  Network,
  ShieldCheck,
  Table2,
  UploadCloud,
} from 'lucide-react';
import type {
  BsiAuditReport,
  DependencyGraph,
  GraphMetrics,
  OsvScanProgress,
  OsvScanResult,
} from './core/types';
import { fetchPublicGitHubLockfile } from './core/parsers/githubRawLoader';
import { scanOsvVulnerabilities } from './core/security/osvClient';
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
import { NodeInspectorDrawer } from './components/NodeInspectorDrawer';
import { ErrorBanner } from './components/ErrorBanner';
import {
  sanitizeFilenameSegment,
  triggerJsonDownload,
} from './components/uiHelpers';

export type WorkspaceTabId = 'graph' | 'table' | 'bsi';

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

  const resetOsvState = useCallback(() => {
    if (osvAbortRef.current) {
      osvAbortRef.current.abort();
      osvAbortRef.current = null;
    }
    setIsScanningOsv(false);
    setOsvProgress(null);
    setOsvResult(null);
    setOsvError(null);
  }, []);

  const runAnalysis = useCallback(
    async (content: string, filename: string, label: string) => {
      setInputError(null);
      clearWorkerError();
      resetOsvState();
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
    [analyzeLockfile, clearWorkerError, resetOsvState, sbomCreator],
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

  const findings = useMemo(
    () => osvResult?.findings ?? [],
    [osvResult?.findings],
  );

  const handleDownloadSbom = useCallback(() => {
    if (!graph) return;
    const sbom = exportCycloneDxSbom(graph, {
      creator: sbomCreator.trim() || undefined,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    triggerJsonDownload(`${base}.cdx.sbom.json`, sbom);
  }, [graph, sbomCreator]);

  const handleDownloadVex = useCallback(() => {
    if (!graph) return;
    const vex = exportCycloneDxVex(graph, findings, {
      creator: sbomCreator.trim() || undefined,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    triggerJsonDownload(`${base}.cdx.vex.json`, vex);
  }, [findings, graph, sbomCreator]);

  const selectedNode = useMemo(() => {
    if (!graph || !selectedNodeId) return null;
    return graph.nodes.find((n) => n.id === selectedNodeId) ?? null;
  }, [graph, selectedNodeId]);

  const selectedNodeFindings = useMemo(() => {
    if (!selectedNodeId) return [];
    return findings.filter((f) => f.packagePurl === selectedNodeId);
  }, [findings, selectedNodeId]);

  const activeError = inputError ?? workerError;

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
        )}

        {graph && metrics && auditReport ? (
          <section aria-label="Workspace" className="space-y-3">
            {/* Responsive Tab Bar */}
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
                      : ShieldCheck;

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
                    {tab.id === 'bsi' && (
                      <span className="rounded bg-slate-950 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
                        {auditReport.overallScore}%
                      </span>
                    )}
                    {tab.id === 'table' && (
                      <span className="rounded bg-slate-950 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
                        {graph.nodes.length}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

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
          </section>
        ) : (
          <section className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 px-6 py-14 text-center">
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
              above, drop your own lockfile, or load a public GitHub repository.
            </p>
          </section>
        )}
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
