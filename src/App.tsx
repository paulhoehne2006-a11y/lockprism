import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FileCode2,
  GitCompareArrows,
  Keyboard,
  Network,
  ShieldCheck,
  Table2,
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
import { WelcomeStage, type DemoKind } from './components/WelcomeStage';
import {
  CommandPalette,
  type WorkspaceViewId,
} from './components/CommandPalette';
import { ToastStack, type ToastItem } from './components/ToastStack';
import { ShortcutsModal } from './components/ShortcutsModal';
import {
  createTrackedFetch,
  type NetworkAuditEntry,
} from './components/networkTracker';
import { SupplyChainGraph } from './components/SupplyChainGraph';
import { PackagesTable } from './components/PackagesTable';
import { BsiAuditPanel } from './components/BsiAuditPanel';
import { SbomVexStudio } from './components/SbomVexStudio';
import { DiffView } from './components/DiffView';
import { NodeInspectorDrawer } from './components/NodeInspectorDrawer';
import { ErrorBanner } from './components/ErrorBanner';
import {
  sanitizeFilenameSegment,
  triggerJsonDownload,
} from './components/uiHelpers';

interface RailItem {
  id: WorkspaceViewId;
  label: string;
  shortLabel: string;
  shortcut: string;
  requiresGraph: boolean;
}

const RAIL_ITEMS: RailItem[] = [
  {
    id: 'graph',
    label: 'Supply Chain Graph',
    shortLabel: 'Graph',
    shortcut: '1',
    requiresGraph: true,
  },
  {
    id: 'table',
    label: 'Explorer & Chokepoints',
    shortLabel: 'Table',
    shortcut: '2',
    requiresGraph: true,
  },
  {
    id: 'bsi',
    label: 'BSI / EU CRA Audit',
    shortLabel: 'BSI',
    shortcut: '3',
    requiresGraph: true,
  },
  {
    id: 'studio',
    label: 'SBOM / VEX Studio',
    shortLabel: 'Studio',
    shortcut: '4',
    requiresGraph: true,
  },
  {
    id: 'diff',
    label: 'PR Lockfile Diff',
    shortLabel: 'Diff',
    shortcut: '5',
    requiresGraph: false,
  },
];

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
    return true;
  }
  return target.isContentEditable;
}

function eventHasFiles(event: DragEvent): boolean {
  const types = event.dataTransfer?.types;
  if (!types) return false;
  return Array.from(types).includes('Files');
}

export default function App() {
  const {
    isAnalyzing,
    workerError,
    analyzeLockfile,
    reauditGraph,
    clearWorkerError,
  } = useAnalysisWorker();

  const [sourceLabel, setSourceLabel] = useState<string | null>(null);
  const [activeRawContent, setActiveRawContent] = useState<string | null>(null);
  const [activeFilename, setActiveFilename] = useState<string | null>(null);
  const [graph, setGraph] = useState<DependencyGraph | null>(null);
  const [metrics, setMetrics] = useState<GraphMetrics | null>(null);
  const [auditReport, setAuditReport] = useState<BsiAuditReport | null>(null);
  const [inputError, setInputError] = useState<string | null>(null);

  const [isFetchingGitHub, setIsFetchingGitHub] = useState(false);
  const githubAbortRef = useRef<AbortController | null>(null);

  const [sbomCreator, setSbomCreator] = useState('');
  const [activeView, setActiveView] = useState<WorkspaceViewId>('graph');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [focusRequestNonce, setFocusRequestNonce] = useState(0);
  const [autoLoadDiffDemoToken, setAutoLoadDiffDemoToken] = useState(0);

  const [isPaletteOpen, setIsPaletteOpen] = useState(false);
  const [isShortcutsOpen, setIsShortcutsOpen] = useState(false);
  const [isWindowDragging, setIsWindowDragging] = useState(false);
  const dragDepthRef = useRef(0);

  const [networkEntries, setNetworkEntries] = useState<NetworkAuditEntry[]>([]);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [dismissedParseWarningsFor, setDismissedParseWarningsFor] =
    useState<string | null>(null);

  // Explicit opt-in OSV scan state (never auto-runs on load)
  const [isScanningOsv, setIsScanningOsv] = useState(false);
  const [osvProgress, setOsvProgress] = useState<OsvScanProgress | null>(null);
  const [osvResult, setOsvResult] = useState<OsvScanResult | null>(null);
  const [osvError, setOsvError] = useState<string | null>(null);
  const osvAbortRef = useRef<AbortController | null>(null);

  // Explicit opt-in deps.dev metadata enrichment state (never auto-runs)
  const [isEnrichingDepsDev, setIsEnrichingDepsDev] = useState(false);
  const [depsDevProgress, setDepsDevProgress] =
    useState<DepsDevEnrichProgress | null>(null);
  const [depsDevResult, setDepsDevResult] =
    useState<DepsDevEnrichmentResult | null>(null);
  const [depsDevError, setDepsDevError] = useState<string | null>(null);
  const depsDevAbortRef = useRef<AbortController | null>(null);

  const pushToast = useCallback(
    (
      title: string,
      detail?: string,
      tone: ToastItem['tone'] = 'neutral',
    ) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, title, detail, tone }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, 4200);
    },
    [],
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const trackedFetch = useMemo(
    () =>
      createTrackedFetch((entry) => {
        setNetworkEntries((prev) => [entry, ...prev].slice(0, 100));
      }),
    [],
  );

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
      setDismissedParseWarningsFor(null);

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
        setActiveRawContent(content);
        setActiveFilename(filename);
        setActiveView((prev) => (prev === 'diff' ? 'graph' : prev));
        pushToast(
          `Loaded ${result.graph.rootName}@${result.graph.rootVersion}`,
          `${result.graph.nodes.length} packages · ${result.graph.format} · 100% local parse`,
          'success',
        );
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : 'Failed to parse or analyze lockfile.';
        setInputError(msg);
      }
    },
    [
      analyzeLockfile,
      clearWorkerError,
      pushToast,
      resetRemoteLookups,
      sbomCreator,
    ],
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
          fetchImpl: trackedFetch,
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
    [clearWorkerError, runAnalysis, trackedFetch],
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
        fetchImpl: trackedFetch,
        signal: controller.signal,
        onProgress: (p) => {
          if (!controller.signal.aborted) {
            setOsvProgress(p);
          }
        },
      });

      if (!controller.signal.aborted) {
        setOsvResult(result);
        pushToast(
          'OSV scan complete',
          `${result.deduplicatedCount} unique finding${result.deduplicatedCount === 1 ? '' : 's'} across ${result.queriedPurls} PURLs`,
          result.deduplicatedCount > 0 ? 'warning' : 'success',
        );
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
  }, [graph, isScanningOsv, pushToast, trackedFetch]);

  const handleAbortOsvScan = useCallback(() => {
    osvAbortRef.current?.abort();
    osvAbortRef.current = null;
    setIsScanningOsv(false);
    setOsvError('OSV vulnerability scan cancelled by user.');
    pushToast('OSV scan cancelled', undefined, 'neutral');
  }, [pushToast]);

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
        fetchImpl: trackedFetch,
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
        pushToast(
          'deps.dev enrichment complete',
          `${result.enrichedCount} of ${result.queriedCount} packages enriched`,
          'success',
        );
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
  }, [graph, isEnrichingDepsDev, pushToast, sbomCreator, trackedFetch]);

  const handleAbortDepsDevEnrich = useCallback(() => {
    depsDevAbortRef.current?.abort();
    depsDevAbortRef.current = null;
    setIsEnrichingDepsDev(false);
    setDepsDevError('deps.dev enrichment cancelled by user.');
    pushToast('deps.dev enrichment cancelled', undefined, 'neutral');
  }, [pushToast]);

  const findings = useMemo(
    () => osvResult?.findings ?? [],
    [osvResult?.findings],
  );

  // One stable SBOM serial per loaded graph so the separately downloaded VEX can BOM-Link to it.
  const sbomSerialNumber = useMemo(
    () => `urn:uuid:${crypto.randomUUID()}`,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [graph],
  );

  const handleDownloadSbom = useCallback(() => {
    if (!graph) return;
    const sbom = exportCycloneDxSbom(graph, {
      creator: sbomCreator.trim() || undefined,
      serialNumber: sbomSerialNumber,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    const filename = `${base}.cdx.sbom.json`;
    triggerJsonDownload(filename, sbom);
    pushToast(
      'Downloaded CycloneDX 1.6 SBOM',
      `${filename} · BSI §8.1.14 (0 vulnerabilities)`,
      'success',
    );
  }, [graph, pushToast, sbomCreator, sbomSerialNumber]);

  const handleDownloadVex = useCallback(() => {
    if (!graph) return;
    const vex = exportCycloneDxVex(graph, findings, {
      creator: sbomCreator.trim() || undefined,
      sbomSerialNumber,
    });
    const base = sanitizeFilenameSegment(graph.rootName);
    const filename = `${base}.cdx.vex.json`;
    triggerJsonDownload(filename, vex);
    pushToast(
      'Downloaded Separate VEX JSON',
      `${filename} · ${findings.length} advisor${findings.length === 1 ? 'y' : 'ies'} linked by BOM-Link`,
      'success',
    );
  }, [findings, graph, pushToast, sbomCreator, sbomSerialNumber]);

  const handleSelectNode = useCallback(
    (nodeId: string | null, focusInGraph?: boolean) => {
      setSelectedNodeId(nodeId);
      if (nodeId && focusInGraph) {
        setActiveView('graph');
        setFocusRequestNonce((prev) => prev + 1);
      }
    },
    [],
  );

  const handleFocusNodeInGraph = useCallback((nodeId: string) => {
    setSelectedNodeId(nodeId);
    setActiveView('graph');
    setFocusRequestNonce((prev) => prev + 1);
  }, []);

  const handleNavigateView = useCallback(
    (view: WorkspaceViewId) => {
      if (view !== 'diff' && !graph) {
        setActiveView('graph');
        return;
      }
      setActiveView(view);
    },
    [graph],
  );

  const handleReturnWelcome = useCallback(() => {
    setGraph(null);
    setMetrics(null);
    setAuditReport(null);
    setSourceLabel(null);
    setActiveRawContent(null);
    setActiveFilename(null);
    setSelectedNodeId(null);
    setInputError(null);
    clearWorkerError();
    resetRemoteLookups();
    setActiveView('graph');
  }, [clearWorkerError, resetRemoteLookups]);

  const handleOpenDiffDemo = useCallback(() => {
    setActiveView('diff');
    setAutoLoadDiffDemoToken((prev) => prev + 1);
  }, []);

  // Global keyboard shortcuts (⌘K/Ctrl+K, 1-5, ?, Escape)
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setIsShortcutsOpen(false);
        setIsPaletteOpen((prev) => !prev);
        return;
      }

      if (event.key === 'Escape') {
        if (isPaletteOpen) {
          setIsPaletteOpen(false);
          return;
        }
        if (isShortcutsOpen) {
          setIsShortcutsOpen(false);
          return;
        }
        if (selectedNodeId) {
          setSelectedNodeId(null);
          return;
        }
        return;
      }

      if (isEditableElement(event.target)) return;
      if (event.metaKey || event.ctrlKey || event.altKey) return;

      if (event.key === '?') {
        event.preventDefault();
        setIsPaletteOpen(false);
        setIsShortcutsOpen((prev) => !prev);
        return;
      }

      if (isPaletteOpen || isShortcutsOpen) return;

      const viewMap: Record<string, WorkspaceViewId> = {
        '1': 'graph',
        '2': 'table',
        '3': 'bsi',
        '4': 'studio',
        '5': 'diff',
      };
      const targetView = viewMap[event.key];
      if (targetView) {
        if (targetView !== 'diff' && !graph) return;
        event.preventDefault();
        setActiveView(targetView);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [graph, isPaletteOpen, isShortcutsOpen, selectedNodeId]);

  // Global window file drag-and-drop overlay
  useEffect(() => {
    const handleDragEnter = (event: DragEvent) => {
      if (!eventHasFiles(event)) return;
      event.preventDefault();
      dragDepthRef.current += 1;
      setIsWindowDragging(true);
    };

    const handleDragOver = (event: DragEvent) => {
      if (!eventHasFiles(event)) return;
      event.preventDefault();
    };

    const handleDragLeave = (event: DragEvent) => {
      if (!eventHasFiles(event)) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) {
        setIsWindowDragging(false);
      }
    };

    const resetOverlayCapture = () => {
      dragDepthRef.current = 0;
      setIsWindowDragging(false);
    };

    const handleWindowDrop = (event: DragEvent) => {
      if (!eventHasFiles(event)) return;
      event.preventDefault();
      dragDepthRef.current = 0;
      setIsWindowDragging(false);
      const file = event.dataTransfer?.files?.[0];
      if (file) {
        void handleFileSelected(file);
      }
    };

    window.addEventListener('dragenter', handleDragEnter);
    window.addEventListener('dragover', handleDragOver);
    window.addEventListener('dragleave', handleDragLeave);
    window.addEventListener('drop', resetOverlayCapture, true);
    window.addEventListener('drop', handleWindowDrop);

    return () => {
      window.removeEventListener('dragenter', handleDragEnter);
      window.removeEventListener('dragover', handleDragOver);
      window.removeEventListener('dragleave', handleDragLeave);
      window.removeEventListener('drop', resetOverlayCapture, true);
      window.removeEventListener('drop', handleWindowDrop);
    };
  }, [handleFileSelected]);

  const activeError = inputError ?? workerError;
  const isWelcomeVisible = !graph && activeView !== 'diff';
  const showParseWarnings =
    Boolean(graph && graph.parseWarnings.length > 0) &&
    dismissedParseWarningsFor !== sourceLabel;

  const directCount = useMemo(
    () => (graph ? graph.nodes.filter((n) => n.isDirect).length : 0),
    [graph],
  );
  const transitiveCount = graph ? graph.nodes.length - directCount : 0;

  return (
    <div className="flex min-h-dvh flex-col overflow-x-hidden bg-[#08090c] text-[#f4f5f7] md:h-dvh md:overflow-hidden">
      <HeaderBar
        graph={graph}
        sourceLabel={sourceLabel}
        activeView={activeView}
        vulnCount={findings.length}
        hasScannedOsv={osvResult !== null}
        isScanningOsv={isScanningOsv}
        osvProgress={osvProgress}
        isEnrichingDepsDev={isEnrichingDepsDev}
        depsDevProgress={depsDevProgress}
        depsDevResult={depsDevResult}
        isAnalyzing={isAnalyzing}
        isFetchingGitHub={isFetchingGitHub}
        networkEntries={networkEntries}
        onClearNetworkLog={() => setNetworkEntries([])}
        onReturnWelcome={handleReturnWelcome}
        onOpenCommandPalette={() => {
          setIsShortcutsOpen(false);
          setIsPaletteOpen(true);
        }}
        onNavigateView={handleNavigateView}
        onFileSelected={handleFileSelected}
        onLoadDemo={handleLoadDemo}
        onLoadGitHub={handleLoadGitHub}
        onStartOsvScan={handleStartOsvScan}
        onAbortOsvScan={handleAbortOsvScan}
        onStartDepsDevEnrich={handleStartDepsDevEnrich}
        onAbortDepsDevEnrich={handleAbortDepsDevEnrich}
        onDownloadSbom={handleDownloadSbom}
        onDownloadVex={handleDownloadVex}
      />

      {/* Slim Hairline Notification Strip (when inside workbench or diff) */}
      {!isWelcomeVisible &&
        (activeError ||
          osvError ||
          depsDevError ||
          showParseWarnings ||
          (osvResult && osvResult.warnings.length > 0) ||
          (depsDevResult && depsDevResult.warnings.length > 0)) && (
          <div className="shrink-0 space-y-1.5 border-b border-white/[0.08] bg-[#0d0f14] px-3 py-2 sm:px-4">
            {activeError && (
              <ErrorBanner
                title="Lockfile Load Error"
                message={activeError}
                tone="error"
                onDismiss={() => {
                  setInputError(null);
                  clearWorkerError();
                }}
              />
            )}
            {osvError && (
              <ErrorBanner
                title="OSV.dev Notice"
                message={osvError}
                tone="error"
                onDismiss={() => setOsvError(null)}
              />
            )}
            {depsDevError && (
              <ErrorBanner
                title="deps.dev Notice"
                message={depsDevError}
                tone="error"
                onDismiss={() => setDepsDevError(null)}
              />
            )}
            {showParseWarnings && graph && (
              <ErrorBanner
                title={`Parser Notices (${graph.parseWarnings.length})`}
                message={
                  graph.parseWarnings.slice(0, 3).join(' · ') +
                  (graph.parseWarnings.length > 3
                    ? ` (+${graph.parseWarnings.length - 3} more)`
                    : '')
                }
                tone="warning"
                onDismiss={() =>
                  setDismissedParseWarningsFor(sourceLabel ?? '__active__')
                }
              />
            )}
            {!isScanningOsv &&
              osvResult &&
              osvResult.warnings.length > 0 && (
                <ErrorBanner
                  title="OSV.dev Warnings"
                  message={osvResult.warnings.slice(0, 3).join(' · ')}
                  tone="warning"
                />
              )}
            {!isEnrichingDepsDev &&
              depsDevResult &&
              depsDevResult.warnings.length > 0 && (
                <ErrorBanner
                  title={`deps.dev Notices (${depsDevResult.warnings.length})`}
                  message={
                    depsDevResult.warnings.slice(0, 2).join(' · ') +
                    (depsDevResult.warnings.length > 2
                      ? ` (+${depsDevResult.warnings.length - 2} more)`
                      : '')
                  }
                  tone="warning"
                />
              )}
          </div>
        )}

      {/* Main Spatial Area */}
      {isWelcomeVisible ? (
        <main className="flex-1 overflow-y-auto overflow-x-hidden">
          <WelcomeStage
            isAnalyzing={isAnalyzing}
            isFetchingGitHub={isFetchingGitHub}
            errorMessage={activeError}
            onDismissError={() => {
              setInputError(null);
              clearWorkerError();
            }}
            onFileSelected={handleFileSelected}
            onLoadDemo={handleLoadDemo}
            onLoadGitHub={handleLoadGitHub}
            onOpenDiffDemo={handleOpenDiffDemo}
            onOpenCommandPalette={() => setIsPaletteOpen(true)}
          />
        </main>
      ) : (
        <div className="flex min-h-0 min-w-0 flex-1 flex-col md:flex-row md:overflow-hidden">
          {/* Desktop Left 56px Slim Activity Rail */}
          <aside
            aria-label="Workbench Views"
            className="hidden w-14 shrink-0 flex-col items-center justify-between border-r border-white/[0.08] bg-[#0d0f14] py-2 md:flex"
          >
            <nav className="flex w-full flex-col items-center gap-1">
              {RAIL_ITEMS.map((item) => {
                const isActive = activeView === item.id;
                const isDisabled = item.requiresGraph && !graph;
                const Icon =
                  item.id === 'graph'
                    ? Network
                    : item.id === 'table'
                      ? Table2
                      : item.id === 'bsi'
                        ? ShieldCheck
                        : item.id === 'studio'
                          ? FileCode2
                          : GitCompareArrows;

                const hasVulnBadge =
                  (item.id === 'graph' || item.id === 'table') &&
                  findings.length > 0;
                const hasBsiReady =
                  item.id === 'bsi' && auditReport && auditReport.overallScore >= 80;

                return (
                  <button
                    key={item.id}
                    type="button"
                    disabled={isDisabled}
                    onClick={() => handleNavigateView(item.id)}
                    title={`${item.label} (${item.shortcut})`}
                    aria-label={item.label}
                    aria-current={isActive ? 'page' : undefined}
                    className={`group relative flex h-10 w-11 items-center justify-center rounded-md transition ${
                      isActive
                        ? 'bg-[#181c26] text-[#f4f5f7]'
                        : isDisabled
                          ? 'cursor-not-allowed text-[#6b7280]/40'
                          : 'text-[#9ca3af] hover:bg-white/[0.04] hover:text-[#f4f5f7]'
                    }`}
                  >
                    {isActive && (
                      <span
                        className="absolute left-0 top-2 bottom-2 w-0.5 rounded-r bg-[#2dd4bf]"
                        aria-hidden="true"
                      />
                    )}
                    <Icon className="h-[18px] w-[18px]" />
                    {hasVulnBadge && (
                      <span
                        className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-[#f43f5e]"
                        aria-hidden="true"
                      />
                    )}
                    {hasBsiReady && (
                      <span
                        className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-[#2dd4bf]"
                        aria-hidden="true"
                      />
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="flex w-full flex-col items-center gap-1 border-t border-white/[0.08] pt-2">
              <button
                type="button"
                onClick={() => setIsShortcutsOpen(true)}
                title="Keyboard Shortcuts (?)"
                aria-label="Keyboard Shortcuts"
                className="flex h-9 w-10 items-center justify-center rounded-md text-[#9ca3af] transition hover:bg-white/[0.04] hover:text-[#f4f5f7]"
              >
                <Keyboard className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={handleReturnWelcome}
                title="Return to Welcome Stage & Load Lockfile"
                aria-label="Return to Welcome Stage"
                className="flex h-9 w-10 items-center justify-center rounded-md text-[#9ca3af] transition hover:bg-white/[0.04] hover:text-[#f4f5f7]"
              >
                <UploadCloud className="h-4 w-4" />
              </button>
            </div>
          </aside>

          {/* Mobile Compact 5-View Switcher (<md) */}
          <nav
            aria-label="Mobile View Switcher"
            className="grid shrink-0 grid-cols-5 border-b border-white/[0.08] bg-[#0d0f14] px-1 py-1 md:hidden"
          >
            {RAIL_ITEMS.map((item) => {
              const isActive = activeView === item.id;
              const isDisabled = item.requiresGraph && !graph;
              const Icon =
                item.id === 'graph'
                  ? Network
                  : item.id === 'table'
                    ? Table2
                    : item.id === 'bsi'
                      ? ShieldCheck
                      : item.id === 'studio'
                        ? FileCode2
                        : GitCompareArrows;

              return (
                <button
                  key={item.id}
                  type="button"
                  disabled={isDisabled}
                  onClick={() => handleNavigateView(item.id)}
                  className={`flex flex-col items-center justify-center gap-0.5 rounded py-1 text-[10px] font-medium transition ${
                    isActive
                      ? 'bg-[#181c26] text-[#2dd4bf]'
                      : isDisabled
                        ? 'cursor-not-allowed text-[#6b7280]/40'
                        : 'text-[#9ca3af] hover:text-[#f4f5f7]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span className="truncate">{item.shortLabel}</span>
                </button>
              );
            })}
          </nav>

          {/* Center Primary Workspace + Docked Right Inspector */}
          <main className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
            {activeView === 'diff' ? (
              <div className="h-full w-full min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-5">
                <DiffView
                  activeGraph={graph}
                  activeRawContent={activeRawContent}
                  activeFilename={activeFilename}
                  autoLoadDemoToken={autoLoadDiffDemoToken}
                />
              </div>
            ) : (
              graph &&
              metrics &&
              auditReport && (
                <>
                  {activeView === 'graph' && (
                    <div className="h-[540px] min-w-0 flex-1 overflow-hidden md:h-full">
                      <SupplyChainGraph
                        graph={graph}
                        metrics={metrics}
                        findings={findings}
                        selectedNodeId={selectedNodeId}
                        focusRequestNonce={focusRequestNonce}
                        onSelectNode={(nodeId) =>
                          handleSelectNode(nodeId, false)
                        }
                      />
                    </div>
                  )}

                  {activeView === 'table' && (
                    <div className="h-full min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-5">
                      <PackagesTable
                        graph={graph}
                        metrics={metrics}
                        findings={findings}
                        selectedNodeId={selectedNodeId}
                        onSelectNode={(nodeId) =>
                          handleSelectNode(nodeId, false)
                        }
                        onFocusNodeInGraph={handleFocusNodeInGraph}
                      />
                    </div>
                  )}

                  {activeView === 'bsi' && (
                    <div className="h-full min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-5">
                      <BsiAuditPanel
                        graph={graph}
                        report={auditReport}
                        findings={findings}
                        sbomCreator={sbomCreator}
                        onChangeSbomCreator={setSbomCreator}
                        isEnrichingDepsDev={isEnrichingDepsDev}
                        depsDevProgress={depsDevProgress}
                        depsDevResult={depsDevResult}
                        onTriggerDepsDevEnrich={handleStartDepsDevEnrich}
                        onAbortDepsDevEnrich={handleAbortDepsDevEnrich}
                        onOpenStudio={() => setActiveView('studio')}
                        onDownloadSbom={handleDownloadSbom}
                        onDownloadVex={handleDownloadVex}
                      />
                    </div>
                  )}

                  {activeView === 'studio' && (
                    <div className="h-full min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-5">
                      <SbomVexStudio
                        graph={graph}
                        findings={findings}
                        sbomCreator={sbomCreator}
                        onChangeSbomCreator={setSbomCreator}
                        onDownloadSbom={handleDownloadSbom}
                        onDownloadVex={handleDownloadVex}
                        onNotify={pushToast}
                      />
                    </div>
                  )}

                  {(activeView === 'graph' || activeView === 'table') && (
                    <NodeInspectorDrawer
                      graph={graph}
                      metrics={metrics}
                      findings={findings}
                      selectedNodeId={selectedNodeId}
                      onSelectNode={(nodeId, flyToGraph) =>
                        handleSelectNode(nodeId, flyToGraph)
                      }
                      onClose={() => setSelectedNodeId(null)}
                      onNotify={pushToast}
                    />
                  )}
                </>
              )
            )}
          </main>
        </div>
      )}

      {/* Slim 28px Bottom IDE Status Bar (desktop) */}
      <footer className="hidden h-7 shrink-0 items-center justify-between border-t border-white/[0.08] bg-[#0d0f14] px-3.5 font-mono text-[11px] text-[#9ca3af] md:flex tabular">
        <div className="flex min-w-0 items-center gap-3">
          {graph && metrics && auditReport ? (
            <>
              <span className="inline-flex items-center gap-1.5 text-[#f4f5f7]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#2dd4bf]" />
                {graph.format}
              </span>
              <span className="text-white/[0.15]">|</span>
              <span>
                {graph.nodes.length} pkgs · {directCount} direct ·{' '}
                {transitiveCount} transitive
              </span>
              <span className="text-white/[0.15]">|</span>
              <span>max depth D{metrics.maxDepth}</span>
              <span className="text-white/[0.15]">|</span>
              <span>{metrics.duplicatePackages.length} dupes</span>
              <span className="text-white/[0.15]">|</span>
              <span
                className={
                  auditReport.overallScore >= 80
                    ? 'text-[#34d399]'
                    : 'text-[#fde047]'
                }
              >
                BSI {auditReport.overallScore}%
              </span>
              <span className="text-white/[0.15]">|</span>
              <span
                className={
                  osvResult
                    ? findings.length > 0
                      ? 'text-[#fda4af]'
                      : 'text-[#34d399]'
                    : 'text-[#6b7280]'
                }
              >
                {osvResult
                  ? `OSV: ${findings.length} finding${findings.length === 1 ? '' : 's'}`
                  : 'OSV: not scanned'}
              </span>
            </>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-[#9ca3af]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#34d399]" />
              {activeView === 'diff'
                ? 'PR Lockfile Diff · Local Web Worker ready'
                : 'Local-first sandbox · Zero automatic outbound network calls'}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-3 text-[#6b7280]">
          <button
            type="button"
            onClick={() => setIsPaletteOpen(true)}
            className="transition hover:text-[#f4f5f7]"
          >
            ⌘K Palette
          </button>
          <span>·</span>
          <button
            type="button"
            onClick={() => setIsShortcutsOpen(true)}
            className="transition hover:text-[#f4f5f7]"
          >
            ? Shortcuts
          </button>
        </div>
      </footer>

      {/* Global Window Drag-and-Drop Precision Reticle */}
      {isWindowDragging && (
        <div
          aria-hidden="true"
          className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-[#08090c]/85 p-6 backdrop-blur-md"
        >
          <div className="animate-lp-fade-up flex max-w-md flex-col items-center gap-3 rounded-xl border border-dashed border-[#2dd4bf]/60 bg-[#12151c]/95 px-8 py-7 text-center shadow-2xl">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#2dd4bf]/30 bg-[#2dd4bf]/10 text-[#2dd4bf]">
              <UploadCloud className="h-5 w-5" />
            </div>
            <p className="font-display text-sm font-semibold text-[#f4f5f7]">
              Drop package-lock.json, pnpm-lock.yaml, or Cargo.lock
            </p>
            <p className="font-mono text-[11px] text-[#9ca3af]">
              100% Local Web Worker Parse · Zero bytes uploaded
            </p>
          </div>
        </div>
      )}

      {/* Global ⌘K Command Palette */}
      <CommandPalette
        isOpen={isPaletteOpen}
        onClose={() => setIsPaletteOpen(false)}
        graph={graph}
        findings={findings}
        activeView={activeView}
        onNavigateView={handleNavigateView}
        onSelectNode={(nodeId, focusInGraph) =>
          handleSelectNode(nodeId, focusInGraph)
        }
        onLoadDemo={handleLoadDemo}
        onTriggerOsvScan={handleStartOsvScan}
        onTriggerDepsDevEnrich={handleStartDepsDevEnrich}
        onDownloadSbom={handleDownloadSbom}
        onDownloadVex={handleDownloadVex}
        onOpenDiffDemo={handleOpenDiffDemo}
        onOpenShortcuts={() => {
          setIsPaletteOpen(false);
          setIsShortcutsOpen(true);
        }}
      />

      {/* Keyboard Shortcuts Modal */}
      <ShortcutsModal
        isOpen={isShortcutsOpen}
        onClose={() => setIsShortcutsOpen(false)}
      />

      {/* Floating Toast Stack */}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
