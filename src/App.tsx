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
import { buildGitHubAppInstallUrl, type GitHubUser } from './core/github';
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
import { useT } from './i18n';
import { HeaderBar } from './components/HeaderBar';
import { WelcomeStage, type DemoKind } from './components/WelcomeStage';
import {
  CommandPalette,
  type WorkspaceViewId,
} from './components/CommandPalette';
import { ToastStack, type ToastItem } from './components/ToastStack';
import { ShortcutsModal } from './components/ShortcutsModal';
import {
  getGitHubAppConfig,
  useGitHubSession,
  type OAuthCallbackResult,
} from './components/useGitHubSession';
import { GitHubConnectDialog } from './components/GitHubConnectDialog';
import { GitHubRepoPicker } from './components/GitHubRepoPicker';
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
  const { t } = useT();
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
  const [isGitHubConnectOpen, setIsGitHubConnectOpen] = useState(false);
  const [openConnectWithToken, setOpenConnectWithToken] = useState(false);
  const [isGitHubPickerOpen, setIsGitHubPickerOpen] = useState(false);
  const openPickerAfterConnectRef = useRef(false);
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

  const railItems = useMemo<RailItem[]>(
    () => [
      {
        id: 'graph',
        label: t.views.graph,
        shortLabel: t.views.graphShort,
        shortcut: '1',
        requiresGraph: true,
      },
      {
        id: 'table',
        label: t.views.table,
        shortLabel: t.views.tableShort,
        shortcut: '2',
        requiresGraph: true,
      },
      {
        id: 'bsi',
        label: t.views.bsi,
        shortLabel: t.views.bsiShort,
        shortcut: '3',
        requiresGraph: true,
      },
      {
        id: 'studio',
        label: t.views.studio,
        shortLabel: t.views.studioShort,
        shortcut: '4',
        requiresGraph: true,
      },
      {
        id: 'diff',
        label: t.views.diff,
        shortLabel: t.views.diffShort,
        shortcut: '5',
        requiresGraph: false,
      },
    ],
    [t],
  );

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

  const githubAppConfig = useMemo(() => getGitHubAppConfig(), []);

  const trackedFetch = useMemo(
    () =>
      createTrackedFetch(
        (entry) => {
          setNetworkEntries((prev) => [entry, ...prev].slice(0, 100));
        },
        undefined,
        githubAppConfig
          ? { authWorkerOrigin: githubAppConfig.workerOrigin }
          : undefined,
      ),
    [githubAppConfig],
  );

  const handleGitHubOAuthResult = useCallback(
    (result: OAuthCallbackResult) => {
      if (result.ok) {
        pushToast(
          t.app.toasts.githubConnectedTitle(result.user.login),
          undefined,
          'success',
        );
        openPickerAfterConnectRef.current = false;
        setOpenConnectWithToken(false);
        setIsGitHubConnectOpen(false);
        setIsGitHubPickerOpen(true);
        return;
      }
      const errors = t.github.oauthErrors;
      switch (result.reason) {
        case 'access_denied':
          pushToast(errors.accessDeniedTitle, errors.accessDeniedDetail, 'warning');
          break;
        case 'state_mismatch':
          pushToast(errors.stateMismatchTitle, errors.stateMismatchDetail, 'warning');
          break;
        case 'exchange_failed':
          pushToast(errors.exchangeFailedTitle, errors.exchangeFailedDetail, 'danger');
          break;
        case 'oauth_error':
        default:
          pushToast(errors.genericTitle, errors.genericDetail, 'danger');
          break;
      }
    },
    [pushToast, t],
  );

  const github = useGitHubSession(trackedFetch, {
    onOAuthResult: handleGitHubOAuthResult,
  });
  const {
    disconnect: disconnectGitHub,
    isAppSession: isGitHubAppSession,
    startOAuthSignIn: startGitHubOAuth,
  } = github;

  const githubAppInstallUrl = useMemo(
    () =>
      isGitHubAppSession && githubAppConfig
        ? buildGitHubAppInstallUrl(githubAppConfig.slug)
        : null,
    [githubAppConfig, isGitHubAppSession],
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
          t.app.toasts.loadedTitle(
            result.graph.rootName,
            result.graph.rootVersion,
          ),
          t.app.toasts.loadedDetail(
            result.graph.nodes.length,
            result.graph.format,
          ),
          'success',
        );
      } catch (err) {
        const msg =
          err instanceof Error ? err.message : t.app.errors.parseFallback;
        setInputError(msg);
      }
    },
    [
      analyzeLockfile,
      clearWorkerError,
      pushToast,
      resetRemoteLookups,
      sbomCreator,
      t,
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
          t.app.errors.readFile(
            file.name,
            err instanceof Error ? err.message : undefined,
          ),
        );
      }
    },
    [runAnalysis, t],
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
          err instanceof Error ? err.message : t.app.errors.githubFallback;
        setInputError(msg);
      } finally {
        if (githubAbortRef.current === controller) {
          githubAbortRef.current = null;
        }
        setIsFetchingGitHub(false);
      }
    },
    [clearWorkerError, runAnalysis, t, trackedFetch],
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
          t.app.toasts.osvDoneTitle,
          t.app.toasts.osvDoneDetail(
            result.deduplicatedCount,
            result.queriedPurls,
          ),
          result.deduplicatedCount > 0 ? 'warning' : 'success',
        );
      }
    } catch (err) {
      if (controller.signal.aborted) {
        setOsvError(t.app.errors.osvAborted);
      } else {
        const msg =
          err instanceof Error ? err.message : t.app.errors.osvNetworkFallback;
        setOsvError(msg);
      }
    } finally {
      if (osvAbortRef.current === controller) {
        osvAbortRef.current = null;
      }
      setIsScanningOsv(false);
    }
  }, [graph, isScanningOsv, pushToast, t, trackedFetch]);

  const handleAbortOsvScan = useCallback(() => {
    osvAbortRef.current?.abort();
    osvAbortRef.current = null;
    setIsScanningOsv(false);
    setOsvError(t.app.errors.osvCancelled);
    pushToast(t.app.toasts.osvCancelledTitle, undefined, 'neutral');
  }, [pushToast, t]);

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
          t.app.toasts.depsDoneTitle,
          t.app.toasts.depsDoneDetail(
            result.enrichedCount,
            result.queriedCount,
          ),
          'success',
        );
      }
    } catch (err) {
      if (controller.signal.aborted) {
        setDepsDevError(t.app.errors.depsCancelled);
      } else {
        const msg =
          err instanceof Error
            ? err.message
            : t.app.errors.depsNetworkFallback;
        setDepsDevError(msg);
      }
    } finally {
      if (depsDevAbortRef.current === controller) {
        depsDevAbortRef.current = null;
      }
      setIsEnrichingDepsDev(false);
    }
  }, [graph, isEnrichingDepsDev, pushToast, sbomCreator, t, trackedFetch]);

  const handleAbortDepsDevEnrich = useCallback(() => {
    depsDevAbortRef.current?.abort();
    depsDevAbortRef.current = null;
    setIsEnrichingDepsDev(false);
    setDepsDevError(t.app.errors.depsCancelled);
    pushToast(t.app.toasts.depsCancelledTitle, undefined, 'neutral');
  }, [pushToast, t]);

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
      t.app.toasts.sbomDownloadedTitle,
      t.app.toasts.sbomDownloadedDetail(filename),
      'success',
    );
  }, [graph, pushToast, sbomCreator, sbomSerialNumber, t]);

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
      t.app.toasts.vexDownloadedTitle,
      t.app.toasts.vexDownloadedDetail(filename, findings.length),
      'success',
    );
  }, [findings, graph, pushToast, sbomCreator, sbomSerialNumber, t]);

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

  const handleOpenGitHub = useCallback(() => {
    setIsPaletteOpen(false);
    setIsShortcutsOpen(false);
    if (github.user && github.token) {
      setIsGitHubConnectOpen(false);
      setOpenConnectWithToken(false);
      setIsGitHubPickerOpen(true);
    } else {
      openPickerAfterConnectRef.current = true;
      setIsGitHubPickerOpen(false);
      setOpenConnectWithToken(false);
      setIsGitHubConnectOpen(true);
    }
  }, [github.token, github.user]);

  const handleOpenGitHubToken = useCallback(() => {
    setIsPaletteOpen(false);
    setIsShortcutsOpen(false);
    setIsGitHubPickerOpen(false);
    openPickerAfterConnectRef.current = true;
    setOpenConnectWithToken(true);
    setIsGitHubConnectOpen(true);
  }, []);

  const handleOpenGitHubPicker = useCallback(() => {
    setIsPaletteOpen(false);
    setIsShortcutsOpen(false);
    setIsGitHubConnectOpen(false);
    setOpenConnectWithToken(false);
    if (github.user && github.token) {
      setIsGitHubPickerOpen(true);
    } else {
      openPickerAfterConnectRef.current = true;
      setIsGitHubConnectOpen(true);
    }
  }, [github.token, github.user]);

  const handleOpenGitHubAccount = useCallback(() => {
    openPickerAfterConnectRef.current = false;
    setIsGitHubPickerOpen(false);
    setOpenConnectWithToken(false);
    setIsGitHubConnectOpen(true);
  }, []);

  const handleGitHubConnected = useCallback(
    (viewer: GitHubUser) => {
      pushToast(
        t.app.toasts.githubConnectedTitle(viewer.login),
        undefined,
        'success',
      );
      if (openPickerAfterConnectRef.current) {
        openPickerAfterConnectRef.current = false;
        setOpenConnectWithToken(false);
        setIsGitHubConnectOpen(false);
        setIsGitHubPickerOpen(true);
      }
    },
    [pushToast, t],
  );

  const handleDisconnectGitHub = useCallback(() => {
    openPickerAfterConnectRef.current = false;
    disconnectGitHub();
    setIsGitHubPickerOpen(false);
    setIsGitHubConnectOpen(false);
    setOpenConnectWithToken(false);
    pushToast(
      t.app.toasts.githubDisconnectedTitle,
      t.app.toasts.githubDisconnectedDetail,
      'neutral',
    );
  }, [disconnectGitHub, pushToast, t]);

  const handleGitHubUnauthorized = useCallback(() => {
    const expandToken = !isGitHubAppSession;
    disconnectGitHub();
    setIsGitHubPickerOpen(false);
    openPickerAfterConnectRef.current = true;
    setOpenConnectWithToken(expandToken);
    setIsGitHubConnectOpen(true);
  }, [disconnectGitHub, isGitHubAppSession]);

  const handleSelectGitHubLockfile = useCallback(
    (content: string, filename: string, label: string) => {
      setIsGitHubPickerOpen(false);
      void runAnalysis(content, filename, label);
    },
    [runAnalysis],
  );

  // Global keyboard shortcuts (⌘K/Ctrl+K, 1-5, ?, Escape)
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setIsShortcutsOpen(false);
        setIsGitHubConnectOpen(false);
        setIsGitHubPickerOpen(false);
        setIsPaletteOpen((prev) => !prev);
        return;
      }

      if (event.key === 'Escape') {
        if (isGitHubPickerOpen) {
          setIsGitHubPickerOpen(false);
          return;
        }
        if (isGitHubConnectOpen) {
          setIsGitHubConnectOpen(false);
          return;
        }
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
      if (isGitHubConnectOpen || isGitHubPickerOpen) return;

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
  }, [
    graph,
    isGitHubConnectOpen,
    isGitHubPickerOpen,
    isPaletteOpen,
    isShortcutsOpen,
    selectedNodeId,
  ]);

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
    <div className="flex min-h-dvh flex-col overflow-x-hidden bg-[#090a0d] text-[#f3f4f6] md:h-dvh md:overflow-hidden">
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
        authWorkerHost={githubAppConfig?.workerHost}
        onClearNetworkLog={() => setNetworkEntries([])}
        onReturnWelcome={handleReturnWelcome}
        onOpenCommandPalette={() => {
          setIsShortcutsOpen(false);
          setIsGitHubConnectOpen(false);
          setIsGitHubPickerOpen(false);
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
        githubUser={github.user}
        onOpenGitHubPicker={handleOpenGitHubPicker}
        onDisconnectGitHub={handleDisconnectGitHub}
        isGitHubOAuthEnabled={githubAppConfig !== null}
        isExchangingGitHubOAuth={github.isExchangingOAuth}
        onStartGitHubOAuth={() => void startGitHubOAuth()}
        githubAppInstallUrl={githubAppInstallUrl}
      />

      {/* Inline Notification Strip (workbench or diff) */}
      {!isWelcomeVisible &&
        (activeError ||
          osvError ||
          depsDevError ||
          showParseWarnings ||
          (osvResult && osvResult.warnings.length > 0) ||
          (depsDevResult && depsDevResult.warnings.length > 0)) && (
          <div className="shrink-0 space-y-1.5 border-b border-white/[0.08] bg-[#0e1015] px-3 py-2 sm:px-4">
            {activeError && (
              <ErrorBanner
                title={t.app.errors.loadTitle}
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
                title={t.app.errors.osvTitle}
                message={osvError}
                tone="error"
                onDismiss={() => setOsvError(null)}
              />
            )}
            {depsDevError && (
              <ErrorBanner
                title={t.app.errors.depsTitle}
                message={depsDevError}
                tone="error"
                onDismiss={() => setDepsDevError(null)}
              />
            )}
            {showParseWarnings && graph && (
              <ErrorBanner
                title={t.app.errors.parseWarningsTitle(
                  graph.parseWarnings.length,
                )}
                message={
                  graph.parseWarnings.slice(0, 3).join(' · ') +
                  (graph.parseWarnings.length > 3
                    ? ` (${t.common.moreCount(graph.parseWarnings.length - 3)})`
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
                  title={t.app.errors.osvWarningsTitle}
                  message={osvResult.warnings.slice(0, 3).join(' · ')}
                  tone="warning"
                />
              )}
            {!isEnrichingDepsDev &&
              depsDevResult &&
              depsDevResult.warnings.length > 0 && (
                <ErrorBanner
                  title={t.app.errors.depsNoticesTitle(
                    depsDevResult.warnings.length,
                  )}
                  message={
                    depsDevResult.warnings.slice(0, 2).join(' · ') +
                    (depsDevResult.warnings.length > 2
                      ? ` (${t.common.moreCount(depsDevResult.warnings.length - 2)})`
                      : '')
                  }
                  tone="warning"
                />
              )}
          </div>
        )}

      {/* Main Content */}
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
            githubUser={github.user}
            onOpenGitHub={handleOpenGitHub}
            isGitHubOAuthEnabled={githubAppConfig !== null}
            isExchangingGitHubOAuth={github.isExchangingOAuth}
            onStartGitHubOAuth={() => void startGitHubOAuth()}
            onOpenGitHubToken={handleOpenGitHubToken}
          />
        </main>
      ) : (
        <div className="flex min-h-0 min-w-0 flex-1 flex-col md:flex-row md:overflow-hidden">
          {/* Desktop Left Activity Rail */}
          <aside
            aria-label={t.app.railAria}
            className="hidden w-14 shrink-0 flex-col items-center justify-between border-r border-white/[0.08] bg-[#0e1015] py-2 md:flex"
          >
            <nav className="flex w-full flex-col items-center gap-1">
              {railItems.map((item) => {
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

                return (
                  <button
                    key={item.id}
                    type="button"
                    disabled={isDisabled}
                    onClick={() => handleNavigateView(item.id)}
                    title={`${item.label} (${item.shortcut})`}
                    aria-label={item.label}
                    aria-current={isActive ? 'page' : undefined}
                    className={`relative flex h-9 w-10 items-center justify-center rounded-[6px] transition ${
                      isActive
                        ? 'bg-[#191d26] text-[#f3f4f6]'
                        : isDisabled
                          ? 'cursor-not-allowed text-[#717887]/40'
                          : 'text-[#9ca3af] hover:bg-white/[0.04] hover:text-[#f3f4f6]'
                    }`}
                  >
                    {isActive && (
                      <span
                        className="absolute bottom-2 left-0 top-2 w-0.5 rounded-r bg-[#26b5a4]"
                        aria-hidden="true"
                      />
                    )}
                    <Icon className="h-[17px] w-[17px]" />
                    {hasVulnBadge && (
                      <span
                        className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-[#dc4c64]"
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
                title={t.app.shortcutsTitle}
                aria-label={t.app.shortcutsAria}
                className="flex h-9 w-10 items-center justify-center rounded-[6px] text-[#9ca3af] transition hover:bg-white/[0.04] hover:text-[#f3f4f6]"
              >
                <Keyboard className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={handleReturnWelcome}
                title={t.app.returnWelcomeTitle}
                aria-label={t.app.returnWelcomeAria}
                className="flex h-9 w-10 items-center justify-center rounded-[6px] text-[#9ca3af] transition hover:bg-white/[0.04] hover:text-[#f3f4f6]"
              >
                <UploadCloud className="h-4 w-4" />
              </button>
            </div>
          </aside>

          {/* Mobile 5-View Switcher */}
          <nav
            aria-label={t.app.mobileNavAria}
            className="grid shrink-0 grid-cols-5 border-b border-white/[0.08] bg-[#0e1015] px-1 py-1 md:hidden"
          >
            {railItems.map((item) => {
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
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex flex-col items-center justify-center gap-0.5 rounded-[6px] py-1 text-[10px] font-medium transition ${
                    isActive
                      ? 'bg-[#191d26] text-[#62d4c5]'
                      : isDisabled
                        ? 'cursor-not-allowed text-[#717887]/40'
                        : 'text-[#9ca3af] hover:text-[#f3f4f6]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span className="truncate">{item.shortLabel}</span>
                </button>
              );
            })}
          </nav>

          {/* Primary Workspace + Docked Right Inspector */}
          <main className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
            {activeView === 'diff' ? (
              <div className="h-full w-full min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-3 sm:p-4">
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
                    <div className="h-[calc(100dvh-6.25rem)] min-h-[420px] min-w-0 flex-1 overflow-hidden p-3 sm:p-4 md:h-full md:min-h-0">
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
                    <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-3 sm:p-4 md:h-full md:overflow-hidden">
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
                    <div className="h-[calc(100dvh-6.25rem)] min-h-[460px] min-w-0 flex-1 overflow-hidden p-3 sm:p-4 md:h-full md:min-h-0">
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

      {/* Desktop Bottom Status Bar */}
      <footer className="hidden h-7 shrink-0 items-center justify-between border-t border-white/[0.08] bg-[#0e1015] px-3.5 text-[11px] text-[#9ca3af] md:flex tabular">
        <div className="flex min-w-0 items-center gap-3">
          {graph && metrics && auditReport ? (
            <>
              <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-[#f3f4f6]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#26b5a4]" />
                {graph.format}
              </span>
              <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
              <span className="truncate">
                {t.app.statusBar.summary(
                  graph.nodes.length,
                  directCount,
                  transitiveCount,
                )}
              </span>
              <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
              <span>{t.app.statusBar.maxDepth(metrics.maxDepth)}</span>
              <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
              <span>
                {t.app.statusBar.duplicates(metrics.duplicatePackages.length)}
              </span>
              <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
              <span
                className={
                  auditReport.overallScore >= 80
                    ? 'text-[#62d4c5]'
                    : 'text-[#e8be6b]'
                }
              >
                {t.app.statusBar.bsiScore(auditReport.overallScore)}
              </span>
              <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
              <span
                className={
                  osvResult
                    ? findings.length > 0
                      ? 'text-[#f18f9f]'
                      : 'text-[#62d4c5]'
                    : 'text-[#717887]'
                }
              >
                {osvResult
                  ? t.app.statusBar.osvFindings(findings.length)
                  : t.app.statusBar.osvNotScanned}
              </span>
            </>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-[#9ca3af]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#26b5a4]" />
              {activeView === 'diff'
                ? t.app.statusBar.diffReady
                : t.app.statusBar.localReady}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-3 text-[#717887]">
          <button
            type="button"
            onClick={() => setIsPaletteOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-[4px] transition hover:text-[#f3f4f6]"
          >
            <kbd className="font-mono text-[10px] text-[#9ca3af]">⌘K</kbd>
            <span>{t.app.statusBar.palette}</span>
          </button>
          <span className="h-3 w-px bg-white/[0.1]" aria-hidden="true" />
          <button
            type="button"
            onClick={() => setIsShortcutsOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-[4px] transition hover:text-[#f3f4f6]"
          >
            <kbd className="font-mono text-[10px] text-[#9ca3af]">?</kbd>
            <span>{t.app.statusBar.shortcuts}</span>
          </button>
        </div>
      </footer>

      {/* Global Window Drag-and-Drop Overlay */}
      {isWindowDragging && (
        <div
          aria-hidden="true"
          className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-[#090a0d]/85 p-6 backdrop-blur-sm"
        >
          <div className="animate-lp-fade-up flex max-w-md flex-col items-center gap-3 rounded-[8px] border border-dashed border-[#26b5a4] bg-[#13161d] px-8 py-7 text-center shadow-xl shadow-black/60">
            <div className="flex h-10 w-10 items-center justify-center rounded-[6px] border border-white/[0.1] bg-[#0e1015] text-[#26b5a4]">
              <UploadCloud className="h-5 w-5" />
            </div>
            <p className="text-sm font-medium text-[#f3f4f6]">
              {t.app.dropOverlay.title}
            </p>
            <p className="text-xs text-[#9ca3af]">
              {t.app.dropOverlay.subtitle}
            </p>
          </div>
        </div>
      )}

      {/* Command Palette */}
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
        githubUser={github.user}
        onOpenGitHub={handleOpenGitHub}
      />

      {/* GitHub Connect & Repository Picker Modals */}
      <GitHubConnectDialog
        isOpen={isGitHubConnectOpen}
        onClose={() => {
          setIsGitHubConnectOpen(false);
          setOpenConnectWithToken(false);
        }}
        user={github.user}
        isConnecting={github.isConnecting}
        authError={github.authError}
        onClearAuthError={github.clearAuthError}
        onConnect={github.connect}
        onDisconnect={handleDisconnectGitHub}
        onConnected={handleGitHubConnected}
        onOpenRepoPicker={handleOpenGitHubPicker}
        isOAuthEnabled={githubAppConfig !== null}
        isExchangingOAuth={github.isExchangingOAuth}
        onStartOAuthSignIn={() => void startGitHubOAuth()}
        initialShowToken={openConnectWithToken}
        appInstallUrl={githubAppInstallUrl}
      />

      {github.user && github.token && (
        <GitHubRepoPicker
          isOpen={isGitHubPickerOpen}
          onClose={() => setIsGitHubPickerOpen(false)}
          token={github.token}
          user={github.user}
          fetchImpl={trackedFetch}
          repos={github.repos}
          hasLoadedRepos={github.hasLoadedRepos}
          isLoadingRepos={github.isLoadingRepos}
          reposError={github.reposError}
          onLoadRepos={github.loadViewerRepos}
          onSelectLockfile={handleSelectGitHubLockfile}
          onOpenAccount={handleOpenGitHubAccount}
          onDisconnect={handleDisconnectGitHub}
          onUnauthorized={handleGitHubUnauthorized}
          appSlug={githubAppConfig?.slug ?? null}
          isAppSession={isGitHubAppSession}
        />
      )}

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
