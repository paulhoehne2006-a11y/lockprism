import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  BsiAuditReport,
  DependencyGraph,
  GraphMetrics,
} from '../core/types';
import type {
  WorkerPayload,
  WorkerRequest,
  WorkerResponse,
} from './workerTypes';

export interface AnalysisOutput {
  graph: DependencyGraph;
  metrics: GraphMetrics;
  auditReport: BsiAuditReport;
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (reason?: unknown) => void;
}

export function useAnalysisWorker() {
  const workerRef = useRef<Worker | null>(null);
  const requestIdRef = useRef(0);
  const pendingRef = useRef<Map<number, PendingRequest>>(new Map());
  const activeAnalyzeCountRef = useRef(0);

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [workerError, setWorkerError] = useState<string | null>(null);

  useEffect(() => {
    const worker = new Worker(
      new URL('./analysis.worker.ts', import.meta.url),
      { type: 'module' },
    );
    workerRef.current = worker;

    worker.onmessage = (ev: MessageEvent<WorkerResponse>) => {
      const msg = ev.data;
      const pending = pendingRef.current.get(msg.requestId);
      if (!pending) return;

      pendingRef.current.delete(msg.requestId);
      if (activeAnalyzeCountRef.current > 0) {
        activeAnalyzeCountRef.current -= 1;
      }
      if (activeAnalyzeCountRef.current === 0) {
        setIsAnalyzing(false);
      }

      if (msg.type === 'error') {
        pending.reject(new Error(msg.message));
        return;
      }

      if (msg.type === 'analyzed') {
        pending.resolve({
          graph: msg.graph,
          metrics: msg.metrics,
          auditReport: msg.auditReport,
        } satisfies AnalysisOutput);
        return;
      }

      if (msg.type === 'reaudited') {
        pending.resolve(msg.auditReport);
      }
    };

    worker.onerror = (ev: ErrorEvent) => {
      const message =
        ev.message || 'Analysis Web Worker encountered an unexpected error.';
      setWorkerError(message);
      setIsAnalyzing(false);
      activeAnalyzeCountRef.current = 0;

      for (const [, pending] of pendingRef.current) {
        pending.reject(new Error(message));
      }
      pendingRef.current.clear();
    };

    return () => {
      for (const [, pending] of pendingRef.current) {
        pending.reject(new Error('Analysis worker terminated.'));
      }
      pendingRef.current.clear();
      worker.terminate();
      workerRef.current = null;
    };
  }, []);

  const postToWorker = useCallback(<T,>(
    payload: WorkerPayload,
    trackLoading: boolean,
  ): Promise<T> => {
    const worker = workerRef.current;
    if (!worker) {
      return Promise.reject(new Error('Analysis Web Worker is not initialized.'));
    }

    const requestId = ++requestIdRef.current;
    if (trackLoading) {
      activeAnalyzeCountRef.current += 1;
      setIsAnalyzing(true);
      setWorkerError(null);
    }

    return new Promise<T>((resolve, reject) => {
      pendingRef.current.set(requestId, {
        resolve: resolve as (value: unknown) => void,
        reject,
      });
      worker.postMessage({ ...payload, requestId } as WorkerRequest);
    });
  }, []);

  const analyzeLockfile = useCallback(
    (
      content: string,
      filename?: string,
      sbomCreator?: string,
    ): Promise<AnalysisOutput> => {
      return postToWorker<AnalysisOutput>(
        {
          type: 'analyze',
          content,
          filename,
          sbomCreator,
        },
        true,
      );
    },
    [postToWorker],
  );

  const reauditGraph = useCallback(
    (graph: DependencyGraph, sbomCreator?: string): Promise<BsiAuditReport> => {
      return postToWorker<BsiAuditReport>(
        {
          type: 'reaudit',
          graph,
          sbomCreator,
        },
        false,
      );
    },
    [postToWorker],
  );

  const clearWorkerError = useCallback(() => {
    setWorkerError(null);
  }, []);

  return {
    isAnalyzing,
    workerError,
    analyzeLockfile,
    reauditGraph,
    clearWorkerError,
  };
}
