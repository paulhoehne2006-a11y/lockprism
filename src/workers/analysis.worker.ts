import { parseLockfile } from '../core/parsers/detectAndParse';
import { enrichGraphWithMetrics } from '../core/graph/graphMetrics';
import { auditBsiCompliance } from '../core/compliance/bsiAuditor';
import type { WorkerRequest, WorkerResponse } from './workerTypes';

const workerScope = globalThis as unknown as {
  onmessage: ((ev: MessageEvent<WorkerRequest>) => void) | null;
  postMessage: (msg: WorkerResponse) => void;
};

function formatWorkerError(err: unknown): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  if (typeof err === 'string' && err.trim().length > 0) {
    return err;
  }
  return 'An unexpected error occurred while analyzing the lockfile.';
}

workerScope.onmessage = (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;

  try {
    if (req.type === 'analyze') {
      const parsed = parseLockfile(req.content, req.filename);
      const { graph, metrics } = enrichGraphWithMetrics(parsed);
      const auditReport = auditBsiCompliance(graph, {
        creator: req.sbomCreator,
      });

      workerScope.postMessage({
        type: 'analyzed',
        requestId: req.requestId,
        graph,
        metrics,
        auditReport,
      });
      return;
    }

    if (req.type === 'reaudit') {
      const auditReport = auditBsiCompliance(req.graph, {
        creator: req.sbomCreator,
      });

      workerScope.postMessage({
        type: 'reaudited',
        requestId: req.requestId,
        auditReport,
      });
    }
  } catch (err) {
    workerScope.postMessage({
      type: 'error',
      requestId: req.requestId,
      message: formatWorkerError(err),
    });
  }
};
