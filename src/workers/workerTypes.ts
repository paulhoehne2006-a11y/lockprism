import type {
  BsiAuditReport,
  DependencyGraph,
  GraphMetrics,
} from '../core/types';

export type WorkerPayload =
  | {
      type: 'analyze';
      content: string;
      filename?: string;
      sbomCreator?: string;
    }
  | {
      type: 'reaudit';
      graph: DependencyGraph;
      sbomCreator?: string;
    };

export type WorkerRequest = WorkerPayload & {
  requestId: number;
};

export type WorkerResponse =
  | {
      type: 'analyzed';
      requestId: number;
      graph: DependencyGraph;
      metrics: GraphMetrics;
      auditReport: BsiAuditReport;
    }
  | {
      type: 'reaudited';
      requestId: number;
      auditReport: BsiAuditReport;
    }
  | {
      type: 'error';
      requestId: number;
      message: string;
    };
