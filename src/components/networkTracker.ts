export type NetworkAuditPurpose =
  | 'osv-querybatch'
  | 'osv-vuln'
  | 'deps-dev'
  | 'github-raw'
  | 'github-api'
  | 'github-auth'
  | 'other';

export interface TrackedFetchOptions {
  /** Exact origin (e.g. `https://lockprism-auth.example.workers.dev`) of the configured auth worker. */
  authWorkerOrigin?: string;
}

export interface NetworkAuditEntry {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  host: string;
  pathname: string;
  purpose: NetworkAuditPurpose;
  status: number | 'aborted' | 'error';
  durationMs: number;
  payloadBytesSent: number;
  note: string;
}

const utf8Encoder = new TextEncoder();

function resolveUrlString(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function resolveMethod(input: RequestInfo | URL, init?: RequestInit): string {
  if (init?.method) return init.method.toUpperCase();
  if (typeof input !== 'string' && !(input instanceof URL) && input.method) {
    return input.method.toUpperCase();
  }
  return 'GET';
}

function measurePayloadBytes(init?: RequestInit): number {
  const body = init?.body;
  if (body == null) return 0;
  if (typeof body === 'string') {
    return utf8Encoder.encode(body).byteLength;
  }
  if (body instanceof ArrayBuffer) {
    return body.byteLength;
  }
  if (ArrayBuffer.isView(body)) {
    return body.byteLength;
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    return body.size;
  }
  return 0;
}

function normalizeOrigin(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    return new URL(raw).origin.toLowerCase();
  } catch {
    return null;
  }
}

function classifyPurpose(
  origin: string,
  host: string,
  pathname: string,
  authWorkerOrigin: string | null,
): NetworkAuditPurpose {
  if (authWorkerOrigin && origin === authWorkerOrigin) {
    return 'github-auth';
  }
  if (host === 'api.osv.dev') {
    if (pathname.startsWith('/v1/querybatch')) return 'osv-querybatch';
    if (pathname.startsWith('/v1/vulns')) return 'osv-vuln';
  }
  if (host === 'api.deps.dev') {
    return 'deps-dev';
  }
  if (host === 'raw.githubusercontent.com') {
    return 'github-raw';
  }
  if (host === 'api.github.com') {
    return 'github-api';
  }
  return 'other';
}

function buildAuditNote(
  purpose: NetworkAuditPurpose,
  host: string,
  pathname: string,
  init?: RequestInit,
): string {
  switch (purpose) {
    case 'osv-querybatch': {
      let purlCount: number | null = null;
      if (typeof init?.body === 'string') {
        try {
          const parsed = JSON.parse(init.body) as { queries?: unknown };
          if (Array.isArray(parsed.queries)) {
            purlCount = parsed.queries.length;
          }
        } catch {
          // Ignore non-JSON body
        }
      }
      if (purlCount !== null) {
        return `Queried ${purlCount} PURL${purlCount === 1 ? '' : 's'} (0 raw lockfile bytes)`;
      }
      return 'Queried OSV batch PURLs (0 raw lockfile bytes)';
    }
    case 'osv-vuln': {
      const segments = pathname.split('/').filter(Boolean);
      const vulnId = segments[segments.length - 1];
      return vulnId
        ? `Fetched advisory detail (${decodeURIComponent(vulnId)})`
        : 'Fetched advisory detail';
    }
    case 'deps-dev': {
      return 'Fetched SPDX/repo metadata';
    }
    case 'github-raw': {
      const segments = pathname.split('/').filter(Boolean);
      const file = segments[segments.length - 1];
      return file
        ? `Fetched public raw lockfile (${file})`
        : 'Fetched public raw lockfile';
    }
    case 'github-api':
      return 'GitHub API (token, read-only)';
    case 'github-auth':
      return 'GitHub login code exchange';
    case 'other':
    default:
      return `Outbound request to ${host || 'unknown host'}`;
  }
}

function makeEntryId(): string {
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.randomUUID === 'function'
  ) {
    return crypto.randomUUID();
  }
  return `net-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

function nowMs(): number {
  if (
    typeof performance !== 'undefined' &&
    typeof performance.now === 'function'
  ) {
    return performance.now();
  }
  return Date.now();
}

export function createTrackedFetch(
  onEntry: (entry: NetworkAuditEntry) => void,
  baseFetch?: typeof fetch,
  options?: TrackedFetchOptions,
): typeof fetch {
  const resolvedFetch: typeof fetch =
    baseFetch ??
    ((input: RequestInfo | URL, init?: RequestInit) =>
      globalThis.fetch(input, init));
  const authWorkerOrigin = normalizeOrigin(options?.authWorkerOrigin);

  return async function trackedFetch(
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    const url = resolveUrlString(input);
    const method = resolveMethod(input, init);
    const payloadBytesSent = measurePayloadBytes(init);

    let requestOrigin = '';
    let host = '';
    let pathname = url;
    try {
      const origin =
        typeof window !== 'undefined' ? window.location.origin : 'http://localhost';
      const parsed = new URL(url, origin);
      requestOrigin = parsed.origin.toLowerCase();
      host = parsed.hostname.toLowerCase();
      pathname = parsed.pathname;
    } catch {
      // Keep fallback pathname
    }

    const purpose = classifyPurpose(requestOrigin, host, pathname, authWorkerOrigin);
    const note = buildAuditNote(purpose, host, pathname, init);
    const start = nowMs();

    const emit = (status: number | 'aborted' | 'error') => {
      const durationMs = Math.max(0, Math.round(nowMs() - start));
      try {
        onEntry({
          id: makeEntryId(),
          timestamp: new Date().toISOString(),
          method,
          url,
          host,
          pathname,
          purpose,
          status,
          durationMs,
          payloadBytesSent,
          note,
        });
      } catch {
        // Never let telemetry callback break fetch semantics
      }
    };

    try {
      const response = await resolvedFetch(input, init);
      emit(response.status);
      return response;
    } catch (err) {
      const isAbort =
        Boolean(init?.signal?.aborted) ||
        (err instanceof Error && err.name === 'AbortError');
      emit(isAbort ? 'aborted' : 'error');
      throw err;
    }
  };
}
