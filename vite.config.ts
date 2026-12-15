import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const CSP_WORKER_PLACEHOLDER_RE = /\s*%VITE_AUTH_WORKER_ORIGIN%/g;

/**
 * The production bundle contains no inline scripts, so `'unsafe-inline'` is removed from
 * `script-src` at build time. Dev mode keeps it because Vite/React Fast Refresh injects an inline
 * preamble script.
 */
export function stripScriptUnsafeInline(html: string): string {
  return html.replace(
    /(script-src\s[^;"]*?)\s+'unsafe-inline'/,
    (_match, prefix: string) => prefix,
  );
}

/**
 * Validates `VITE_AUTH_WORKER_ORIGIN` as a bare origin (or empty string when unset) so no path,
 * whitespace, or CSP directive separator can be injected into `index.html`.
 */
export function validateAuthWorkerOrigin(raw: string | undefined): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed) return '';
  if (/[\s;'"\\]/.test(trimmed)) {
    throw new Error(
      'Invalid VITE_AUTH_WORKER_ORIGIN: expected a bare origin without whitespace or CSP delimiters.',
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid VITE_AUTH_WORKER_ORIGIN: expected a valid bare origin URL.');
  }
  const isLocal =
    parsed.hostname.toLowerCase() === 'localhost' || parsed.hostname === '127.0.0.1';
  const protocolOk = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLocal);
  if (
    !protocolOk ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.origin !== trimmed
  ) {
    throw new Error(
      'Invalid VITE_AUTH_WORKER_ORIGIN: expected a bare https:// (or localhost http://) origin with no path, query, or trailing slash.',
    );
  }
  return parsed.origin;
}

export function injectAuthWorkerCspOrigin(html: string, origin: string): string {
  return html.replace(CSP_WORKER_PLACEHOLDER_RE, origin ? ` ${origin}` : '');
}

function authWorkerCspPlugin(origin: string): Plugin {
  return {
    name: 'lockprism-auth-worker-csp-origin',
    transformIndexHtml: {
      order: 'pre',
      handler(html) {
        return injectAuthWorkerCspOrigin(html, origin);
      },
    },
  };
}

function strictProductionCsp(): Plugin {
  return {
    name: 'lockprism-strict-production-csp',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler: stripScriptUnsafeInline,
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const rawOrigin = process.env.VITE_AUTH_WORKER_ORIGIN ?? env.VITE_AUTH_WORKER_ORIGIN;
  const authWorkerOrigin = validateAuthWorkerOrigin(rawOrigin);

  return {
    base: './',
    plugins: [
      authWorkerCspPlugin(authWorkerOrigin),
      react(),
      tailwindcss(),
      strictProductionCsp(),
    ],
    worker: {
      format: 'es',
    },
  };
});
