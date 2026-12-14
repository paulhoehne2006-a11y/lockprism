import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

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

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss(), strictProductionCsp()],
  worker: {
    format: 'es',
  },
});
