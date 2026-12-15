/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_GITHUB_APP_CLIENT_ID?: string;
  readonly VITE_GITHUB_APP_SLUG?: string;
  readonly VITE_AUTH_WORKER_URL?: string;
  readonly VITE_AUTH_WORKER_ORIGIN?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
