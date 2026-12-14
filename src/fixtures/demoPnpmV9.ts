export const DEMO_PNPM_V9_FILENAME = 'pnpm-lock.yaml';

export const DEMO_PNPM_V9_LOCKFILE = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:
  .:
    dependencies:
      react:
        specifier: ^19.1.0
        version: 19.1.0
      react-dom:
        specifier: ^19.1.0
        version: 19.1.0(react@19.1.0)
      zod:
        specifier: ^3.24.2
        version: 3.24.2
    devDependencies:
      vitest:
        specifier: ^3.1.3
        version: 3.1.3

packages:
  react@19.1.0:
    resolution: {integrity: sha512-p0XX/D10rgGtIaTShR7Vn5KVrWuW6aUZBgBe81cAUaX6KdjFONbRTRxVvK1i558V96e9q0YN83h0OaeKnviJPw==}
    license: MIT

  react-dom@19.1.0:
    resolution: {integrity: sha512-ReGDJvprPl2YfBKqkyoK3f9AohE9nf7Lf3865MrvoxVOROYRQYRPlQLzITlj/0eGRefn96lyh+a3ejEm2c51Uw==}
    license: MIT

  scheduler@0.25.0:
    resolution: {integrity: sha512-+xQ1x/ETXleGdha32UJG2pLf4y3cS04+LKafdczJnyi79RYK+8gRxpIX1dpsrEpxBhOMY3DgdlA731Ol/q1KEA==}
    license: MIT

  tinybench@2.9.0:
    resolution: {integrity: sha512-cAougRJC2h+ZAWEoP4ti68APPHmh29B4A5ZxI1yC7atRzsgh1HnGJ/QeAab5Hp3oYCQYWXxcES7Hg3nkbBpxug==}
    dev: true
    license: MIT

  vitest@3.1.3:
    resolution: {integrity: sha512-qRuMjHlg5uW1/hHtoSzvbXdVcSeM5E85PYxhC2HrvdIO0YEsifpVzaWHYZTuYhi4o7IR2fklYNpTHUL4LUtB3Q==}
    dev: true
    license: MIT

  zod@3.24.2:
    resolution: {integrity: sha512-65qsAUmAn6TMU24RatK7iHwhAY8KFRVUC1qvIgiBH13JCJPMxVXqEJoCR85eu/K8m+vYWCuMx+T8lBOLNJrFDQ==}
    license: MIT

snapshots:
  react@19.1.0: {}

  react-dom@19.1.0(react@19.1.0):
    dependencies:
      react: 19.1.0
      scheduler: 0.25.0

  scheduler@0.25.0: {}

  tinybench@2.9.0: {}

  vitest@3.1.3:
    dependencies:
      tinybench: 2.9.0

  zod@3.24.2: {}
`;
