import { DEMO_NPM_VULNERABLE_LOCKFILE } from './demoNpmVulnerable';

// Demo-only fixture data (never used by src/core, src/workers, src/cli). Digests below are
// illustrative placeholders for the "PR head" demo and are NOT real package integrity values.
const PLACEHOLDER_SHA512_A =
  'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==';
const PLACEHOLDER_SHA512_B =
  'sha512-5K7R8K9P2Qm3T6W1X4Y7Z0A3B6C9D2E5F8G1H4J7K0L3M6N9P2Q5R8S1T4U7V0W3X6Y9Z2A5B8C1D4E7F0G1H==';

export function buildDemoPrHeadLockfile(): string {
  const doc = JSON.parse(DEMO_NPM_VULNERABLE_LOCKFILE) as {
    name: string;
    version: string;
    lockfileVersion: number;
    requires: boolean;
    packages: Record<string, Record<string, unknown>>;
  };

  const rootPkg = doc.packages[''];
  if (rootPkg && typeof rootPkg === 'object') {
    rootPkg['version'] = '1.5.0-pr.42';
    const deps = (rootPkg['dependencies'] ?? {}) as Record<string, string>;
    deps['compression'] = '^1.7.5';
    rootPkg['dependencies'] = deps;
  }
  doc.version = '1.5.0-pr.42';

  // Upgrade lodash 4.17.15 -> 4.17.21 (security fix)
  doc.packages['node_modules/lodash'] = {
    version: '4.17.21',
    resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
  };

  // Upgrade fast-uri 3.1.8 -> 3.1.9
  doc.packages['node_modules/fast-uri'] = {
    version: '3.1.9',
    resolved: 'https://registry.npmjs.org/fast-uri/-/fast-uri-3.1.9.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'BSD-3-Clause',
  };

  // Upgrade negotiator 0.6.3 -> 0.6.4 AND supply missing SHA-512 + SPDX license
  doc.packages['node_modules/negotiator'] = {
    version: '0.6.4',
    resolved: 'https://registry.npmjs.org/negotiator/-/negotiator-0.6.4.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
  };
  if (doc.packages['node_modules/accepts']) {
    doc.packages['node_modules/accepts']['dependencies'] = {
      negotiator: '0.6.4',
    };
  }

  // Upgrade make-dir 3.1.0 -> 4.0.0 and resolve nested semver@6.3.1 duplicate
  doc.packages['node_modules/make-dir'] = {
    version: '4.0.0',
    resolved: 'https://registry.npmjs.org/make-dir/-/make-dir-4.0.0.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
    dependencies: {
      semver: '^7.6.3',
    },
  };
  delete doc.packages['node_modules/make-dir/node_modules/semver'];

  // Downgrade dev dependency tinybench 2.9.0 -> 2.8.0
  doc.packages['node_modules/tinybench'] = {
    version: '2.8.0',
    resolved: 'https://registry.npmjs.org/tinybench/-/tinybench-2.8.0.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    dev: true,
    license: 'MIT',
  };
  if (doc.packages['node_modules/vitest']) {
    doc.packages['node_modules/vitest']['dependencies'] = {
      tinybench: '^2.8.0',
    };
  }

  // Add express -> nested ms@2.1.2 (introduces ms duplicate alongside debug -> ms@2.1.3)
  if (doc.packages['node_modules/express']) {
    doc.packages['node_modules/express']['dependencies'] = {
      accepts: '~1.3.8',
      ms: '2.1.2',
      semver: '^7.6.3',
    };
  }
  doc.packages['node_modules/express/node_modules/ms'] = {
    version: '2.1.2',
    resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.2.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };

  // Add new direct dep compression@1.7.5 -> debug@4.3.7 -> supports-color@9.4.0 -> has-flag@4.0.0 (depth 4)
  doc.packages['node_modules/compression'] = {
    version: '1.7.5',
    resolved: 'https://registry.npmjs.org/compression/-/compression-1.7.5.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      bytes: '3.1.2',
      debug: '^4.3.7',
    },
  };
  doc.packages['node_modules/bytes'] = {
    version: '3.1.2',
    resolved: 'https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };
  doc.packages['node_modules/debug'] = {
    version: '4.3.7',
    resolved: 'https://registry.npmjs.org/debug/-/debug-4.3.7.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      ms: '2.1.3',
      'supports-color': '^9.4.0',
    },
  };
  doc.packages['node_modules/ms'] = {
    version: '2.1.3',
    resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };
  doc.packages['node_modules/supports-color'] = {
    version: '9.4.0',
    resolved: 'https://registry.npmjs.org/supports-color/-/supports-color-9.4.0.tgz',
    integrity: PLACEHOLDER_SHA512_A,
    license: 'MIT',
    dependencies: {
      'has-flag': '^4.0.0',
    },
  };
  doc.packages['node_modules/has-flag'] = {
    version: '4.0.0',
    resolved: 'https://registry.npmjs.org/has-flag/-/has-flag-4.0.0.tgz',
    integrity: PLACEHOLDER_SHA512_B,
    license: 'MIT',
  };

  return JSON.stringify(doc, null, 2);
}
