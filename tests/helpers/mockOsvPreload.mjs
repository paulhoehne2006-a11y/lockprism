/**
 * Test-only Node `--import` preload helper for offline deterministic CLI `--osv` tests.
 * Intercepts `https://api.osv.dev/v1/*` requests inside the spawned CLI child process
 * without modifying any production source files.
 */

const originalFetch = globalThis.fetch;

const MOCK_VULN_ID = 'GHSA-p6mc-m468-83gw';
const MOCK_VULN_RECORD = {
  id: MOCK_VULN_ID,
  aliases: ['CVE-2020-8203'],
  summary: 'Prototype Pollution in lodash',
  published: '2020-07-15T19:15:00Z',
  modified: '2024-01-01T00:00:00Z',
  severity: [
    {
      type: 'CVSS_V3',
      score: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H', // 7.4 HIGH
    },
  ],
  affected: [
    {
      package: { name: 'lodash', ecosystem: 'npm' },
      ranges: [
        {
          type: 'SEMVER',
          events: [{ introduced: '0' }, { fixed: '4.17.19' }],
        },
      ],
    },
  ],
  references: [
    {
      type: 'ADVISORY',
      url: 'https://github.com/advisories/GHSA-p6mc-m468-83gw',
    },
  ],
};

globalThis.fetch = async (input, init) => {
  const url =
    typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : input.url;

  if (url === 'https://api.osv.dev/v1/querybatch') {
    const body = JSON.parse(String(init?.body ?? '{}'));
    const queries = Array.isArray(body.queries) ? body.queries : [];
    const results = queries.map((q) => {
      const purl = q?.package?.purl ?? '';
      if (purl === 'pkg:npm/lodash@4.17.15') {
        return { vulns: [{ id: MOCK_VULN_ID }] };
      }
      return {};
    });

    return new Response(JSON.stringify({ results }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }

  if (url === `https://api.osv.dev/v1/vulns/${encodeURIComponent(MOCK_VULN_ID)}`) {
    return new Response(JSON.stringify(MOCK_VULN_RECORD), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }

  return originalFetch(input, init);
};
