import { describe, it, expect } from 'vitest';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import {
  loadOSVCache,
  saveOSVCache,
  getCVEs,
  queryOSV,
  queryOSVVersion,
  scanDependencies,
  scanDependenciesDetailed,
  countUniqueCVEs,
  groupCVEsBySeverity,
  getCVESummary,
  clearOSVCache,
  pruneOSVCache,
  getCacheStats,
  getOSVEcosystem,
  normalizeVersionForOSV,
  parseSeverity,
  parseVulnToCVEInfo,
  cvss3BaseScore,
  OSVRequestError,
  OSV_API_URL,
  type OSVCacheEntry,
  type OSVVuln,
  type FetchLike,
} from '../../src/core/cveScan.js';
import type { ProjectManifest, CVEInfo } from '../../src/core/index.js';
import { createTempDir } from '../helpers.js';

// ---------------------------------------------------------------------------
// Mock OSV server (no real network calls are made in this suite)
// ---------------------------------------------------------------------------

interface RecordedCall {
  url: string;
  body: {
    package: { name: string; ecosystem: string };
    version?: string;
    page_token?: string;
  };
  signal?: AbortSignal;
}

/**
 * Build a fake fetch backed by a map of `${ecosystem}:${name}@${version}` → vulns.
 * Unknown packages return `{}` like the real OSV API.
 */
function createMockOSV(
  db: Record<string, OSVVuln[]> = {},
  behaviour: { throwError?: boolean; status?: number; pages?: Record<string, OSVVuln[][]> } = {},
): { fetchFn: FetchLike; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];

  const fetchFn: FetchLike = async (url, init) => {
    const body = JSON.parse(init.body) as RecordedCall['body'];
    calls.push({ url, body, signal: init.signal });

    if (behaviour.throwError) {
      throw new Error('getaddrinfo ENOTFOUND api.osv.dev');
    }

    const status = behaviour.status ?? 200;
    const key = `${body.package.ecosystem}:${body.package.name}@${body.version ?? ''}`;

    let payload: Record<string, unknown> = {};
    const pages = behaviour.pages?.[key];
    if (pages) {
      const pageIndex = body.page_token ? Number(body.page_token) : 0;
      payload = { vulns: pages[pageIndex] };
      if (pageIndex + 1 < pages.length) payload['next_page_token'] = String(pageIndex + 1);
    } else if (db[key]) {
      payload = { vulns: db[key] };
    }

    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => payload,
    };
  };

  return { fetchFn, calls };
}

const EXPRESS_VULN: OSVVuln = {
  id: 'GHSA-rv95-896h-c2vc',
  summary: 'Express.js Open Redirect in malformed URLs',
  details: 'Long description...',
  aliases: ['CVE-2024-29041'],
  database_specific: { severity: 'MODERATE' },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N' }],
};

const LODASH_VULN: OSVVuln = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  aliases: ['CVE-2021-23337'],
  database_specific: { severity: 'HIGH' },
};

const REQUESTS_VULN: OSVVuln = {
  id: 'PYSEC-2023-74',
  details: 'Requests forwards proxy-authorization headers.\nMore text.',
  aliases: ['CVE-2023-32681', 'GHSA-j8r2-6x86-q33q'],
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N' }],
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

describe('getOSVEcosystem', () => {
  it('maps node to npm and python to PyPI', () => {
    expect(getOSVEcosystem('node')).toBe('npm');
    expect(getOSVEcosystem('python')).toBe('PyPI');
  });
});

describe('normalizeVersionForOSV', () => {
  it('strips npm range operators', () => {
    expect(normalizeVersionForOSV('^4.18.0')).toBe('4.18.0');
    expect(normalizeVersionForOSV('~1.2.3')).toBe('1.2.3');
    expect(normalizeVersionForOSV('>=2.0.0')).toBe('2.0.0');
    expect(normalizeVersionForOSV('>= 1.0 <2.0')).toBe('1.0');
    expect(normalizeVersionForOSV('1.2.3 || 2.0.0')).toBe('1.2.3');
  });

  it('strips python operators and takes the lower bound', () => {
    expect(normalizeVersionForOSV('==2.28.0')).toBe('2.28.0');
    expect(normalizeVersionForOSV('~=1.4')).toBe('1.4');
    expect(normalizeVersionForOSV('>=2.0,<3')).toBe('2.0');
  });

  it('strips a v prefix', () => {
    expect(normalizeVersionForOSV('v1.0.0')).toBe('1.0.0');
  });

  it('returns empty string for non-concrete specifiers', () => {
    expect(normalizeVersionForOSV('')).toBe('');
    expect(normalizeVersionForOSV('*')).toBe('');
    expect(normalizeVersionForOSV('latest')).toBe('');
    expect(normalizeVersionForOSV('1.x')).toBe('');
    expect(normalizeVersionForOSV('git+https://github.com/a/b.git')).toBe('');
    expect(normalizeVersionForOSV('file:../local')).toBe('');
  });
});

describe('cvss3BaseScore', () => {
  it('computes known base scores', () => {
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N')).toBe(4.3);
    expect(cvss3BaseScore('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
  });

  it('returns undefined for invalid vectors', () => {
    expect(cvss3BaseScore('not a vector')).toBeUndefined();
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L')).toBeUndefined();
    expect(cvss3BaseScore('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeUndefined();
  });
});

describe('parseSeverity', () => {
  it('maps CVSS v3 vectors via the base score', () => {
    expect(parseSeverity('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe('critical');
    expect(parseSeverity('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N')).toBe('medium');
  });

  it('maps numeric scores', () => {
    expect(parseSeverity('9.1')).toBe('critical');
    expect(parseSeverity('7.5')).toBe('high');
    expect(parseSeverity('5')).toBe('medium');
    expect(parseSeverity('2.0')).toBe('low');
  });

  it('maps textual levels including GHSA MODERATE', () => {
    expect(parseSeverity('CRITICAL')).toBe('critical');
    expect(parseSeverity('HIGH')).toBe('high');
    expect(parseSeverity('MODERATE')).toBe('medium');
    expect(parseSeverity('medium')).toBe('medium');
    expect(parseSeverity('LOW')).toBe('low');
  });

  it('returns unknown for missing or unparseable values', () => {
    expect(parseSeverity(undefined)).toBe('unknown');
    expect(parseSeverity('')).toBe('unknown');
    expect(parseSeverity('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe('unknown');
    expect(parseSeverity('whatever')).toBe('unknown');
  });
});

describe('parseVulnToCVEInfo', () => {
  it('prefers the CVE alias as id and links to the OSV record', () => {
    const info = parseVulnToCVEInfo(EXPRESS_VULN);
    expect(info.id).toBe('CVE-2024-29041');
    expect(info.url).toBe('https://osv.dev/vulnerability/GHSA-rv95-896h-c2vc');
    expect(info.summary).toBe('Express.js Open Redirect in malformed URLs');
    expect(info.severity).toBe('medium');
  });

  it('falls back to CVSS when no database severity is present', () => {
    const info = parseVulnToCVEInfo(REQUESTS_VULN);
    expect(info.id).toBe('CVE-2023-32681');
    expect(info.severity).toBe('medium');
    expect(info.summary).toBe('Requests forwards proxy-authorization headers.');
  });

  it('uses the OSV id when there is no CVE alias', () => {
    const info = parseVulnToCVEInfo({ id: 'MAL-2024-1234' });
    expect(info.id).toBe('MAL-2024-1234');
    expect(info.severity).toBe('unknown');
    expect(info.summary).toBe('Vulnerability MAL-2024-1234');
  });

  it('reads severity from affected ecosystem_specific', () => {
    const info = parseVulnToCVEInfo({
      id: 'GHSA-xxxx',
      affected: [{ package: { name: 'x', ecosystem: 'npm' }, ecosystem_specific: { severity: 'HIGH' } }],
    });
    expect(info.severity).toBe('high');
  });
});

// ---------------------------------------------------------------------------
// OSV API
// ---------------------------------------------------------------------------

describe('queryOSV', () => {
  it('sends a single-package query to the OSV query endpoint', async () => {
    const { fetchFn, calls } = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });
    const vulns = await queryOSVVersion('express', 'npm', '4.18.0', { fetchFn });

    expect(vulns).toHaveLength(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(OSV_API_URL);
    expect(calls[0]!.body).toEqual({ package: { name: 'express', ecosystem: 'npm' }, version: '4.18.0' });
  });

  it('omits version when not provided', async () => {
    const { fetchFn, calls } = createMockOSV();
    await queryOSV('express', 'npm', { fetchFn });
    expect(calls[0]!.body).toEqual({ package: { name: 'express', ecosystem: 'npm' } });
  });

  it('returns an empty array when OSV knows no vulnerabilities', async () => {
    const { fetchFn } = createMockOSV();
    expect(await queryOSVVersion('nonexistent-xyz', 'npm', '1.0.0', { fetchFn })).toEqual([]);
  });

  it('follows pagination', async () => {
    const { fetchFn, calls } = createMockOSV({}, {
      pages: { 'npm:lodash@4.17.20': [[LODASH_VULN], [EXPRESS_VULN]] },
    });
    const vulns = await queryOSVVersion('lodash', 'npm', '4.17.20', { fetchFn });
    expect(vulns.map((v) => v.id)).toEqual([LODASH_VULN.id, EXPRESS_VULN.id]);
    expect(calls).toHaveLength(2);
    expect(calls[1]!.body.page_token).toBe('1');
  });

  it('throws OSVRequestError on network failure', async () => {
    const { fetchFn } = createMockOSV({}, { throwError: true });
    await expect(queryOSV('express', 'npm', { fetchFn })).rejects.toBeInstanceOf(OSVRequestError);
  });

  it('throws OSVRequestError on HTTP errors', async () => {
    const { fetchFn } = createMockOSV({}, { status: 500 });
    await expect(queryOSV('express', 'npm', { fetchFn })).rejects.toThrow(/HTTP 500/);
  });

  it('passes the abort signal through', async () => {
    const { fetchFn, calls } = createMockOSV();
    const controller = new AbortController();
    await queryOSV('express', 'npm', { fetchFn, signal: controller.signal });
    expect(calls[0]!.signal).toBe(controller.signal);
  });
});

// ---------------------------------------------------------------------------
// Cache helpers
// ---------------------------------------------------------------------------

describe('loadOSVCache', () => {
  it('returns empty cache when file does not exist', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cache = loadOSVCache(dir);
      expect(cache.entries).toEqual([]);
      expect(cache.lastUpdated).toBeDefined();
    } finally {
      await cleanup();
    }
  });

  it('returns empty cache when file is corrupted', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      writeFileSync(join(dir, 'osv-cache.json'), 'not valid json', 'utf-8');
      expect(loadOSVCache(dir).entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('returns empty cache when entries is not an array', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      writeFileSync(
        join(dir, 'osv-cache.json'),
        JSON.stringify({ entries: 'not an array', lastUpdated: new Date().toISOString() }),
        'utf-8',
      );
      expect(loadOSVCache(dir).entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('drops malformed entries', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      writeFileSync(
        join(dir, 'osv-cache.json'),
        JSON.stringify({
          entries: [
            { name: 'ok', version: '1.0.0', cves: [], cachedAt: new Date().toISOString() },
            { name: 'broken' },
            null,
          ],
          lastUpdated: new Date().toISOString(),
        }),
        'utf-8',
      );
      const cache = loadOSVCache(dir);
      expect(cache.entries).toHaveLength(1);
      expect(cache.entries[0]!.name).toBe('ok');
    } finally {
      await cleanup();
    }
  });

  it('loads valid cache from disk', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const entries: OSVCacheEntry[] = [
        {
          name: 'express',
          version: '4.17.0',
          cves: [{ id: 'CVE-2024-0001', severity: 'high', summary: 'Test CVE', url: 'https://example.com' }],
          cachedAt: new Date().toISOString(),
        },
      ];
      saveOSVCache(dir, { entries, lastUpdated: new Date().toISOString() });

      const loaded = loadOSVCache(dir);
      expect(loaded.entries).toHaveLength(1);
      expect(loaded.entries[0]!.name).toBe('express');
      expect(loaded.entries[0]!.version).toBe('4.17.0');
      expect(loaded.entries[0]!.cves).toHaveLength(1);
    } finally {
      await cleanup();
    }
  });
});

describe('saveOSVCache', () => {
  it('creates cache file, including missing directories', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const nested = join(dir, 'nested', 'cache');
      saveOSVCache(nested, { entries: [], lastUpdated: new Date().toISOString() });

      const file = join(nested, 'osv-cache.json');
      expect(existsSync(file)).toBe(true);
      expect(JSON.parse(readFileSync(file, 'utf-8')).entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('persists cache entries correctly', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cves: CVEInfo[] = [
        { id: 'CVE-2024-0001', severity: 'critical', summary: 'Critical vuln', url: 'https://example.com' },
        { id: 'CVE-2024-0002', severity: 'medium', summary: 'Medium vuln', url: 'https://example.com' },
      ];
      saveOSVCache(dir, {
        entries: [{ name: 'lodash', version: '4.17.20', cves, cachedAt: new Date().toISOString() }],
        lastUpdated: new Date().toISOString(),
      });

      const loaded = loadOSVCache(dir);
      expect(loaded.entries[0]!.cves).toHaveLength(2);
      expect(loaded.entries[0]!.cves[0]!.id).toBe('CVE-2024-0001');
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// getCVEs
// ---------------------------------------------------------------------------

describe('getCVEs', () => {
  it('returns empty array and makes no request when skipNetwork is true', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'npm:express@4.17.0': [EXPRESS_VULN] });
      const cves = await getCVEs('express', '4.17.0', 'npm', dir, { skipNetwork: true, fetchFn });
      expect(cves).toEqual([]);
      expect(calls).toHaveLength(0);
    } finally {
      await cleanup();
    }
  });

  it('fetches from OSV, caches, and serves the second call from cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });

      const first = await getCVEs('express', '^4.18.0', 'npm', dir, { fetchFn });
      expect(first).toHaveLength(1);
      expect(first[0]!.id).toBe('CVE-2024-29041');
      expect(calls).toHaveLength(1);

      const second = await getCVEs('express', '^4.18.0', 'npm', dir, { fetchFn });
      expect(second).toEqual(first);
      expect(calls).toHaveLength(1);

      const cache = loadOSVCache(dir);
      expect(cache.entries).toHaveLength(1);
      expect(cache.entries[0]!.name).toBe('express');
      expect(cache.entries[0]!.version).toBe('4.18.0');
      expect(cache.entries[0]!.ecosystem).toBe('npm');
    } finally {
      await cleanup();
    }
  });

  it('caches "no vulnerabilities" answers too', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV();
      expect(await getCVEs('nonexistent-package-xyz-12345', '1.0.0', 'npm', dir, { fetchFn })).toEqual([]);
      expect(await getCVEs('nonexistent-package-xyz-12345', '1.0.0', 'npm', dir, { fetchFn })).toEqual([]);
      expect(calls).toHaveLength(1);
      expect(loadOSVCache(dir).entries).toHaveLength(1);
    } finally {
      await cleanup();
    }
  });

  it('serves cached results offline', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn } = createMockOSV({ 'npm:lodash@4.17.20': [LODASH_VULN] });
      await getCVEs('lodash', '4.17.20', 'npm', dir, { fetchFn });

      const offline = createMockOSV();
      const cves = await getCVEs('lodash', '4.17.20', 'npm', dir, { skipNetwork: true, fetchFn: offline.fetchFn });
      expect(cves.map((c) => c.id)).toEqual(['CVE-2021-23337']);
      expect(offline.calls).toHaveLength(0);
    } finally {
      await cleanup();
    }
  });

  it('does not cache failed requests', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const failing = createMockOSV({}, { throwError: true });
      expect(await getCVEs('express', '4.18.0', 'npm', dir, { fetchFn: failing.fetchFn })).toEqual([]);
      expect(existsSync(join(dir, 'osv-cache.json'))).toBe(false);

      const working = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });
      expect(await getCVEs('express', '4.18.0', 'npm', dir, { fetchFn: working.fetchFn })).toHaveLength(1);
      expect(working.calls).toHaveLength(1);
    } finally {
      await cleanup();
    }
  });

  it('refetches expired entries', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      saveOSVCache(dir, {
        entries: [
          { name: 'express', version: '4.18.0', ecosystem: 'npm', cves: [], cachedAt: '2000-01-01T00:00:00.000Z' },
        ],
        lastUpdated: '2000-01-01T00:00:00.000Z',
      });

      const { fetchFn, calls } = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });
      const cves = await getCVEs('express', '4.18.0', 'npm', dir, { fetchFn });
      expect(cves).toHaveLength(1);
      expect(calls).toHaveLength(1);
      expect(loadOSVCache(dir).entries).toHaveLength(1);
    } finally {
      await cleanup();
    }
  });

  it('respects a custom cache TTL', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV();
      await getCVEs('express', '4.18.0', 'npm', dir, { fetchFn });
      await getCVEs('express', '4.18.0', 'npm', dir, { fetchFn, cacheTtlMs: 0 });
      expect(calls).toHaveLength(2);
    } finally {
      await cleanup();
    }
  });

  it('keeps cache entries separate per ecosystem', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'PyPI:requests@2.28.0': [REQUESTS_VULN] });
      expect(await getCVEs('requests', '2.28.0', 'npm', dir, { fetchFn })).toEqual([]);
      expect(await getCVEs('requests', '2.28.0', 'PyPI', dir, { fetchFn })).toHaveLength(1);
      expect(calls).toHaveLength(2);
      expect(loadOSVCache(dir).entries).toHaveLength(2);
    } finally {
      await cleanup();
    }
  });

  it('skips non-concrete versions without a request', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV();
      expect(await getCVEs('express', 'latest', 'npm', dir, { fetchFn })).toEqual([]);
      expect(calls).toHaveLength(0);
    } finally {
      await cleanup();
    }
  });

  it('deduplicates the same CVE reported by several databases', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const ghsaDuplicate: OSVVuln = {
        id: 'GHSA-j8r2-6x86-q33q',
        summary: 'Unintended leak of Proxy-Authorization header',
        aliases: ['CVE-2023-32681'],
        database_specific: { severity: 'MODERATE' },
      };
      const { fetchFn } = createMockOSV({ 'PyPI:requests@2.28.0': [REQUESTS_VULN, ghsaDuplicate] });
      const cves = await getCVEs('requests', '2.28.0', 'PyPI', dir, { fetchFn });
      expect(cves).toHaveLength(1);
      expect(cves[0]!.id).toBe('CVE-2023-32681');
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// scanDependencies
// ---------------------------------------------------------------------------

describe('scanDependencies', () => {
  it('returns empty array when skipNetwork is true and cache is empty', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      expect(await scanDependencies(manifest, dir, { skipNetwork: true, fetchFn })).toEqual([]);
      expect(calls).toHaveLength(0);
    } finally {
      await cleanup();
    }
  });

  it('scans both dependencies and devDependencies for node projects', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'npm:express@4.18.0': [EXPRESS_VULN] });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir, { fetchFn });
      expect(cves.map((c) => c.id)).toEqual(['CVE-2024-29041']);
      expect(calls.map((c) => c.body.package.name).sort()).toEqual(['express', 'jest']);
      expect(calls.every((c) => c.body.package.ecosystem === 'npm')).toBe(true);

      const cache = loadOSVCache(dir);
      expect(cache.entries.find((e) => e.name === 'express')?.cves).toHaveLength(1);
      expect(cache.entries.find((e) => e.name === 'jest')?.cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('scans only dependencies for python projects using the PyPI ecosystem', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({ 'PyPI:requests@2.28.0': [REQUESTS_VULN] });
      const manifest: ProjectManifest = {
        type: 'python',
        dependencies: new Map([['requests', '==2.28.0']]),
        devDependencies: new Map([['pytest', '7.0.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir, { fetchFn });
      expect(cves).toHaveLength(1);
      expect(calls).toHaveLength(1);
      expect(calls[0]!.body).toEqual({ package: { name: 'requests', ecosystem: 'PyPI' }, version: '2.28.0' });
    } finally {
      await cleanup();
    }
  });

  it('handles empty dependencies without touching the cache file', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV();
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map(),
        devDependencies: new Map(),
        path: '/fake/path',
      };

      expect(await scanDependencies(manifest, dir, { fetchFn })).toEqual([]);
      expect(calls).toHaveLength(0);
      expect(existsSync(join(dir, 'osv-cache.json'))).toBe(false);
    } finally {
      await cleanup();
    }
  });

  it('caches every package when scanning many in parallel', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV();
      const deps = new Map<string, string>();
      for (let i = 0; i < 25; i++) deps.set(`pkg-${i}`, `1.0.${i}`);
      const manifest: ProjectManifest = { type: 'node', dependencies: deps, path: '/fake/path' };

      await scanDependencies(manifest, dir, { fetchFn, concurrency: 5 });
      expect(calls).toHaveLength(25);
      expect(loadOSVCache(dir).entries).toHaveLength(25);

      await scanDependencies(manifest, dir, { fetchFn, concurrency: 5 });
      expect(calls).toHaveLength(25);
    } finally {
      await cleanup();
    }
  });

  it('continues scanning when the network fails', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn } = createMockOSV({}, { throwError: true });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '4.18.0'], ['lodash', '4.17.20']]),
        path: '/fake/path',
      };

      expect(await scanDependencies(manifest, dir, { fetchFn })).toEqual([]);
      expect(loadOSVCache(dir).entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });
});

describe('scanDependenciesDetailed', () => {
  it('returns per-package results in manifest order', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn } = createMockOSV({ 'npm:lodash@4.17.20': [LODASH_VULN] });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['lodash', '^4.17.20'], ['local-lib', 'file:../lib']]),
        devDependencies: new Map([['vitest', '^1.0.0']]),
        path: '/fake/path',
      };

      const results = await scanDependenciesDetailed(manifest, dir, { fetchFn });
      expect(results.map((r) => r.name)).toEqual(['lodash', 'local-lib', 'vitest']);

      expect(results[0]).toMatchObject({
        version: '^4.17.20',
        queriedVersion: '4.17.20',
        isDevDependency: false,
        fromCache: false,
        skipped: false,
      });
      expect(results[0]!.cves).toHaveLength(1);

      expect(results[1]).toMatchObject({ queriedVersion: '', skipped: true, cves: [] });
      expect(results[2]).toMatchObject({ isDevDependency: true, skipped: false, cves: [] });

      const again = await scanDependenciesDetailed(manifest, dir, { fetchFn });
      expect(again[0]!.fromCache).toBe(true);
      expect(again[2]!.fromCache).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it('reports request errors per package', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn } = createMockOSV({}, { status: 503 });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '4.18.0']]),
        path: '/fake/path',
      };

      const [result] = await scanDependenciesDetailed(manifest, dir, { fetchFn });
      expect(result!.skipped).toBe(true);
      expect(result!.error).toMatch(/HTTP 503/);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// Reporting helpers
// ---------------------------------------------------------------------------

describe('countUniqueCVEs', () => {
  it('returns 0 for empty array', () => {
    expect(countUniqueCVEs([])).toBe(0);
  });

  it('deduplicates CVEs with same ID', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'medium', summary: 'Test', url: 'https://example.com' },
    ];
    expect(countUniqueCVEs(cves)).toBe(2);
  });
});

describe('groupCVEsBySeverity', () => {
  it('returns empty groups for empty array', () => {
    expect(groupCVEsBySeverity([])).toEqual({ critical: [], high: [], medium: [], low: [], unknown: [] });
  });

  it('groups CVEs by severity', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'critical', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0003', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0004', severity: 'low', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0005', severity: 'unknown', summary: 'Test', url: 'https://example.com' },
    ];

    const groups = groupCVEsBySeverity(cves);
    expect(groups.critical).toHaveLength(1);
    expect(groups.high).toHaveLength(2);
    expect(groups.medium).toHaveLength(0);
    expect(groups.low).toHaveLength(1);
    expect(groups.unknown).toHaveLength(1);
  });

  it('puts unexpected severities in unknown', () => {
    const cves = [{ id: 'X', severity: 'bogus', summary: '', url: '' }] as unknown as CVEInfo[];
    expect(groupCVEsBySeverity(cves).unknown).toHaveLength(1);
  });
});

describe('getCVESummary', () => {
  it('returns zero counts for empty array', () => {
    expect(getCVESummary([])).toEqual({
      total: 0,
      unique: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    });
  });

  it('returns correct summary with deduplicated unique count', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'critical', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0004', severity: 'medium', summary: 'Test', url: 'https://example.com' },
    ];

    const summary = getCVESummary(cves);
    expect(summary.total).toBe(4);
    expect(summary.unique).toBe(3);
    expect(summary.bySeverity).toEqual({ critical: 1, high: 2, medium: 1, low: 0, unknown: 0 });
  });
});

// ---------------------------------------------------------------------------
// Cache management
// ---------------------------------------------------------------------------

describe('clearOSVCache', () => {
  it('clears existing cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      saveOSVCache(dir, {
        entries: [{ name: 'express', version: '4.17.0', cves: [], cachedAt: new Date().toISOString() }],
        lastUpdated: new Date().toISOString(),
      });
      clearOSVCache(dir);
      expect(loadOSVCache(dir).entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('does nothing when cache does not exist', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      clearOSVCache(dir);
      expect(existsSync(join(dir, 'osv-cache.json'))).toBe(false);
    } finally {
      await cleanup();
    }
  });
});

describe('pruneOSVCache', () => {
  it('removes only expired entries', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      saveOSVCache(dir, {
        entries: [
          { name: 'old', version: '1.0.0', cves: [], cachedAt: '2000-01-01T00:00:00.000Z' },
          { name: 'fresh', version: '1.0.0', cves: [], cachedAt: new Date().toISOString() },
        ],
        lastUpdated: new Date().toISOString(),
      });

      expect(pruneOSVCache(dir)).toBe(1);
      const cache = loadOSVCache(dir);
      expect(cache.entries.map((e) => e.name)).toEqual(['fresh']);
    } finally {
      await cleanup();
    }
  });

  it('returns 0 when there is no cache file', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      expect(pruneOSVCache(dir)).toBe(0);
    } finally {
      await cleanup();
    }
  });
});

describe('getCacheStats', () => {
  it('returns correct stats for empty cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const stats = getCacheStats(dir);
      expect(stats.entryCount).toBe(0);
      expect(stats.cachePath).toContain('osv-cache.json');
      expect(stats.sizeBytes).toBe(0);
    } finally {
      await cleanup();
    }
  });

  it('returns correct stats for cache with entries', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      saveOSVCache(dir, {
        entries: [
          { name: 'express', version: '4.17.0', cves: [], cachedAt: new Date().toISOString() },
          { name: 'lodash', version: '4.17.20', cves: [], cachedAt: new Date().toISOString() },
        ],
        lastUpdated: new Date().toISOString(),
      });

      const stats = getCacheStats(dir);
      expect(stats.entryCount).toBe(2);
      expect(stats.sizeBytes).toBeGreaterThan(0);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// Integration
// ---------------------------------------------------------------------------

describe('scanDependencies integration', () => {
  it('end-to-end scan: second run is served entirely from cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { fetchFn, calls } = createMockOSV({
        'npm:express@4.18.0': [EXPRESS_VULN],
        'npm:lodash@4.17.20': [LODASH_VULN],
      });
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0'], ['lodash', '4.17.20']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      const first = await scanDependencies(manifest, dir, { fetchFn });
      expect(calls).toHaveLength(3);
      expect(getCVESummary(first)).toEqual({
        total: 2,
        unique: 2,
        bySeverity: { critical: 0, high: 1, medium: 1, low: 0, unknown: 0 },
      });

      const second = await scanDependencies(manifest, dir, { fetchFn });
      expect(second).toEqual(first);
      expect(calls).toHaveLength(3);
      expect(loadOSVCache(dir).entries).toHaveLength(3);
    } finally {
      await cleanup();
    }
  });
});
