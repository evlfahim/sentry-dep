import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  loadOSVCache,
  saveOSVCache,
  getCVEs,
  scanDependencies,
  countUniqueCVEs,
  groupCVEsBySeverity,
  getCVESummary,
  clearOSVCache,
  getCacheStats,
  type OSVCacheEntry,
} from '../../src/core/cveScan.js';
import type { ProjectManifest, CVEInfo } from '../../src/core/index.js';
import { createTempDir } from '../helpers.js';

// ---------------------------------------------------------------------------
// Cache helpers tests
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
      const { writeFileSync } = await import('node:fs');
      writeFileSync(`${dir}/osv-cache.json`, 'not valid json', 'utf-8');
      const cache = loadOSVCache(dir);
      expect(cache.entries).toEqual([]);
      expect(cache.lastUpdated).toBeDefined();
    } finally {
      await cleanup();
    }
  });

  it('returns empty cache when entries is not an array', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const { writeFileSync } = await import('node:fs');
      writeFileSync(
        `${dir}/osv-cache.json`,
        JSON.stringify({ entries: 'not an array', lastUpdated: new Date().toISOString() }),
        'utf-8',
      );
      const cache = loadOSVCache(dir);
      expect(cache.entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('loads valid cache from disk', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cache: OSVCacheEntry[] = [
        {
          name: 'express',
          version: '4.17.0',
          cves: [{ id: 'CVE-2024-0001', severity: 'high', summary: 'Test CVE', url: 'https://example.com' }],
          cachedAt: new Date().toISOString(),
        },
      ];
      saveOSVCache(dir, { entries: cache, lastUpdated: new Date().toISOString() });

      const loaded = loadOSVCache(dir);
      expect(loaded.entries).toHaveLength(1);
      expect(loaded.entries[0].name).toBe('express');
      expect(loaded.entries[0].version).toBe('4.17.0');
      expect(loaded.entries[0].cves).toHaveLength(1);
    } finally {
      await cleanup();
    }
  });
});

describe('saveOSVCache', () => {
  it('creates cache file in the specified directory', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cache = { entries: [], lastUpdated: new Date().toISOString() };
      saveOSVCache(dir, cache);

      const { readFileSync, existsSync } = await import('node:fs');
      expect(existsSync(`${dir}/osv-cache.json`)).toBe(true);
      const content = readFileSync(`${dir}/osv-cache.json`, 'utf-8');
      const parsed = JSON.parse(content);
      expect(parsed.entries).toEqual([]);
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
      const cache = {
        entries: [
          {
            name: 'lodash',
            version: '4.17.20',
            cves,
            cachedAt: new Date().toISOString(),
          },
        ],
        lastUpdated: new Date().toISOString(),
      };
      saveOSVCache(dir, cache);

      const loaded = loadOSVCache(dir);
      expect(loaded.entries).toHaveLength(1);
      expect(loaded.entries[0].name).toBe('lodash');
      expect(loaded.entries[0].cves).toHaveLength(2);
      expect(loaded.entries[0].cves[0].id).toBe('CVE-2024-0001');
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// getCVEs tests
// ---------------------------------------------------------------------------

describe('getCVEs', () => {
  it('returns empty array when skipNetwork is true', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cves = await getCVEs('express', '4.17.0', 'npm', dir, undefined, true);
      expect(cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('returns cached CVEs on second call', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      // First call - will hit the network (or return empty for non-existent)
      const cves1 = await getCVEs('nonexistent-package-xyz-12345', '1.0.0', 'npm', dir);
      expect(cves1).toEqual([]);

      // Second call - should use cache
      const cves2 = await getCVEs('nonexistent-package-xyz-12345', '1.0.0', 'npm', dir);
      expect(cves2).toEqual([]);

      // Verify cache was written
      const cache = loadOSVCache(dir);
      expect(cache.entries).toHaveLength(1);
      expect(cache.entries[0].name).toBe('nonexistent-package-xyz-12345');
    } finally {
      await cleanup();
    }
  });

  it('returns empty array for non-existent package', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const cves = await getCVEs('nonexistent-package-xyz-12345', '1.0.0', 'npm', dir);
      expect(cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// scanDependencies tests
// ---------------------------------------------------------------------------

describe('scanDependencies', () => {
  it('returns empty array when skipNetwork is true', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir, { skipNetwork: true });
      expect(cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('returns empty array for non-existent packages', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['nonexistent-package-xyz-12345', '^1.0.0']]),
        devDependencies: new Map([['another-nonexistent-xyz', '^2.0.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir);
      expect(cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('scans both dependencies and devDependencies for node projects', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir);
      // Both packages should be cached (even if no CVEs found, the cache entry exists)
      const cache = loadOSVCache(dir);
      const expressCached = cache.entries.find((e) => e.name === 'express');
      const jestCached = cache.entries.find((e) => e.name === 'jest');
      expect(expressCached).toBeDefined();
      expect(jestCached).toBeDefined();
      // CVE arrays should be empty for non-existent packages
      expect(expressCached?.cves).toEqual([]);
      expect(jestCached?.cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('scans only dependencies for python projects', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'python',
        dependencies: new Map([['requests', '2.28.0']]),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir);
      const cache = loadOSVCache(dir);
      const requestsEntry = cache.entries.find((e) => e.name === 'requests');
      expect(requestsEntry).toBeDefined();
    } finally {
      await cleanup();
    }
  });

  it('handles empty dependencies', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map(),
        devDependencies: new Map(),
        path: '/fake/path',
      };

      const cves = await scanDependencies(manifest, dir);
      expect(cves).toEqual([]);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// countUniqueCVEs tests
// ---------------------------------------------------------------------------

describe('countUniqueCVEs', () => {
  it('returns 0 for empty array', () => {
    expect(countUniqueCVEs([])).toBe(0);
  });

  it('returns correct count for unique CVEs', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'medium', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0003', severity: 'low', summary: 'Test', url: 'https://example.com' },
    ];
    expect(countUniqueCVEs(cves)).toBe(3);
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

// ---------------------------------------------------------------------------
// groupCVEsBySeverity tests
// ---------------------------------------------------------------------------

describe('groupCVEsBySeverity', () => {
  it('returns empty groups for empty array', () => {
    const groups = groupCVEsBySeverity([]);
    expect(groups).toEqual({
      critical: [],
      high: [],
      medium: [],
      low: [],
      unknown: [],
    });
  });

  it('groups CVEs by severity', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'critical', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0003', severity: 'medium', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0004', severity: 'low', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0005', severity: 'unknown', summary: 'Test', url: 'https://example.com' },
    ];

    const groups = groupCVEsBySeverity(cves);
    expect(groups.critical).toHaveLength(1);
    expect(groups.high).toHaveLength(1);
    expect(groups.medium).toHaveLength(1);
    expect(groups.low).toHaveLength(1);
    expect(groups.unknown).toHaveLength(1);
  });

  it('groups multiple CVEs of same severity', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0003', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0004', severity: 'medium', summary: 'Test', url: 'https://example.com' },
    ];

    const groups = groupCVEsBySeverity(cves);
    expect(groups.high).toHaveLength(3);
    expect(groups.medium).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// getCVESummary tests
// ---------------------------------------------------------------------------

describe('getCVESummary', () => {
  it('returns zero counts for empty array', () => {
    const summary = getCVESummary([]);
    expect(summary).toEqual({
      total: 0,
      unique: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    });
  });

  it('returns correct summary', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'critical', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0003', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0004', severity: 'medium', summary: 'Test', url: 'https://example.com' },
    ];

    const summary = getCVESummary(cves);
    expect(summary.total).toBe(4);
    expect(summary.unique).toBe(4);
    expect(summary.bySeverity).toEqual({
      critical: 1,
      high: 2,
      medium: 1,
      low: 0,
      unknown: 0,
    });
  });

  it('deduplicates CVEs in unique count', () => {
    const cves: CVEInfo[] = [
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0001', severity: 'high', summary: 'Test', url: 'https://example.com' },
      { id: 'CVE-2024-0002', severity: 'medium', summary: 'Test', url: 'https://example.com' },
    ];

    const summary = getCVESummary(cves);
    expect(summary.total).toBe(3);
    expect(summary.unique).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// clearOSVCache tests
// ---------------------------------------------------------------------------

describe('clearOSVCache', () => {
  it('clears existing cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      // Write some cache data
      saveOSVCache(dir, {
        entries: [
          {
            name: 'express',
            version: '4.17.0',
            cves: [],
            cachedAt: new Date().toISOString(),
          },
        ],
        lastUpdated: new Date().toISOString(),
      });

      // Clear the cache
      clearOSVCache(dir);

      // Verify it's cleared
      const cache = loadOSVCache(dir);
      expect(cache.entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });

  it('does nothing when cache does not exist', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      // Should not throw
      clearOSVCache(dir);
      const cache = loadOSVCache(dir);
      expect(cache.entries).toEqual([]);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// getCacheStats tests
// ---------------------------------------------------------------------------

describe('getCacheStats', () => {
  it('returns correct stats for empty cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const stats = getCacheStats(dir);
      expect(stats.entryCount).toBe(0);
      expect(stats.lastUpdated).toBeDefined();
      expect(stats.cachePath).toContain('osv-cache.json');
      expect(stats.sizeBytes).toBeGreaterThanOrEqual(0);
    } finally {
      await cleanup();
    }
  });

  it('returns correct stats for cache with entries', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      saveOSVCache(dir, {
        entries: [
          {
            name: 'express',
            version: '4.17.0',
            cves: [],
            cachedAt: new Date().toISOString(),
          },
          {
            name: 'lodash',
            version: '4.17.20',
            cves: [],
            cachedAt: new Date().toISOString(),
          },
        ],
        lastUpdated: new Date().toISOString(),
      });

      const stats = getCacheStats(dir);
      expect(stats.entryCount).toBe(2);
      expect(stats.lastUpdated).toBeDefined();
      expect(stats.cachePath).toContain('osv-cache.json');
      expect(stats.sizeBytes).toBeGreaterThan(0);
    } finally {
      await cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// Integration test
// ---------------------------------------------------------------------------

describe('scanDependencies integration', () => {
  it('end-to-end scan with cache', async () => {
    const { dir, cleanup } = await createTempDir('osv-cache-test');
    try {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['express', '^4.18.0']]),
        devDependencies: new Map([['jest', '^29.0.0']]),
        path: '/fake/path',
      };

      // First scan
      const cves1 = await scanDependencies(manifest, dir);

      // Verify cache was populated
      const cache1 = loadOSVCache(dir);
      const expressCached = cache1.entries.find((e) => e.name === 'express');
      const jestCached = cache1.entries.find((e) => e.name === 'jest');
      expect(expressCached).toBeDefined();
      expect(jestCached).toBeDefined();

      // Second scan should use cache (same results, faster)
      const cves2 = await scanDependencies(manifest, dir);
      expect(cves2).toEqual(cves1);

      // Verify cache wasn't modified (still same entries)
      const cache2 = loadOSVCache(dir);
      expect(cache2.entries).toHaveLength(2);
    } finally {
      await cleanup();
    }
  });
});
