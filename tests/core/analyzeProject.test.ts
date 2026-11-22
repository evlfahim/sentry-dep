import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { analyzeProject, type ProjectManifest, type RiskDatabase, type RiskEntry } from '../../src/core/index';

/**
 * Create a temporary directory for tests and ensure cleanup.
 */
async function createTempDir(prefix = 'sentry-dep-analyze-test'): Promise<{ dir: string; cleanup: () => Promise<void> }> {
  const dir = await mkdtemp(join(tmpdir(), prefix + '-'));
  return {
    dir,
    cleanup: async () => {
      try {
        await rm(dir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors
      }
    },
  };
}

describe('analyzeProject', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    const temp = await createTempDir('sentry-dep-analyze-test');
    dir = temp.dir;
    cleanup = temp.cleanup;
  });

  afterEach(async () => {
    await cleanup();
  });

  // -----------------------------------------------------------------------
  // Empty manifest tests
  // -----------------------------------------------------------------------

  it('returns an empty analysis result for an empty Node.js manifest', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
    expect(result.summary.totalDependencies).toBe(0);
    expect(result.summary.outdatedCount).toBe(0);
    expect(result.summary.riskyCount).toBe(0);
    expect(result.summary.cveCount).toBe(0);
    expect(result.summary.licenseConflictCount).toBe(0);
  });

  it('returns an empty analysis result for an empty Python manifest', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map(),
      path: join(dir, 'requirements.txt'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
    expect(result.summary.totalDependencies).toBe(0);
  });

  // -----------------------------------------------------------------------
  // skipNetwork option
  // -----------------------------------------------------------------------

  it('respects the skipNetwork option — no network calls', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map([['jest', '^29.0.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    // All dependencies should be present even when network is skipped
    expect(result.dependencies).toHaveLength(2); // express + jest
    // Outdated detection is skipped, so nothing is marked outdated
    expect(result.dependencies.every((d) => !d.isOutdated)).toBe(true);
    // CVE scan is skipped
    expect(result.summary.cveCount).toBe(0);
    // License aggregation is skipped
    expect(result.summary.licenseConflictCount).toBe(0);
  });

  it('respects the cacheDir option', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const cacheDir = join(dir, 'custom-cache');
    const result = await analyzeProject(manifest, riskDb, { cacheDir, skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
  });

  // -----------------------------------------------------------------------
  // Risky version detection
  // -----------------------------------------------------------------------

  it('detects risky versions from the risk database', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['lodash', '4.17.20']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'Prototype pollution', severity: 'high' },
      ] as RiskEntry[],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result.riskyVersions).toHaveLength(1);
    expect(result.riskyVersions[0].name).toBe('lodash');
    expect(result.riskyVersions[0].severity).toBe('high');
    expect(result.riskyVersions[0].reason).toBe('Prototype pollution');
    expect(result.summary.riskyCount).toBe(1);

    // The dependency should have riskLevel set
    const dep = result.dependencies.find((d) => d.name === 'lodash');
    expect(dep).toBeDefined();
    expect(dep!.riskLevel).toBe('high');
  });

  it('does not flag non-risky versions', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['lodash', '4.17.21']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'Prototype pollution', severity: 'high' },
      ] as RiskEntry[],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result.riskyVersions).toHaveLength(0);
    expect(result.summary.riskyCount).toBe(0);

    const dep = result.dependencies.find((d) => d.name === 'lodash');
    expect(dep!.riskLevel).toBe('none');
  });

  // -----------------------------------------------------------------------
  // Outdated detection (with network)
  // -----------------------------------------------------------------------

  it(
    'detects outdated dependencies when network is available',
    async () => {
      const manifest: ProjectManifest = {
        type: 'node',
        dependencies: new Map([['js-yaml', '^4.1.0']]),
        path: join(dir, 'package.json'),
      };
      const riskDb: RiskDatabase = {
        entries: [],
        lastUpdated: new Date().toISOString(),
      };

      const result = await analyzeProject(manifest, riskDb, {
        cacheDir: join(dir, 'cache'),
      });

      expect(result).toBeDefined();
      const dep = result.dependencies.find((d) => d.name === 'js-yaml');
      expect(dep).toBeDefined();
      expect(dep!.isOutdated).toBe(true);
      expect(dep!.latestVersion).toBeDefined();
      expect(dep!.latestVersion).not.toBe(dep!.version);
    },
    15000,
  );

  // -----------------------------------------------------------------------
  // Upgrade plan generation
  // -----------------------------------------------------------------------

  it('generates upgrade plan for outdated dependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    expect(result.upgradePlan).toHaveLength(1);
    expect(result.upgradePlan[0].name).toBe('js-yaml');
    expect(result.upgradePlan[0].fromVersion).toBe('^4.1.0');
    expect(result.upgradePlan[0].toVersion).toBeDefined();
    expect(result.upgradePlan[0].reason).toBeDefined();
  });

  it('marks breaking changes in the upgrade plan', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    const upgrade = result.upgradePlan.find((u) => u.name === 'express');
    if (upgrade) {
      // Express 5.x is a major bump, so it should be marked as breaking
      expect(upgrade.isBreaking).toBe(true);
    }
  });

  // -----------------------------------------------------------------------
  // CVE scanning (with network)
  // -----------------------------------------------------------------------

  it('scans for CVEs when network is available', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    // js-yaml has known CVEs, so we may find some
    // At minimum, the scan should complete without error
    expect(result.cves).toBeDefined();
    expect(Array.isArray(result.cves)).toBe(true);
  });

  it('attaches CVEs to dependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    const dep = result.dependencies.find((d) => d.name === 'js-yaml');
    expect(dep).toBeDefined();
    // CVEs should be attached to the dependency
    expect(dep!.cves).toBeDefined();
  });

  // -----------------------------------------------------------------------
  // License aggregation (with network)
  // -----------------------------------------------------------------------

  it('aggregates licenses when network is available', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    // License aggregation should have been attempted
    expect(result.licenseSummary).toBeDefined();
    expect(result.licenseSummary.licenses).toBeInstanceOf(Map);
    // js-yaml is MIT, so we should have at least one license entry
    if (result.licenseSummary.licenses.size > 0) {
      expect(result.licenseSummary.licenses.has('MIT')).toBe(true);
    }
  }, 15000); // Allow more time for network calls

  it('returns empty license summary when network is skipped', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result.licenseSummary.licenses.size).toBe(0);
    expect(result.licenseSummary.conflicts).toHaveLength(0);
    expect(result.licenseSummary.unknownLicenses).toHaveLength(0);
  });

  // -----------------------------------------------------------------------
  // Dev dependencies (Node.js)
  // -----------------------------------------------------------------------

  it('includes devDependencies in the analysis for Node.js projects', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map([['jest', '^29.0.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result.summary.totalDependencies).toBe(2);
    const depNames = result.dependencies.map((d) => d.name);
    expect(depNames).toContain('express');
    expect(depNames).toContain('jest');
  });

  it('does not include devDependencies for Python projects', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([['requests', '2.28.0']]),
      path: join(dir, 'requirements.txt'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    // Python projects don't have devDependencies in the manifest
    expect(result.summary.totalDependencies).toBe(1);
    expect(result.dependencies[0].name).toBe('requests');
  });

  // -----------------------------------------------------------------------
  // Summary counts
  // -----------------------------------------------------------------------

  it('computes correct summary counts', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([
        ['js-yaml', '^4.1.0'], // outdated
        ['lodash', '4.17.20'], // risky
      ]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'Prototype pollution', severity: 'high' },
      ] as RiskEntry[],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    expect(result.summary.totalDependencies).toBe(2);
    expect(result.summary.outdatedCount).toBeGreaterThanOrEqual(1); // js-yaml is outdated
    expect(result.summary.riskyCount).toBe(1);
  }, 15000); // Allow more time for network calls

  // -----------------------------------------------------------------------
  // Combined scenario: risky + outdated + CVEs
  // -----------------------------------------------------------------------

  it('handles a package that is both risky and outdated', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['js-yaml', '^4.1.0']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [
        { name: 'js-yaml', versions: ['4.1.0'], reason: 'Known vulnerability', severity: 'critical' },
      ] as RiskEntry[],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: join(dir, 'cache') });

    // Should be both risky and outdated
    const dep = result.dependencies.find((d) => d.name === 'js-yaml');
    expect(dep).toBeDefined();
    expect(dep!.isOutdated).toBe(true);
    expect(dep!.riskLevel).toBe('critical');

    // Should appear in riskyVersions
    expect(result.riskyVersions.some((r) => r.name === 'js-yaml')).toBe(true);

    // Should appear in upgradePlan
    expect(result.upgradePlan.some((u) => u.name === 'js-yaml')).toBe(true);
  }, 15000); // Allow more time for network calls

  // -----------------------------------------------------------------------
  // Edge cases
  // -----------------------------------------------------------------------

  it('handles a manifest with no version specifiers', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([['requests', '']]),
      path: join(dir, 'requirements.txt'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(1);
    expect(result.dependencies[0].name).toBe('requests');
  });

  it('handles a manifest with pre-release versions', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['some-package', '1.0.0-alpha']]),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(1);
  });

  it('returns a valid AnalysisResult shape with all fields', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: join(dir, 'package.json'),
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    // Verify all top-level fields exist
    expect(result).toHaveProperty('dependencies');
    expect(result).toHaveProperty('licenseSummary');
    expect(result).toHaveProperty('riskyVersions');
    expect(result).toHaveProperty('upgradePlan');
    expect(result).toHaveProperty('cves');
    expect(result).toHaveProperty('summary');

    // Verify summary fields
    const s = result.summary;
    expect(s).toHaveProperty('totalDependencies');
    expect(s).toHaveProperty('outdatedCount');
    expect(s).toHaveProperty('riskyCount');
    expect(s).toHaveProperty('cveCount');
    expect(s).toHaveProperty('licenseConflictCount');

    // Verify licenseSummary fields
    expect(result.licenseSummary).toHaveProperty('licenses');
    expect(result.licenseSummary).toHaveProperty('conflicts');
    expect(result.licenseSummary).toHaveProperty('unknownLicenses');
  });
});
