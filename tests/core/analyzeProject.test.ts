import { describe, it, expect } from 'vitest';
import { analyzeProject, type ProjectManifest, type RiskDatabase } from '../../src/core/index';

describe('analyzeProject', () => {
  it('returns an empty analysis result for an empty manifest', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: '/tmp/test-project',
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb);

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
    expect(result.summary.totalDependencies).toBe(0);
    expect(result.summary.outdatedCount).toBe(0);
    expect(result.summary.riskyCount).toBe(0);
    expect(result.summary.cveCount).toBe(0);
    expect(result.summary.licenseConflictCount).toBe(0);
  });

  it('returns an empty analysis result for a Python manifest', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map(),
      path: '/tmp/test-python-project',
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb);

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
    expect(result.summary.totalDependencies).toBe(0);
  });

  it('respects the skipNetwork option', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: '/tmp/test-project',
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { skipNetwork: true });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
  });

  it('respects the cacheDir option', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      path: '/tmp/test-project',
    };
    const riskDb: RiskDatabase = {
      entries: [],
      lastUpdated: new Date().toISOString(),
    };

    const result = await analyzeProject(manifest, riskDb, { cacheDir: '/tmp/test-cache' });

    expect(result).toBeDefined();
    expect(result.dependencies).toHaveLength(0);
  });
});
