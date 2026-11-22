/**
 * Integration tests for the full analysis pipeline.
 *
 * These tests create mock project structures (Node and Python) on disk,
 * run the full analyzeProject flow against them, and verify the results
 * match expected outcomes. This simulates the extension's end-to-end
 * workflow without requiring a live VS Code instance.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { analyzeProject, detectAndParseManifest, loadRiskDatabase, type RiskDatabase } from '../../src/core/index.js';

describe('Integration: end-to-end analysis on mock projects', () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'sentry-dep-integration-'));
  const cacheDir = join(tmpDir, '.cache');

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  function createProjectDir(name: string): string {
    const dir = join(tmpDir, name);
    mkdirSync(dir, { recursive: true });
    return dir;
  }

  describe('Node.js project', () => {
    let projectPath: string;

    beforeEach(() => {
      projectPath = createProjectDir('node-project');
      writeFileSync(
        join(projectPath, 'package.json'),
        JSON.stringify({
          name: 'mock-node-project',
          version: '1.0.0',
          dependencies: {
            'lodash': '4.17.20',
            'express': '4.17.1',
            'axios': '0.21.1',
          },
          devDependencies: {
            'typescript': '4.5.0',
          },
        }),
      );
    });

    it('analyzes a Node.js project end-to-end', async () => {
      const manifest = detectAndParseManifest(projectPath);
      expect(manifest).not.toBeNull();
      expect(manifest!.type).toBe('node');
      expect(manifest!.dependencies.size).toBe(3);
      expect(manifest!.devDependencies!.size).toBe(1);

      const riskDb: RiskDatabase = { entries: [], lastUpdated: new Date().toISOString() };
      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: true });

      // Should include all dependencies (dependencies + devDependencies)
      expect(result.summary.totalDependencies).toBeGreaterThanOrEqual(3);

      // No risky versions (empty DB)
      expect(result.riskyVersions).toHaveLength(0);

      // No CVEs (network skipped)
      expect(result.cves).toHaveLength(0);

      // No license conflicts (network skipped)
      expect(result.licenseSummary.conflicts).toHaveLength(0);

      // Should have upgrade plan entries for outdated packages
      expect(result.upgradePlan).toBeInstanceOf(Array);

      // All dependencies should have basic info
      const depNames = result.dependencies.map((d) => d.name);
      expect(depNames).toContain('lodash');
      expect(depNames).toContain('express');
      expect(depNames).toContain('axios');
      expect(depNames).toContain('typescript');
    });

    it('respects custom risk database', async () => {
      const riskDbPath = join(tmpDir, 'risk-db.json');
      writeFileSync(
        riskDbPath,
        JSON.stringify({
          entries: [
            {
              name: 'lodash',
              versions: ['4.17.20'],
              reason: 'Prototype pollution vulnerability',
              severity: 'high',
            },
          ],
          lastUpdated: new Date().toISOString(),
        }),
      );

      const riskDb = await loadRiskDatabase(riskDbPath);
      const manifest = detectAndParseManifest(projectPath);

      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: true });

      // Should have one risky version
      expect(result.riskyVersions).toHaveLength(1);
      expect(result.riskyVersions[0].name).toBe('lodash');
      expect(result.riskyVersions[0].severity).toBe('high');

      // lodash should be marked as risky in dependencies
      const lodashDep = result.dependencies.find((d) => d.name === 'lodash');
      expect(lodashDep).toBeDefined();
      expect(lodashDep!.riskLevel).toBe('high');
    });
  });

  describe('Python project', () => {
    let projectPath: string;

    beforeEach(() => {
      projectPath = createProjectDir('python-project');
      writeFileSync(
        join(projectPath, 'requirements.txt'),
        'flask==2.0.1\nrequests==2.25.1\nnumpy==1.21.0\n',
      );
    });

    it('analyzes a Python project end-to-end', async () => {
      const manifest = detectAndParseManifest(projectPath);
      expect(manifest).not.toBeNull();
      expect(manifest!.type).toBe('python');
      expect(manifest!.dependencies.size).toBe(3);

      const riskDb: RiskDatabase = { entries: [], lastUpdated: new Date().toISOString() };
      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: true });

      // Should include all dependencies
      expect(result.summary.totalDependencies).toBe(3);

      // No risky versions (empty DB)
      expect(result.riskyVersions).toHaveLength(0);

      // No CVEs (network skipped)
      expect(result.cves).toHaveLength(0);

      // All dependencies should have basic info
      const depNames = result.dependencies.map((d) => d.name);
      expect(depNames).toContain('flask');
      expect(depNames).toContain('requests');
      expect(depNames).toContain('numpy');
    });

    it('respects custom risk database for Python project', async () => {
      const riskDbPath = join(tmpDir, 'risk-db-python.json');
      writeFileSync(
        riskDbPath,
        JSON.stringify({
          entries: [
            {
              name: 'requests',
              versions: ['2.25.1'],
              reason: 'Known CVE in HTTP parsing',
              severity: 'medium',
            },
          ],
          lastUpdated: new Date().toISOString(),
        }),
      );

      const riskDb = await loadRiskDatabase(riskDbPath);
      const manifest = detectAndParseManifest(projectPath);

      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: true });

      // Should have one risky version
      expect(result.riskyVersions).toHaveLength(1);
      expect(result.riskyVersions[0].name).toBe('requests');

      // requests should be marked as risky
      const requestsDep = result.dependencies.find((d) => d.name === 'requests');
      expect(requestsDep).toBeDefined();
      expect(requestsDep!.riskLevel).toBe('medium');
    });
  });

  describe('Combined scenario', () => {
    let projectPath: string;

    beforeEach(() => {
      projectPath = createProjectDir('combined-project');
      writeFileSync(
        join(projectPath, 'package.json'),
        JSON.stringify({
          name: 'combined-project',
          version: '1.0.0',
          dependencies: {
            'lodash': '4.17.20',
            'express': '4.17.1',
          },
          devDependencies: {},
        }),
      );
    });

    it('handles a project with both risky and outdated dependencies', { timeout: 120000 }, async () => {
      const riskDbPath = join(tmpDir, 'risk-db-combined.json');
      writeFileSync(
        riskDbPath,
        JSON.stringify({
          entries: [
            {
              name: 'lodash',
              versions: ['4.17.15'],
              reason: 'Prototype pollution',
              severity: 'high',
            },
          ],
          lastUpdated: new Date().toISOString(),
        }),
      );

      // Rewrite package.json with clearly outdated versions
      writeFileSync(
        join(projectPath, 'package.json'),
        JSON.stringify({
          name: 'combined-project',
          version: '1.0.0',
          dependencies: {
            'lodash': '4.17.15',
            'express': '4.17.1',
          },
          devDependencies: {},
        }),
      );

      const riskDb = await loadRiskDatabase(riskDbPath);
      const manifest = detectAndParseManifest(projectPath);

      // Use skipNetwork: false to get outdated detection and upgrade plan
      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: false });

      // Should have risky versions
      expect(result.riskyVersions).toHaveLength(1);

      // Should have upgrade plan (lodash is outdated)
      expect(result.upgradePlan.length).toBeGreaterThanOrEqual(1);

      // Summary should reflect both issues
      expect(result.summary.riskyCount).toBe(1);
      expect(result.summary.outdatedCount).toBeGreaterThanOrEqual(1);

      // Both dependencies should be present
      const depNames = result.dependencies.map((d) => d.name);
      expect(depNames).toContain('lodash');
      expect(depNames).toContain('express');
    });
  });

  describe('Empty project', () => {
    let projectPath: string;

    beforeEach(() => {
      projectPath = createProjectDir('empty-project');
      writeFileSync(
        join(projectPath, 'package.json'),
        JSON.stringify({
          name: 'empty-project',
          version: '1.0.0',
          dependencies: {},
          devDependencies: {},
        }),
      );
    });

    it('handles a project with no dependencies', async () => {
      const manifest = detectAndParseManifest(projectPath);
      expect(manifest).not.toBeNull();
      expect(manifest!.dependencies.size).toBe(0);

      const riskDb: RiskDatabase = { entries: [], lastUpdated: new Date().toISOString() };
      const result = await analyzeProject(manifest!, riskDb, { cacheDir, skipNetwork: true });

      expect(result.summary.totalDependencies).toBe(0);
      expect(result.dependencies).toHaveLength(0);
      expect(result.riskyVersions).toHaveLength(0);
      expect(result.upgradePlan).toHaveLength(0);
      expect(result.cves).toHaveLength(0);
    });
  });

  describe('Unsupported project', () => {
    let projectPath: string;

    beforeEach(() => {
      projectPath = createProjectDir('unsupported-project');
      // No package.json, requirements.txt, or pyproject.toml
    });

    it('returns null for unsupported project', () => {
      const manifest = detectAndParseManifest(projectPath);
      expect(manifest).toBeNull();
    });
  });

  describe('Cache directory isolation', () => {
    let projectPath: string;
    let cacheDir1: string;
    let cacheDir2: string;

    beforeEach(() => {
      projectPath = createProjectDir('cache-test-project');
      writeFileSync(
        join(projectPath, 'package.json'),
        JSON.stringify({
          name: 'cache-test',
          version: '1.0.0',
          dependencies: {
            'lodash': '4.17.20',
          },
          devDependencies: {},
        }),
      );
      cacheDir1 = join(tmpDir, 'cache1');
      cacheDir2 = join(tmpDir, 'cache2');
    });

    it('uses separate cache directories', async () => {
      const manifest = detectAndParseManifest(projectPath);
      const riskDb: RiskDatabase = { entries: [], lastUpdated: new Date().toISOString() };

      // Run analysis with cacheDir1
      const result1 = await analyzeProject(manifest!, riskDb, { cacheDir: cacheDir1, skipNetwork: false });

      // Run analysis with cacheDir2
      const result2 = await analyzeProject(manifest!, riskDb, { cacheDir: cacheDir2, skipNetwork: false });

      // Both should produce results (may differ due to network)
      expect(result1.summary.totalDependencies).toBe(1);
      expect(result2.summary.totalDependencies).toBe(1);
    });
  });
});
