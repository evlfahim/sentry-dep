import { describe, it, expect } from 'vitest';
import {
  extractBaseVersion,
  getBumpType,
  isBreakingChange,
  generateRecommendation,
  generateUpgradePlan,
  generateUpgradePlanFull,
  getRecommendationsByBumpType,
  getBreakingChanges,
  getSafeChanges,
  getUpgradeSummary,
  getSafeVersionPackages,
  isVersionRisky,
  findLatestSafeVersion,
  type UpgradeRecommendation,
} from '../../src/core/upgradePlan.js';
import type { RiskDatabase, ProjectManifest } from '../../src/core/index.js';
import { createTempDir } from '../helpers.js';

// ---------------------------------------------------------------------------
// extractBaseVersion tests
// ---------------------------------------------------------------------------

describe('extractBaseVersion', () => {
  it('returns empty string for empty input', () => {
    expect(extractBaseVersion('')).toBe('');
    expect(extractBaseVersion('  ')).toBe('');
    expect(extractBaseVersion(undefined as unknown as string)).toBe('');
  });

  it('strips ^ prefix', () => {
    expect(extractBaseVersion('^4.18.0')).toBe('4.18.0');
  });

  it('strips ~ prefix', () => {
    expect(extractBaseVersion('~2.3.0')).toBe('2.3.0');
  });

  it('strips >= prefix', () => {
    expect(extractBaseVersion('>=1.0.0')).toBe('1.0.0');
  });

  it('strips <= prefix', () => {
    expect(extractBaseVersion('<=3.0.0')).toBe('3.0.0');
  });

  it('strips > prefix', () => {
    expect(extractBaseVersion('>1.0.0')).toBe('1.0.0');
  });

  it('strips < prefix', () => {
    expect(extractBaseVersion('<2.0.0')).toBe('2.0.0');
  });

  it('strips = prefix', () => {
    expect(extractBaseVersion('=1.0.0')).toBe('1.0.0');
  });

  it('strips != prefix', () => {
    expect(extractBaseVersion('!=0.0.1')).toBe('0.0.1');
  });

  it('returns version as-is when no prefix', () => {
    expect(extractBaseVersion('1.0.0')).toBe('1.0.0');
  });

  it('handles versions with v prefix', () => {
    expect(extractBaseVersion('v1.0.0')).toBe('v1.0.0');
  });

  it('handles complex version specifiers', () => {
    expect(extractBaseVersion('^2.0.0-beta.1')).toBe('2.0.0-beta.1');
  });
});

// ---------------------------------------------------------------------------
// getBumpType tests
// ---------------------------------------------------------------------------

describe('getBumpType', () => {
  it('returns "major" for major version bump', () => {
    expect(getBumpType('1.0.0', '2.0.0')).toBe('major');
    expect(getBumpType('1.0.0', '3.0.0')).toBe('major');
    expect(getBumpType('1.2.3', '2.0.0')).toBe('major');
  });

  it('returns "minor" for minor version bump', () => {
    expect(getBumpType('1.0.0', '1.1.0')).toBe('minor');
    expect(getBumpType('1.2.3', '1.3.0')).toBe('minor');
  });

  it('returns "patch" for patch version bump', () => {
    expect(getBumpType('1.0.0', '1.0.1')).toBe('patch');
    expect(getBumpType('1.2.3', '1.2.4')).toBe('patch');
  });

  it('returns "unknown" for equal versions', () => {
    expect(getBumpType('1.0.0', '1.0.0')).toBe('unknown');
  });

  it('returns "unknown" for invalid versions', () => {
    expect(getBumpType('invalid', '1.0.0')).toBe('unknown');
    expect(getBumpType('1.0.0', 'invalid')).toBe('unknown');
    expect(getBumpType('invalid', 'invalid')).toBe('unknown');
  });

  it('returns "unknown" for pre-release versions', () => {
    expect(getBumpType('1.0.0-alpha', '1.0.0-beta')).toBe('unknown');
  });
});

// ---------------------------------------------------------------------------
// isBreakingChange tests
// ---------------------------------------------------------------------------

describe('isBreakingChange', () => {
  it('returns true for major version bump', () => {
    expect(isBreakingChange('1.0.0', '2.0.0')).toBe(true);
    expect(isBreakingChange('4.18.0', '5.0.0')).toBe(true);
  });

  it('returns false for minor version bump', () => {
    expect(isBreakingChange('1.0.0', '1.1.0')).toBe(false);
  });

  it('returns false for patch version bump', () => {
    expect(isBreakingChange('1.0.0', '1.0.1')).toBe(false);
  });

  it('returns false for equal versions', () => {
    expect(isBreakingChange('1.0.0', '1.0.0')).toBe(false);
  });

  it('returns false for invalid versions', () => {
    expect(isBreakingChange('invalid', '1.0.0')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// isVersionRisky tests
// ---------------------------------------------------------------------------

describe('isVersionRisky', () => {
  const db: RiskDatabase = {
    entries: [
      {
        name: 'express',
        versions: ['4.17.0', '4.17.1'],
        reason: 'SQL injection vulnerability',
        severity: 'critical',
      },
      {
        name: 'lodash',
        versions: ['4.17.20'],
        reason: 'Prototype pollution',
        severity: 'high',
      },
    ],
    lastUpdated: new Date().toISOString(),
  };

  it('returns the risk entry for a risky version', () => {
    const result = isVersionRisky('express', '4.17.0', db);
    expect(result).toBeDefined();
    expect(result?.name).toBe('express');
    expect(result?.severity).toBe('critical');
  });

  it('returns undefined for a safe version', () => {
    const result = isVersionRisky('express', '4.18.0', db);
    expect(result).toBeUndefined();
  });

  it('handles case-insensitive package names', () => {
    const result = isVersionRisky('EXPRESS', '4.17.0', db);
    expect(result).toBeDefined();
  });

  it('handles version with v prefix', () => {
    const result = isVersionRisky('lodash', 'v4.17.20', db);
    expect(result).toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// findLatestSafeVersion tests
// ---------------------------------------------------------------------------

describe('findLatestSafeVersion', () => {
  const db: RiskDatabase = {
    entries: [
      {
        name: 'express',
        versions: ['4.17.0', '4.17.1'],
        reason: 'SQL injection vulnerability',
        severity: 'critical',
      },
    ],
    lastUpdated: new Date().toISOString(),
  };

  it('returns the first risky version when risky entries exist', () => {
    const result = findLatestSafeVersion('express', db);
    expect(result).toBe('4.17.0');
  });

  it('returns undefined when no risky entries exist', () => {
    const result = findLatestSafeVersion('nonexistent', db);
    expect(result).toBeUndefined();
  });

  it('handles case-insensitive package names', () => {
    const result = findLatestSafeVersion('EXPRESS', db);
    expect(result).toBe('4.17.0');
  });
});

// ---------------------------------------------------------------------------
// generateRecommendation tests
// ---------------------------------------------------------------------------

describe('generateRecommendation', () => {
  const db: RiskDatabase = {
    entries: [
      {
        name: 'express',
        versions: ['5.0.0'],
        reason: 'Breaking API changes',
        severity: 'medium',
      },
      {
        name: 'lodash',
        versions: ['4.17.20'],
        reason: 'Prototype pollution',
        severity: 'high',
      },
    ],
    lastUpdated: new Date().toISOString(),
  };

  it('returns undefined when not outdated', () => {
    const result = generateRecommendation('express', '^4.18.0', '4.18.0', db);
    expect(result).toBeUndefined();
  });

  it('returns undefined when no latest version', () => {
    const result = generateRecommendation('express', '^4.18.0', '', db);
    expect(result).toBeUndefined();
  });

  it('generates a recommendation for a minor version upgrade', () => {
    const result = generateRecommendation('express', '^4.18.0', '4.18.1', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.name).toBe('express');
    expect(rec.fromVersion).toBe('^4.18.0');
    expect(rec.fromBaseVersion).toBe('4.18.0');
    expect(rec.toVersion).toBe('4.18.1');
    expect(rec.isBreaking).toBe(false);
    expect(rec.bumpType).toBe('patch');
    expect(rec.isLatestRisky).toBe(false);
    expect(rec.hasSafeVersion).toBe(false);
  });

  it('generates a recommendation for a major version upgrade', () => {
    const result = generateRecommendation('express', '^4.18.0', '5.0.0', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.name).toBe('express');
    expect(rec.isBreaking).toBe(true);
    expect(rec.bumpType).toBe('major');
    expect(rec.isLatestRisky).toBe(true);
    expect(rec.riskEntry).toBeDefined();
    expect(rec.riskEntry?.reason).toBe('Breaking API changes');
  });

  it('marks a risky latest version', () => {
    const result = generateRecommendation('lodash', '^4.17.19', '4.17.20', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.isLatestRisky).toBe(true);
    expect(rec.riskEntry).toBeDefined();
    expect(rec.riskEntry?.severity).toBe('high');
  });

  it('sets hasSafeVersion when a safe candidate is found', () => {
    // express latest is 5.0.0 (risky), current is 4.18.0
    // The safe candidate would be 4.18.1 (one patch above current)
    const result = generateRecommendation('express', '^4.18.0', '5.0.0', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.hasSafeVersion).toBe(true);
    expect(rec.safeVersion).toBe('4.18.1');
  });

  it('marks devDependency flag', () => {
    const result = generateRecommendation('express', '^4.18.0', '4.18.1', db, true);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.isDevDependency).toBe(true);
  });

  it('generates appropriate reason for major upgrade', () => {
    const result = generateRecommendation('express', '^4.18.0', '5.0.0', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.reason).toContain('Major version upgrade');
    expect(rec.reason).toContain('breaking changes');
  });

  it('generates appropriate reason for minor upgrade', () => {
    const result = generateRecommendation('express', '^4.18.0', '4.19.0', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.reason).toContain('Minor version upgrade');
    expect(rec.reason).toContain('new features');
  });

  it('generates appropriate reason for patch upgrade', () => {
    const result = generateRecommendation('express', '^4.18.0', '4.18.1', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.reason).toContain('Patch version upgrade');
    expect(rec.reason).toContain('bug fixes');
  });

  it('includes risky warning in reason when latest is risky', () => {
    const result = generateRecommendation('lodash', '^4.17.19', '4.17.20', db);
    expect(result).toBeDefined();
    const rec = result as UpgradeRecommendation;
    expect(rec.reason).toContain('risky');
  });
});

// ---------------------------------------------------------------------------
// generateUpgradePlan tests
// ---------------------------------------------------------------------------

describe('generateUpgradePlan', () => {
  const db: RiskDatabase = {
    entries: [
      {
        name: 'express',
        versions: ['5.0.0'],
        reason: 'Breaking API changes',
        severity: 'medium',
      },
    ],
    lastUpdated: new Date().toISOString(),
  };

  const manifest: ProjectManifest = {
    type: 'node',
    dependencies: new Map([
      ['express', '^4.18.0'],
      ['lodash', '^4.17.19'],
    ]),
    devDependencies: new Map([
      ['jest', '^29.0.0'],
    ]),
    path: '/fake/path',
  };

  const outdatedResults: Array<{
    name: string;
    currentVersion: string;
    latestVersion?: string;
    isOutdated: boolean;
  }> = [
    { name: 'express', currentVersion: '^4.18.0', latestVersion: '5.0.0', isOutdated: true },
    { name: 'lodash', currentVersion: '^4.17.19', latestVersion: '4.17.21', isOutdated: true },
    { name: 'jest', currentVersion: '^29.0.0', latestVersion: '29.7.0', isOutdated: true },
    { name: 'safe-pkg', currentVersion: '^1.0.0', latestVersion: '1.0.0', isOutdated: false },
  ];

  it('generates recommendations for outdated packages', () => {
    const result = generateUpgradePlan(manifest, db, outdatedResults);
    expect(result.length).toBe(3); // express, lodash, jest (safe-pkg is not outdated)
  });

  it('marks express as a breaking change', () => {
    const result = generateUpgradePlan(manifest, db, outdatedResults);
    const expressRec = result.find((r) => r.name === 'express');
    expect(expressRec).toBeDefined();
    expect(expressRec?.isBreaking).toBe(true);
  });

  it('marks jest as a devDependency', () => {
    const result = generateUpgradePlan(manifest, db, outdatedResults);
    const jestRec = result.find((r) => r.name === 'jest');
    expect(jestRec).toBeDefined();
    expect(jestRec?.isDevDependency).toBe(true);
  });

  it('marks express as risky', () => {
    const result = generateUpgradePlan(manifest, db, outdatedResults);
    const expressRec = result.find((r) => r.name === 'express');
    expect(expressRec?.isLatestRisky).toBe(true);
  });

  it('skips non-outdated packages', () => {
    const result = generateUpgradePlan(manifest, db, outdatedResults);
    const names = result.map((r) => r.name);
    expect(names).not.toContain('safe-pkg');
  });

  it('skips packages with no latest version', () => {
    const results = generateUpgradePlan(manifest, db, [
      { name: 'ghost', currentVersion: '^1.0.0', latestVersion: undefined, isOutdated: true },
    ]);
    expect(results.length).toBe(0);
  });

  it('handles Python manifest (no devDependencies)', () => {
    const pythonManifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([
        ['requests', '^2.28.0'],
      ]),
      path: '/fake/path',
    };

    const results = generateUpgradePlan(pythonManifest, db, [
      { name: 'requests', currentVersion: '^2.28.0', latestVersion: '2.31.0', isOutdated: true },
    ]);

    expect(results.length).toBe(1);
    expect(results[0].isDevDependency).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// generateUpgradePlanFull tests
// ---------------------------------------------------------------------------

describe('generateUpgradePlanFull', async () => {
  const db: RiskDatabase = {
    entries: [],
    lastUpdated: new Date().toISOString(),
  };

  it('returns empty array when skipNetwork is true', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map(),
      path: '/fake/path',
    };

    const result = await generateUpgradePlanFull(manifest, db, { skipNetwork: true });
    expect(result).toEqual([]);
  });

  it('returns empty array for non-existent packages', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['nonexistent-package-xyz-12345', '^1.0.0']]),
      devDependencies: new Map(),
      path: '/fake/path',
    };

    const result = await generateUpgradePlanFull(manifest, db);
    // No recommendations since the package doesn't exist (no latest version)
    expect(result.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Filter functions tests
// ---------------------------------------------------------------------------

describe('getRecommendationsByBumpType', () => {
  const recommendations: UpgradeRecommendation[] = [
    {
      name: 'express',
      fromVersion: '^4.18.0',
      fromBaseVersion: '4.18.0',
      toVersion: '5.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'lodash',
      fromVersion: '^4.17.19',
      fromBaseVersion: '4.17.19',
      toVersion: '4.17.21',
      isBreaking: false,
      bumpType: 'patch',
      reason: 'Patch version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'axios',
      fromVersion: '^1.0.0',
      fromBaseVersion: '1.0.0',
      toVersion: '1.6.0',
      isBreaking: false,
      bumpType: 'minor',
      reason: 'Minor version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
  ];

  it('filters by major bump type', () => {
    const result = getRecommendationsByBumpType(recommendations, 'major');
    expect(result.length).toBe(1);
    expect(result[0].name).toBe('express');
  });

  it('filters by minor bump type', () => {
    const result = getRecommendationsByBumpType(recommendations, 'minor');
    expect(result.length).toBe(1);
    expect(result[0].name).toBe('axios');
  });

  it('filters by patch bump type', () => {
    const result = getRecommendationsByBumpType(recommendations, 'patch');
    expect(result.length).toBe(1);
    expect(result[0].name).toBe('lodash');
  });

  it('returns empty array for unknown bump type', () => {
    const result = getRecommendationsByBumpType(recommendations, 'unknown');
    expect(result.length).toBe(0);
  });

  it('returns all when filtering by unknown on empty array', () => {
    const result = getRecommendationsByBumpType([], 'major');
    expect(result.length).toBe(0);
  });
});

describe('getBreakingChanges', () => {
  const recommendations: UpgradeRecommendation[] = [
    {
      name: 'express',
      fromVersion: '^4.18.0',
      fromBaseVersion: '4.18.0',
      toVersion: '5.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'lodash',
      fromVersion: '^4.17.19',
      fromBaseVersion: '4.17.19',
      toVersion: '4.17.21',
      isBreaking: false,
      bumpType: 'patch',
      reason: 'Patch version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
  ];

  it('returns only breaking changes', () => {
    const result = getBreakingChanges(recommendations);
    expect(result.length).toBe(1);
    expect(result[0].name).toBe('express');
  });

  it('returns empty array when no breaking changes', () => {
    const result = getBreakingChanges([
      {
        name: 'lodash',
        fromVersion: '^4.17.19',
        fromBaseVersion: '4.17.19',
        toVersion: '4.17.21',
        isBreaking: false,
        bumpType: 'patch',
        reason: 'Patch version upgrade',
        isLatestRisky: false,
        hasSafeVersion: false,
      },
    ]);
    expect(result.length).toBe(0);
  });
});

describe('getSafeChanges', () => {
  const recommendations: UpgradeRecommendation[] = [
    {
      name: 'express',
      fromVersion: '^4.18.0',
      fromBaseVersion: '4.18.0',
      toVersion: '5.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'lodash',
      fromVersion: '^4.17.19',
      fromBaseVersion: '4.17.19',
      toVersion: '4.17.21',
      isBreaking: false,
      bumpType: 'patch',
      reason: 'Patch version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
  ];

  it('returns only safe changes', () => {
    const result = getSafeChanges(recommendations);
    expect(result.length).toBe(1);
    expect(result[0].name).toBe('lodash');
  });

  it('returns empty array when all are breaking', () => {
    const result = getSafeChanges([
      {
        name: 'express',
        fromVersion: '^4.18.0',
        fromBaseVersion: '4.18.0',
        toVersion: '5.0.0',
        isBreaking: true,
        bumpType: 'major',
        reason: 'Major version upgrade',
        isLatestRisky: false,
        hasSafeVersion: false,
      },
    ]);
    expect(result.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// getUpgradeSummary tests
// ---------------------------------------------------------------------------

describe('getUpgradeSummary', () => {
  const recommendations: UpgradeRecommendation[] = [
    {
      name: 'express',
      fromVersion: '^4.18.0',
      fromBaseVersion: '4.18.0',
      toVersion: '5.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'lodash',
      fromVersion: '^4.17.19',
      fromBaseVersion: '4.17.19',
      toVersion: '4.17.21',
      isBreaking: false,
      bumpType: 'patch',
      reason: 'Patch version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'axios',
      fromVersion: '^1.0.0',
      fromBaseVersion: '1.0.0',
      toVersion: '1.6.0',
      isBreaking: false,
      bumpType: 'minor',
      reason: 'Minor version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'another',
      fromVersion: '^1.0.0',
      fromBaseVersion: '1.0.0',
      toVersion: '2.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
  ];

  it('returns correct counts by bump type', () => {
    const result = getUpgradeSummary(recommendations);
    expect(result.major).toBe(2);
    expect(result.minor).toBe(1);
    expect(result.patch).toBe(1);
    expect(result.unknown).toBe(0);
  });

  it('returns all zeros for empty array', () => {
    const result = getUpgradeSummary([]);
    expect(result).toEqual({ major: 0, minor: 0, patch: 0, unknown: 0 });
  });
});

// ---------------------------------------------------------------------------
// getSafeVersionPackages tests
// ---------------------------------------------------------------------------

describe('getSafeVersionPackages', () => {
  const recommendations: UpgradeRecommendation[] = [
    {
      name: 'express',
      fromVersion: '^4.18.0',
      fromBaseVersion: '4.18.0',
      toVersion: '5.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: true,
      hasSafeVersion: true,
      safeVersion: '4.18.1',
    },
    {
      name: 'lodash',
      fromVersion: '^4.17.19',
      fromBaseVersion: '4.17.19',
      toVersion: '4.17.21',
      isBreaking: false,
      bumpType: 'patch',
      reason: 'Patch version upgrade',
      isLatestRisky: false,
      hasSafeVersion: false,
    },
    {
      name: 'axios',
      fromVersion: '^1.0.0',
      fromBaseVersion: '1.0.0',
      toVersion: '2.0.0',
      isBreaking: true,
      bumpType: 'major',
      reason: 'Major version upgrade',
      isLatestRisky: true,
      hasSafeVersion: true,
      safeVersion: '1.6.0',
    },
  ];

  it('returns packages with safe version alternatives', () => {
    const result = getSafeVersionPackages(recommendations);
    expect(result).toContain('express');
    expect(result).toContain('axios');
    expect(result).not.toContain('lodash');
  });

  it('returns empty array when no safe versions', () => {
    const result = getSafeVersionPackages([
      {
        name: 'lodash',
        fromVersion: '^4.17.19',
        fromBaseVersion: '4.17.19',
        toVersion: '4.17.21',
        isBreaking: false,
        bumpType: 'patch',
        reason: 'Patch version upgrade',
        isLatestRisky: false,
        hasSafeVersion: false,
      },
    ]);
    expect(result.length).toBe(0);
  });

  it('returns empty array for empty input', () => {
    const result = getSafeVersionPackages([]);
    expect(result.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Integration test: full flow with temp files
// ---------------------------------------------------------------------------

describe('integration: full upgrade plan flow', async () => {
  it('generates a complete upgrade plan from a manifest file', async () => {
    const { dir, cleanup } = await createTempDir('upgrade-plan-integration');

    try {
      // Create a mock package.json
      const fs = await import('node:fs/promises');
      await fs.writeFile(
        `${dir}/package.json`,
        JSON.stringify({
          name: 'test-project',
          version: '1.0.0',
          dependencies: {
            express: '^4.18.0',
            lodash: '^4.17.19',
          },
          devDependencies: {
            jest: '^29.0.0',
          },
        }),
      );

      // Create a risk database
      const riskDbPath = `${dir}/risk-db.json`;
      await fs.writeFile(
        riskDbPath,
        JSON.stringify({
          entries: [
            {
              name: 'express',
              versions: ['5.0.0'],
              reason: 'Breaking API changes',
              severity: 'medium',
            },
          ],
          lastUpdated: new Date().toISOString(),
        }),
      );

      const { loadRiskDatabase, parsePackageJson, generateUpgradePlan, detectOutdated } = await import(
        '../../src/core/index.js'
      );

      const db = loadRiskDatabase(riskDbPath);
      const manifest = parsePackageJson(dir);

      // Generate the plan (skip network for deterministic tests)
      const outdatedResults = await detectOutdated(manifest, { skipNetwork: true });
      const plan = generateUpgradePlan(manifest, db, outdatedResults);

      // With skipNetwork, detectOutdated returns [], so plan should be empty
      expect(plan).toEqual([]);
    } finally {
      await cleanup();
    }
  });
});
