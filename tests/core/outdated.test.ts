import { describe, it, expect } from 'vitest';
import {
  isOutdated,
  getNpmLatestVersion,
  getPyPiLatestVersion,
  checkPackageVersion,
  detectOutdated,
} from '../../src/core/outdated.js';
import type { ProjectManifest } from '../../src/core/index.js';

// ---------------------------------------------------------------------------
// isOutdated tests
// ---------------------------------------------------------------------------

describe('isOutdated', () => {
  it('returns false when current version is empty', () => {
    expect(isOutdated('', '1.0.0')).toBe(false);
    expect(isOutdated('  ', '1.0.0')).toBe(false);
    expect(isOutdated('', '')).toBe(false);
  });

  it('returns false when latest version is empty', () => {
    expect(isOutdated('1.0.0', '')).toBe(false);
    expect(isOutdated('1.0.0', '  ')).toBe(false);
  });

  it('returns false when both versions are empty', () => {
    expect(isOutdated('', '')).toBe(false);
  });

  it('detects outdated semver versions', () => {
    expect(isOutdated('1.0.0', '2.0.0')).toBe(true);
    expect(isOutdated('1.0.0', '1.1.0')).toBe(true);
    expect(isOutdated('1.0.0', '1.0.1')).toBe(true);
  });

  it('returns false when versions are equal', () => {
    expect(isOutdated('1.0.0', '1.0.0')).toBe(false);
  });

  it('returns false when current version is newer', () => {
    expect(isOutdated('2.0.0', '1.0.0')).toBe(false);
  });

  it('strips semver range operators from current version', () => {
    expect(isOutdated('^1.0.0', '2.0.0')).toBe(true);
    expect(isOutdated('~1.0.0', '2.0.0')).toBe(true);
    expect(isOutdated('>=1.0.0', '2.0.0')).toBe(true);
    expect(isOutdated('<=1.0.0', '2.0.0')).toBe(true);
    expect(isOutdated('1.0.0', '2.0.0')).toBe(true);
  });

  it('returns false when latest is pre-release and current is stable', () => {
    expect(isOutdated('1.0.0', '2.0.0-beta.1')).toBe(false);
    expect(isOutdated('1.0.0', '2.0.0-alpha')).toBe(false);
    expect(isOutdated('1.0.0', '2.0.0-rc.1')).toBe(false);
  });

  it('compares pre-release versions correctly', () => {
    expect(isOutdated('1.0.0-beta.1', '1.0.0-beta.2')).toBe(true);
    expect(isOutdated('1.0.0-beta.2', '1.0.0-beta.2')).toBe(false);
    expect(isOutdated('1.0.0-beta.2', '1.0.0-beta.1')).toBe(false);
  });

  it('handles versions with v prefix', () => {
    expect(isOutdated('v1.0.0', 'v2.0.0')).toBe(true);
    expect(isOutdated('v1.0.0', 'v1.0.0')).toBe(false);
  });

  it('handles versions with = prefix', () => {
    expect(isOutdated('=1.0.0', '=2.0.0')).toBe(true);
  });

  it('handles complex version strings', () => {
    expect(isOutdated('1.2.3-beta.1', '1.2.3-beta.2')).toBe(true);
    expect(isOutdated('1.2.3-alpha.1', '1.2.3-beta.1')).toBe(true);
  });

  it('handles versions with different digit counts', () => {
    expect(isOutdated('1.0.0', '1.0.10')).toBe(true);
    expect(isOutdated('1.0.9', '1.0.10')).toBe(true);
  });

  it('handles versions with pre-release identifiers', () => {
    expect(isOutdated('1.0.0-alpha', '1.0.0-beta')).toBe(true);
    expect(isOutdated('1.0.0-beta', '1.0.0-alpha')).toBe(false);
    expect(isOutdated('1.0.0-alpha', '1.0.0-alpha')).toBe(false);
  });

  it('handles mixed numeric and string parts', () => {
    expect(isOutdated('1.2.3', '1.2.3-beta')).toBe(false);
    expect(isOutdated('1.2.3-beta.1', '1.2.3-beta.2')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Registry API tests (with mocking)
// ---------------------------------------------------------------------------

describe('getNpmLatestVersion', () => {
  it('returns undefined for non-existent package', async () => {
    const result = await getNpmLatestVersion('nonexistent-package-xyz-12345');
    expect(result).toBeUndefined();
  });

  it('returns undefined on network error', async () => {
    const result = await getNpmLatestVersion('invalid+hostname');
    expect(result).toBeUndefined();
  });
});

describe('getPyPiLatestVersion', () => {
  it('returns undefined for non-existent package', async () => {
    const result = await getPyPiLatestVersion('nonexistent-package-xyz-12345');
    expect(result).toBeUndefined();
  }, 10000);

  it('returns undefined on network error', async () => {
    const result = await getPyPiLatestVersion('invalid+hostname');
    expect(result).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// checkPackageVersion tests
// ---------------------------------------------------------------------------

describe('checkPackageVersion', () => {
  it('returns undefined latestVersion for non-existent npm package', async () => {
    const result = await checkPackageVersion(
      'nonexistent-package-xyz-12345',
      '1.0.0',
      'npm',
    );
    expect(result.latestVersion).toBeUndefined();
    expect(result.isOutdated).toBe(false);
  });

  it('returns undefined latestVersion for non-existent pypi package', async () => {
    const result = await checkPackageVersion(
      'nonexistent-package-xyz-12345',
      '1.0.0',
      'pypi',
    );
    expect(result.latestVersion).toBeUndefined();
    expect(result.isOutdated).toBe(false);
  });

  it('returns undefined on network error', async () => {
    const result = await checkPackageVersion(
      'invalid+hostname',
      '1.0.0',
      'npm',
    );
    expect(result.latestVersion).toBeUndefined();
    expect(result.isOutdated).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// detectOutdated tests
// ---------------------------------------------------------------------------

describe('detectOutdated', () => {
  it('returns empty array when skipNetwork is true', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map([['jest', '^29.0.0']]),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest, { skipNetwork: true });
    expect(results).toEqual([]);
  });

  it('returns empty array for non-existent packages', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['nonexistent-package-xyz-12345', '^1.0.0']]),
      devDependencies: new Map([['another-nonexistent-xyz', '^2.0.0']]),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest);
    // All should have undefined latestVersion and false isOutdated
    for (const result of results) {
      expect(result.latestVersion).toBeUndefined();
      expect(result.isOutdated).toBe(false);
    }
    expect(results.length).toBe(2);
  });

  it('checks both dependencies and devDependencies for node projects', { timeout: 15000 }, async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map([['jest', '^29.0.0']]),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest);
    expect(results.length).toBe(2);
    const names = results.map((r) => r.name);
    expect(names).toContain('express');
    expect(names).toContain('jest');
  });

  it('checks only dependencies for python projects', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([['requests', '2.28.0']]),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest);
    expect(results.length).toBe(1);
    expect(results[0].name).toBe('requests');
  });

  it('handles empty dependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map(),
      devDependencies: new Map(),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest);
    expect(results).toEqual([]);
  });

  it('handles python project with no devDependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([['flask', '2.3.0']]),
      path: '/fake/path',
    };

    const results = await detectOutdated(manifest);
    expect(results.length).toBe(1);
    expect(results[0].name).toBe('flask');
  });
});
