import { describe, it, expect } from 'vitest';
import type { RiskDatabase, RiskEntry } from '../../src/core/index.js';
import {
  checkSingleRisk,
  checkRiskyVersions,
  getRiskyFindings,
  getFindingsBySeverity,
  getRiskSummary,
  getRiskyPackageNames,
  type RiskFinding,
} from '../../src/core/riskyVersions.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeDb(entries: RiskEntry[]): RiskDatabase {
  return {
    entries,
    lastUpdated: new Date().toISOString(),
  };
}

const sampleDb = makeDb([
  { name: 'lodash', versions: ['4.17.15', '4.17.16'], reason: 'Prototype pollution', severity: 'high' },
  { name: 'express', versions: ['4.16.0'], reason: 'Open redirect', severity: 'medium' },
  { name: 'axios', versions: ['0.21.0'], reason: 'SSRF vulnerability', severity: 'critical' },
  { name: 'moment', versions: ['2.29.0'], reason: 'ReDoS vulnerability', severity: 'low' },
  { name: 'requests', versions: ['2.20.0', '2.20.1'], reason: 'Session fixation', severity: 'critical' },
  { name: 'flask', versions: ['1.0.0'], reason: 'Debug mode exposed', severity: 'high' },
]);

// ---------------------------------------------------------------------------
// checkSingleRisk
// ---------------------------------------------------------------------------

describe('checkSingleRisk', () => {
  it('returns a risky finding when version matches exactly', () => {
    const finding = checkSingleRisk('lodash', '4.17.15', sampleDb);

    expect(finding.name).toBe('lodash');
    expect(finding.installedVersion).toBe('4.17.15');
    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('high');
    expect(finding.reason).toBe('Prototype pollution');
    expect(finding.riskEntry).toBeDefined();
    expect(finding.riskEntry!.name).toBe('lodash');
  });

  it('returns a risky finding with v prefix', () => {
    const finding = checkSingleRisk('lodash', 'v4.17.16', sampleDb);

    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('high');
  });

  it('returns a non-risky finding when version is not in DB', () => {
    const finding = checkSingleRisk('lodash', '4.17.21', sampleDb);

    expect(finding.name).toBe('lodash');
    expect(finding.installedVersion).toBe('4.17.21');
    expect(finding.isRisky).toBe(false);
    expect(finding.severity).toBe('none');
    expect(finding.riskEntry).toBeUndefined();
  });

  it('returns a non-risky finding for unknown package', () => {
    const finding = checkSingleRisk('nonexistent', '1.0.0', sampleDb);

    expect(finding.isRisky).toBe(false);
    expect(finding.severity).toBe('none');
  });

  it('is case-insensitive for package name', () => {
    const finding = checkSingleRisk('Lodash', '4.17.15', sampleDb);

    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('high');
  });

  it('marks devDependency flag correctly', () => {
    const finding = checkSingleRisk('lodash', '4.17.15', sampleDb, true);

    expect(finding.isDevDependency).toBe(true);
  });

  it('does not mark devDependency flag for regular dependencies', () => {
    const finding = checkSingleRisk('lodash', '4.17.15', sampleDb, false);

    expect(finding.isDevDependency).toBeUndefined();
  });

  it('handles empty version string', () => {
    const finding = checkSingleRisk('lodash', '', sampleDb);

    expect(finding.isRisky).toBe(false);
    expect(finding.severity).toBe('none');
  });

  it('handles version with = prefix', () => {
    const db = makeDb([
      { name: 'test-pkg', versions: ['1.0.0'], reason: 'test', severity: 'medium' },
    ]);

    const finding = checkSingleRisk('test-pkg', '=1.0.0', db);

    expect(finding.isRisky).toBe(true);
  });

  it('handles version with ^ prefix', () => {
    const db = makeDb([
      { name: 'test-pkg', versions: ['1.0.0'], reason: 'test', severity: 'medium' },
    ]);

    const finding = checkSingleRisk('test-pkg', '^1.0.0', db);

    expect(finding.isRisky).toBe(true);
  });

  it('handles version with ~ prefix', () => {
    const db = makeDb([
      { name: 'test-pkg', versions: ['1.0.0'], reason: 'test', severity: 'medium' },
    ]);

    const finding = checkSingleRisk('test-pkg', '~1.0.0', db);

    expect(finding.isRisky).toBe(true);
  });

  it('handles version with >= prefix', () => {
    const db = makeDb([
      { name: 'test-pkg', versions: ['1.0.0'], reason: 'test', severity: 'medium' },
    ]);

    const finding = checkSingleRisk('test-pkg', '>=1.0.0', db);

    expect(finding.isRisky).toBe(true);
  });

  it('returns the first matching entry when multiple entries exist', () => {
    const db = makeDb([
      { name: 'lodash', versions: ['4.17.15'], reason: 'First reason', severity: 'high' },
      { name: 'lodash', versions: ['4.17.15'], reason: 'Second reason', severity: 'critical' },
    ]);

    const finding = checkSingleRisk('lodash', '4.17.15', db);

    expect(finding.isRisky).toBe(true);
    expect(finding.reason).toBe('First reason');
    expect(finding.severity).toBe('high');
  });

  it('handles critical severity', () => {
    const finding = checkSingleRisk('axios', '0.21.0', sampleDb);

    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('critical');
  });

  it('handles low severity', () => {
    const finding = checkSingleRisk('moment', '2.29.0', sampleDb);

    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('low');
  });

  it('handles medium severity', () => {
    const finding = checkSingleRisk('express', '4.16.0', sampleDb);

    expect(finding.isRisky).toBe(true);
    expect(finding.severity).toBe('medium');
  });
});

// ---------------------------------------------------------------------------
// checkRiskyVersions
// ---------------------------------------------------------------------------

describe('checkRiskyVersions', () => {
  it('checks all dependencies in a Node.js manifest', () => {
    const manifest = {
      type: 'node' as const,
      dependencies: new Map([
        ['lodash', '4.17.15'],
        ['express', '4.17.1'],
        ['axios', '0.21.0'],
      ]),
      devDependencies: new Map([
        ['moment', '2.29.0'],
      ]),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    expect(findings).toHaveLength(4);

    const lodashFinding = findings.find((f) => f.name === 'lodash');
    expect(lodashFinding?.isRisky).toBe(true);

    const expressFinding = findings.find((f) => f.name === 'express');
    expect(expressFinding?.isRisky).toBe(false);

    const axiosFinding = findings.find((f) => f.name === 'axios');
    expect(axiosFinding?.isRisky).toBe(true);

    const momentFinding = findings.find((f) => f.name === 'moment');
    expect(momentFinding?.isRisky).toBe(true);
  });

  it('checks dependencies for a Python manifest', () => {
    const manifest = {
      type: 'python' as const,
      dependencies: new Map([
        ['requests', '2.20.0'],
        ['flask', '2.0.0'],
      ]),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    expect(findings).toHaveLength(2);

    const requestsFinding = findings.find((f) => f.name === 'requests');
    expect(requestsFinding?.isRisky).toBe(true);

    const flaskFinding = findings.find((f) => f.name === 'flask');
    expect(flaskFinding?.isRisky).toBe(false);
  });

  it('returns findings for all dependencies including safe ones', () => {
    const manifest = {
      type: 'node' as const,
      dependencies: new Map([
        ['lodash', '4.17.21'],
        ['express', '4.17.1'],
      ]),
      devDependencies: new Map(),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.isRisky === false)).toBe(true);
  });

  it('handles empty manifest', () => {
    const manifest = {
      type: 'node' as const,
      dependencies: new Map(),
      devDependencies: new Map(),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    expect(findings).toHaveLength(0);
  });

  it('handles manifest with no devDependencies', () => {
    const manifest = {
      type: 'node' as const,
      dependencies: new Map([['lodash', '4.17.15']]),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    expect(findings).toHaveLength(1);
    expect(findings[0].isRisky).toBe(true);
  });

  it('marks devDependencies correctly for Node.js', () => {
    const manifest = {
      type: 'node' as const,
      dependencies: new Map([['lodash', '4.17.15']]),
      devDependencies: new Map([['moment', '2.29.0']]),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    const lodashFinding = findings.find((f) => f.name === 'lodash');
    expect(lodashFinding?.isDevDependency).toBeUndefined();

    const momentFinding = findings.find((f) => f.name === 'moment');
    expect(momentFinding?.isDevDependency).toBe(true);
  });

  it('does not set devDependency flag for Python manifests', () => {
    const manifest = {
      type: 'python' as const,
      dependencies: new Map([['requests', '2.20.0']]),
      path: '/fake/project',
    };

    const findings = checkRiskyVersions(manifest, sampleDb);

    const requestsFinding = findings[0];
    expect(requestsFinding.isDevDependency).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// getRiskyFindings
// ---------------------------------------------------------------------------

describe('getRiskyFindings', () => {
  it('returns only risky findings', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'express', installedVersion: '4.17.1', isRisky: false, severity: 'none' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
      { name: 'moment', installedVersion: '2.29.0', isRisky: false, severity: 'none' },
    ];

    const risky = getRiskyFindings(findings);

    expect(risky).toHaveLength(2);
    expect(risky.every((f) => f.isRisky)).toBe(true);
    expect(risky.map((f) => f.name)).toEqual(['lodash', 'axios']);
  });

  it('returns empty array when no risky findings', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.21', isRisky: false, severity: 'none' },
      { name: 'express', installedVersion: '4.17.1', isRisky: false, severity: 'none' },
    ];

    const risky = getRiskyFindings(findings);

    expect(risky).toHaveLength(0);
  });

  it('returns all findings when all are risky', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
    ];

    const risky = getRiskyFindings(findings);

    expect(risky).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// getFindingsBySeverity
// ---------------------------------------------------------------------------

describe('getFindingsBySeverity', () => {
  it('returns findings matching the severity', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'express', installedVersion: '4.16.0', isRisky: true, severity: 'medium' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
      { name: 'moment', installedVersion: '2.29.0', isRisky: true, severity: 'low' },
      { name: 'safe', installedVersion: '1.0.0', isRisky: false, severity: 'none' },
    ];

    const high = getFindingsBySeverity(findings, 'high');
    expect(high).toHaveLength(1);
    expect(high[0].name).toBe('lodash');

    const medium = getFindingsBySeverity(findings, 'medium');
    expect(medium).toHaveLength(1);
    expect(medium[0].name).toBe('express');

    const critical = getFindingsBySeverity(findings, 'critical');
    expect(critical).toHaveLength(1);
    expect(critical[0].name).toBe('axios');

    const low = getFindingsBySeverity(findings, 'low');
    expect(low).toHaveLength(1);
    expect(low[0].name).toBe('moment');

    const none = getFindingsBySeverity(findings, 'none');
    expect(none).toHaveLength(1);
    expect(none[0].name).toBe('safe');
  });

  it('returns empty array when no findings match severity', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
    ];

    const critical = getFindingsBySeverity(findings, 'critical');
    expect(critical).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// getRiskSummary
// ---------------------------------------------------------------------------

describe('getRiskSummary', () => {
  it('returns correct counts by severity', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'express', installedVersion: '4.16.0', isRisky: true, severity: 'medium' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
      { name: 'moment', installedVersion: '2.29.0', isRisky: true, severity: 'low' },
      { name: 'safe', installedVersion: '1.0.0', isRisky: false, severity: 'none' },
      { name: 'another-high', installedVersion: '1.0.0', isRisky: true, severity: 'high' },
    ];

    const summary = getRiskSummary(findings);

    expect(summary.critical).toBe(1);
    expect(summary.high).toBe(2);
    expect(summary.medium).toBe(1);
    expect(summary.low).toBe(1);
    expect(summary.none).toBe(0);
  });

  it('returns all zeros for empty findings', () => {
    const summary = getRiskSummary([]);

    expect(summary.critical).toBe(0);
    expect(summary.high).toBe(0);
    expect(summary.medium).toBe(0);
    expect(summary.low).toBe(0);
    expect(summary.none).toBe(0);
  });

  it('does not count non-risky findings', () => {
    const findings: RiskFinding[] = [
      { name: 'safe1', installedVersion: '1.0.0', isRisky: false, severity: 'none' },
      { name: 'safe2', installedVersion: '2.0.0', isRisky: false, severity: 'none' },
    ];

    const summary = getRiskSummary(findings);

    expect(summary.critical).toBe(0);
    expect(summary.high).toBe(0);
    expect(summary.medium).toBe(0);
    expect(summary.low).toBe(0);
    expect(summary.none).toBe(0);
  });

  it('counts only risky findings regardless of severity', () => {
    const findings: RiskFinding[] = [
      { name: 'risky1', installedVersion: '1.0.0', isRisky: true, severity: 'critical' },
      { name: 'risky2', installedVersion: '1.0.0', isRisky: true, severity: 'critical' },
      { name: 'risky3', installedVersion: '1.0.0', isRisky: true, severity: 'critical' },
    ];

    const summary = getRiskSummary(findings);

    expect(summary.critical).toBe(3);
    expect(summary.high).toBe(0);
    expect(summary.medium).toBe(0);
    expect(summary.low).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// getRiskyPackageNames
// ---------------------------------------------------------------------------

describe('getRiskyPackageNames', () => {
  it('returns unique risky package names', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'express', installedVersion: '4.17.1', isRisky: false, severity: 'none' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
      { name: 'moment', installedVersion: '2.29.0', isRisky: false, severity: 'none' },
    ];

    const names = getRiskyPackageNames(findings);

    expect(names).toHaveLength(2);
    expect(names).toContain('lodash');
    expect(names).toContain('axios');
  });

  it('returns empty array when no risky findings', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.21', isRisky: false, severity: 'none' },
      { name: 'express', installedVersion: '4.17.1', isRisky: false, severity: 'none' },
    ];

    const names = getRiskyPackageNames(findings);

    expect(names).toHaveLength(0);
  });

  it('deduplicates package names', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
    ];

    const names = getRiskyPackageNames(findings);

    expect(names).toHaveLength(1);
    expect(names[0]).toBe('lodash');
  });

  it('returns all names when all are risky', () => {
    const findings: RiskFinding[] = [
      { name: 'lodash', installedVersion: '4.17.15', isRisky: true, severity: 'high' },
      { name: 'axios', installedVersion: '0.21.0', isRisky: true, severity: 'critical' },
      { name: 'moment', installedVersion: '2.29.0', isRisky: true, severity: 'low' },
    ];

    const names = getRiskyPackageNames(findings);

    expect(names).toHaveLength(3);
    expect(names).toContain('lodash');
    expect(names).toContain('axios');
    expect(names).toContain('moment');
  });
});
