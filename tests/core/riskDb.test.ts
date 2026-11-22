import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import {
  loadRiskDatabase,
  createRiskDatabase,
  addRiskEntry,
  removeRiskEntry,
  listRiskEntries,
  findRiskEntry,
  findRiskyVersions,
  getEntriesBySeverity,
  type RiskEntry,
} from '../../src/core/riskDb.js';
import { createTempDir } from '../helpers.js';

describe('loadRiskDatabase', () => {
  let tmp: { dir: string; cleanup: () => Promise<void> };

  beforeEach(async () => {
    tmp = await createTempDir('riskdb-json');
  });

  afterEach(async () => {
    await tmp.cleanup();
  });

  it('loads a valid JSON risk database', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    const content = {
      entries: [
        {
          name: 'lodash',
          versions: ['4.17.15', '4.17.16'],
          reason: 'Prototype pollution vulnerability',
          severity: 'high',
        },
        {
          name: 'express',
          versions: ['4.16.0'],
          reason: 'Open redirect vulnerability',
          severity: 'medium',
        },
      ],
      lastUpdated: '2024-01-15T10:30:00.000Z',
    };
    writeFileSync(dbPath, JSON.stringify(content, null, 2), 'utf-8');

    const db = loadRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(2);
    expect(db.entries[0].name).toBe('lodash');
    expect(db.entries[0].versions).toEqual(['4.17.15', '4.17.16']);
    expect(db.entries[0].reason).toBe('Prototype pollution vulnerability');
    expect(db.entries[0].severity).toBe('high');
    expect(db.entries[1].name).toBe('express');
    expect(db.entries[1].severity).toBe('medium');
    expect(db.lastUpdated).toBe('2024-01-15T10:30:00.000Z');
  });

  it('loads a valid YAML risk database', () => {
    const dbPath = join(tmp.dir, 'riskdb.yaml');
    const content = `
entries:
  - name: requests
    versions:
      - 2.20.0
      - 2.20.1
    reason: Session fixation vulnerability
    severity: critical
  - name: flask
    versions:
      - 1.0.0
    reason: Debug mode exposed
    severity: high
lastUpdated: "2024-02-20T14:00:00.000Z"
`;
    writeFileSync(dbPath, content, 'utf-8');

    const db = loadRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(2);
    expect(db.entries[0].name).toBe('requests');
    expect(db.entries[0].versions).toEqual(['2.20.0', '2.20.1']);
    expect(db.entries[0].severity).toBe('critical');
    expect(db.entries[1].name).toBe('flask');
    expect(db.entries[1].severity).toBe('high');
    expect(db.lastUpdated).toBe('2024-02-20T14:00:00.000Z');
  });

  it('loads a YAML database with .yml extension', () => {
    const dbPath = join(tmp.dir, 'riskdb.yml');
    const content = `
entries:
  - name: numpy
    versions: 1.19.0
    reason: Buffer overflow
    severity: medium
lastUpdated: "2024-03-01T08:00:00.000Z"
`;
    writeFileSync(dbPath, content, 'utf-8');

    const db = loadRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].name).toBe('numpy');
    expect(db.entries[0].versions).toEqual(['1.19.0']);
    expect(db.entries[0].severity).toBe('medium');
  });

  it('loads an empty database', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(dbPath, JSON.stringify({ entries: [], lastUpdated: new Date().toISOString() }), 'utf-8');

    const db = loadRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(0);
    expect(db.lastUpdated).toBeDefined();
  });

  it('throws on missing file', () => {
    expect(() => loadRiskDatabase(join(tmp.dir, 'nonexistent.json'))).toThrow(
      'Risk database file not found',
    );
  });

  it('throws on invalid JSON', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(dbPath, '{ invalid json }', 'utf-8');

    expect(() => loadRiskDatabase(dbPath)).toThrow();
  });

  it('throws on missing entries field', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(dbPath, JSON.stringify({ lastUpdated: new Date().toISOString() }), 'utf-8');

    expect(() => loadRiskDatabase(dbPath)).toThrow('entries must be an array');
  });

  it('throws on entries with invalid name', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: '', versions: ['1.0.0'], reason: 'test' }],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    expect(() => loadRiskDatabase(dbPath)).toThrow('.name must be a non-empty string');
  });

  it('throws on entries with invalid severity', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: 'lodash', versions: ['1.0.0'], reason: 'test', severity: 'extreme' }],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    expect(() => loadRiskDatabase(dbPath)).toThrow('severity must be one of');
  });

  it('throws on entries with missing reason', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: 'lodash', versions: ['1.0.0'], severity: 'high' }],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    expect(() => loadRiskDatabase(dbPath)).toThrow('.reason must be a non-empty string');
  });

  it('throws on invalid date format', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [],
        lastUpdated: 'not-a-date',
      }),
      'utf-8',
    );

    expect(() => loadRiskDatabase(dbPath)).toThrow('lastUpdated must be a valid ISO 8601 date string');
  });

  it('throws on versionRanges that are not strings', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [
          {
            name: 'lodash',
            versionRanges: [123, '>=1.0.0'],
            reason: 'test',
          },
        ],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    expect(() => loadRiskDatabase(dbPath)).toThrow('versionRanges[0] must be a string');
  });

  it('defaults severity to medium when not specified', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: 'lodash', versions: ['1.0.0'], reason: 'test' }],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    const db = loadRiskDatabase(dbPath);
    expect(db.entries[0].severity).toBe('medium');
  });

  it('trims whitespace from name and reason', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: '  lodash  ', versions: ['1.0.0'], reason: '  test reason  ' }],
        lastUpdated: new Date().toISOString(),
      }),
      'utf-8',
    );

    const db = loadRiskDatabase(dbPath);
    expect(db.entries[0].name).toBe('lodash');
    expect(db.entries[0].reason).toBe('test reason');
  });

  it('generates lastUpdated when not provided', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    writeFileSync(
      dbPath,
      JSON.stringify({
        entries: [{ name: 'lodash', versions: ['1.0.0'], reason: 'test' }],
      }),
      'utf-8',
    );

    const db = loadRiskDatabase(dbPath);
    expect(db.lastUpdated).toBeDefined();
    expect(new Date(db.lastUpdated).getTime()).toBeGreaterThan(Date.now() - 60_000);
  });
});

describe('createRiskDatabase', () => {
  let tmp: { dir: string; cleanup: () => Promise<void> };

  beforeEach(async () => {
    tmp = await createTempDir('riskdb-create');
  });

  afterEach(async () => {
    await tmp.cleanup();
  });

  it('creates a JSON database file', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    const db = createRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(0);
    expect(db.lastUpdated).toBeDefined();

    const content = JSON.parse(readFileSync(dbPath, 'utf-8'));
    expect(content.entries).toEqual([]);
    expect(content.metadata.name).toBe('sentry-dep risk database');
    expect(content.metadata.version).toBe('1.0.0');
  });

  it('creates a YAML database file', () => {
    const dbPath = join(tmp.dir, 'riskdb.yaml');
    const db = createRiskDatabase(dbPath);

    expect(db.entries).toHaveLength(0);

    const content = readFileSync(dbPath, 'utf-8');
    expect(content).toContain('entries: []');
    expect(content).toContain('metadata:');
  });

  it('respects custom metadata options', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    const db = createRiskDatabase(dbPath, {
      name: 'My Custom DB',
      description: 'Custom description',
      version: '2.0.0',
    });

    const content = JSON.parse(readFileSync(dbPath, 'utf-8'));
    expect(content.metadata.name).toBe('My Custom DB');
    expect(content.metadata.description).toBe('Custom description');
    expect(content.metadata.version).toBe('2.0.0');
  });

  it('creates a file that can be loaded back', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    const loaded = loadRiskDatabase(dbPath);
    expect(loaded.entries).toHaveLength(0);
    expect(loaded.lastUpdated).toBeDefined();
  });
});

describe('addRiskEntry', () => {
  let tmp: { dir: string; cleanup: () => Promise<void> };

  beforeEach(async () => {
    tmp = await createTempDir('riskdb-add');
  });

  afterEach(async () => {
    await tmp.cleanup();
  });

  it('adds a new entry to a JSON database', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Prototype pollution',
      severity: 'high',
    });

    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].name).toBe('lodash');
    expect(db.entries[0].versions).toEqual(['4.17.15']);
    expect(db.entries[0].severity).toBe('high');
  });

  it('adds a new entry to a YAML database', () => {
    const dbPath = join(tmp.dir, 'riskdb.yaml');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'requests',
      versions: ['2.20.0'],
      reason: 'Session fixation',
      severity: 'critical',
    });

    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].name).toBe('requests');
  });

  it('updates an existing entry with the same name and first version', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Original reason',
      severity: 'high',
    });

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Updated reason',
      severity: 'critical',
    });

    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].reason).toBe('Updated reason');
    expect(db.entries[0].severity).toBe('critical');
  });

  it('adds a second version for the same package as a separate entry', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Prototype pollution',
      severity: 'high',
    });

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.16'],
      reason: 'Another vulnerability',
      severity: 'medium',
    });

    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(2);
    expect(db.entries[0].versions).toEqual(['4.17.15']);
    expect(db.entries[1].versions).toEqual(['4.17.16']);
  });
});

describe('removeRiskEntry', () => {
  let tmp: { dir: string; cleanup: () => Promise<void> };

  beforeEach(async () => {
    tmp = await createTempDir('riskdb-remove');
  });

  afterEach(async () => {
    await tmp.cleanup();
  });

  it('removes all entries for a package', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Vuln 1',
      severity: 'high',
    });
    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.16'],
      reason: 'Vuln 2',
      severity: 'medium',
    });
    addRiskEntry(dbPath, {
      name: 'express',
      versions: ['4.16.0'],
      reason: 'Vuln 3',
      severity: 'low',
    });

    const removed = removeRiskEntry(dbPath, 'lodash');

    expect(removed).toBe(2);
    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].name).toBe('express');
  });

  it('removes specific versions for a package', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Vuln 1',
      severity: 'high',
    });
    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.16'],
      reason: 'Vuln 2',
      severity: 'medium',
    });

    const removed = removeRiskEntry(dbPath, 'lodash', ['4.17.15']);

    expect(removed).toBe(1);
    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(1);
    expect(db.entries[0].versions).toEqual(['4.17.16']);
  });

  it('removes version entries that become empty', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Vuln 1',
      severity: 'high',
    });

    const removed = removeRiskEntry(dbPath, 'lodash', ['4.17.15']);

    expect(removed).toBe(1);
    const db = loadRiskDatabase(dbPath);
    expect(db.entries).toHaveLength(0);
  });

  it('returns 0 when package not found', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    const removed = removeRiskEntry(dbPath, 'nonexistent');
    expect(removed).toBe(0);
  });

  it('is case-insensitive for package name', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Vuln 1',
      severity: 'high',
    });

    const removed = removeRiskEntry(dbPath, 'Lodash');
    expect(removed).toBe(1);
  });
});

describe('listRiskEntries', () => {
  let tmp: { dir: string; cleanup: () => Promise<void> };

  beforeEach(async () => {
    tmp = await createTempDir('riskdb-list');
  });

  afterEach(async () => {
    await tmp.cleanup();
  });

  it('returns all entries from the database', () => {
    const dbPath = join(tmp.dir, 'riskdb.json');
    createRiskDatabase(dbPath);

    addRiskEntry(dbPath, {
      name: 'lodash',
      versions: ['4.17.15'],
      reason: 'Vuln 1',
      severity: 'high',
    });
    addRiskEntry(dbPath, {
      name: 'express',
      versions: ['4.16.0'],
      reason: 'Vuln 2',
      severity: 'medium',
    });

    const db = listRiskEntries(dbPath);
    expect(db.entries).toHaveLength(2);
  });
});

describe('findRiskEntry', () => {
  it('finds a matching entry by name and version', () => {
    const db: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' },
        { name: 'express', versions: ['4.16.0'], reason: 'Vuln', severity: 'medium' },
      ],
      lastUpdated: new Date().toISOString(),
    };

    const result = findRiskEntry(db, 'lodash', '4.17.15');
    expect(result).toBeDefined();
    expect(result!.name).toBe('lodash');
    expect(result!.severity).toBe('high');
  });

  it('returns undefined when no match', () => {
    const db: RiskDatabase = {
      entries: [{ name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' }],
      lastUpdated: new Date().toISOString(),
    };

    const result = findRiskEntry(db, 'lodash', '4.17.16');
    expect(result).toBeUndefined();
  });

  it('returns undefined for unknown package', () => {
    const db: RiskDatabase = {
      entries: [{ name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' }],
      lastUpdated: new Date().toISOString(),
    };

    const result = findRiskEntry(db, 'express', '4.16.0');
    expect(result).toBeUndefined();
  });

  it('is case-insensitive for package name', () => {
    const db: RiskDatabase = {
      entries: [{ name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' }],
      lastUpdated: new Date().toISOString(),
    };

    const result = findRiskEntry(db, 'Lodash', '4.17.15');
    expect(result).toBeDefined();
  });
});

describe('findRiskyVersions', () => {
  it('returns all risky versions for a package', () => {
    const db: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.15', '4.17.16'], reason: 'Vuln', severity: 'high' },
        { name: 'express', versions: ['4.16.0'], reason: 'Vuln', severity: 'medium' },
      ],
      lastUpdated: new Date().toISOString(),
    };

    const versions = findRiskyVersions(db, 'lodash');
    expect(versions).toEqual(['4.17.15', '4.17.16']);
  });

  it('returns empty array for unknown package', () => {
    const db: RiskDatabase = {
      entries: [{ name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' }],
      lastUpdated: new Date().toISOString(),
    };

    const versions = findRiskyVersions(db, 'express');
    expect(versions).toEqual([]);
  });

  it('is case-insensitive', () => {
    const db: RiskDatabase = {
      entries: [{ name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' }],
      lastUpdated: new Date().toISOString(),
    };

    const versions = findRiskyVersions(db, 'Lodash');
    expect(versions).toEqual(['4.17.15']);
  });
});

describe('getEntriesBySeverity', () => {
  it('returns entries matching the severity', () => {
    const db: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' },
        { name: 'express', versions: ['4.16.0'], reason: 'Vuln', severity: 'medium' },
        { name: 'axios', versions: ['0.21.0'], reason: 'Vuln', severity: 'high' },
        { name: 'moment', versions: ['2.29.0'], reason: 'Vuln', severity: 'low' },
      ],
      lastUpdated: new Date().toISOString(),
    };

    const highEntries = getEntriesBySeverity(db, 'high');
    expect(highEntries).toHaveLength(2);
    expect(highEntries.every((e) => e.severity === 'high')).toBe(true);
  });

  it('returns empty array when no entries match', () => {
    const db: RiskDatabase = {
      entries: [
        { name: 'lodash', versions: ['4.17.15'], reason: 'Vuln', severity: 'high' },
      ],
      lastUpdated: new Date().toISOString(),
    };

    const entries = getEntriesBySeverity(db, 'critical');
    expect(entries).toHaveLength(0);
  });
});
