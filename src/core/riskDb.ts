/**
 * sentry-dep - Local risk database schema, loader, and validator.
 *
 * Supports JSON and YAML file formats. Provides validation of the database
 * structure and individual risk entries.
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { extname } from 'node:path';
import yaml from 'js-yaml';
import type { RiskEntry, RiskDatabase, RiskLevel } from './index.js';

// ---------------------------------------------------------------------------
// Schema definitions
// ---------------------------------------------------------------------------

/**
 * A single risk rule as it may appear in the raw database file (before validation).
 */
interface RawRiskEntry {
  name: string;
  versions?: string | string[];
  versionRanges?: string[];
  reason: string;
  severity?: RiskLevel;
}

/**
 * The raw database shape as it may appear in JSON/YAML before validation.
 */
interface RawRiskDatabase {
  entries?: RawRiskEntry[];
  lastUpdated?: string;
  metadata?: {
    name?: string;
    description?: string;
    version?: string;
  };
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/**
 * Check whether a string is a valid ISO 8601 date (or at least parseable).
 */
function isValidDate(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const d = new Date(value);
  return !isNaN(d.getTime());
}

/**
 * Validate a single RiskEntry. Returns an array of error messages (empty if valid).
 */
function validateEntry(entry: RawRiskEntry, index: number): string[] {
  const errors: string[] = [];
  const prefix = `entries[${index}]`;

  if (typeof entry.name !== 'string' || entry.name.trim() === '') {
    errors.push(`${prefix}.name must be a non-empty string`);
  }

  if (typeof entry.reason !== 'string' || entry.reason.trim() === '') {
    errors.push(`${prefix}.reason must be a non-empty string`);
  }

  // Validate severity
  const validSeverities: RiskLevel[] = ['critical', 'high', 'medium', 'low', 'none'];
  if (entry.severity !== undefined) {
    if (typeof entry.severity !== 'string' || !validSeverities.includes(entry.severity as RiskLevel)) {
      errors.push(`${prefix}.severity must be one of ${validSeverities.join(', ')}`);
    }
  }

  // Validate versions
  const versions = normalizeVersions(entry);
  if (versions.length === 0 && !entry.versionRanges) {
    errors.push(`${prefix}.versions must be a string, array of strings, or versionRanges must be provided`);
  }

  // Validate version strings
  for (const v of versions) {
    if (typeof v !== 'string' || v.trim() === '') {
      errors.push(`${prefix}.versions contains an empty version string`);
    }
  }

  // Validate versionRanges
  if (entry.versionRanges) {
    if (!Array.isArray(entry.versionRanges)) {
      errors.push(`${prefix}.versionRanges must be an array of strings`);
    } else {
      for (let i = 0; i < entry.versionRanges.length; i++) {
        if (typeof entry.versionRanges[i] !== 'string') {
          errors.push(`${prefix}.versionRanges[${i}] must be a string`);
        }
      }
    }
  }

  return errors;
}

/**
 * Normalize the `versions` field from a RawRiskEntry into a string array.
 * Handles both string and array-of-strings formats.
 */
function normalizeVersions(entry: RawRiskEntry): string[] {
  if (entry.versions === undefined || entry.versions === null) return [];
  if (Array.isArray(entry.versions)) return entry.versions.filter((v): v is string => typeof v === 'string');
  if (typeof entry.versions === 'string') return [entry.versions];
  return [];
}

/**
 * Validate a complete RawRiskDatabase. Returns an array of error messages.
 */
function validateDatabase(raw: RawRiskDatabase): string[] {
  const errors: string[] = [];

  if (raw.lastUpdated !== undefined && !isValidDate(raw.lastUpdated)) {
    errors.push('lastUpdated must be a valid ISO 8601 date string');
  }

  if (raw.entries === undefined || !Array.isArray(raw.entries)) {
    errors.push('entries must be an array');
    return errors; // Can't validate individual entries without an array
  }

  for (let i = 0; i < raw.entries.length; i++) {
    const entryErrors = validateEntry(raw.entries[i], i);
    errors.push(...entryErrors);
  }

  return errors;
}

// ---------------------------------------------------------------------------
// File format detection and parsing
// ---------------------------------------------------------------------------

/**
 * Parse a database file (JSON or YAML) into a RawRiskDatabase.
 */
function parseDatabaseFile(content: string, format: 'json' | 'yaml'): RawRiskDatabase {
  if (format === 'json') {
    return JSON.parse(content) as RawRiskDatabase;
  }
  // YAML
  const parsed = yaml.load(content) as RawRiskDatabase;
  if (parsed === null || parsed === undefined) {
    return { entries: [] };
  }
  return parsed;
}

/**
 * Detect the file format from its extension.
 */
function detectFormat(filePath: string): 'json' | 'yaml' {
  const ext = extname(filePath).toLowerCase();
  if (ext === '.json') return 'json';
  if (ext === '.yaml' || ext === '.yml') return 'yaml';
  // Default to JSON for unknown extensions
  return 'json';
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Load a risk database from a file (JSON or YAML).
 *
 * Validates the database structure and throws on validation errors.
 *
 * @param filePath - Path to the risk database file (.json, .yaml, or .yml)
 * @returns A validated RiskDatabase
 * @throws Error if the file cannot be read or fails validation
 */
export function loadRiskDatabase(filePath: string): RiskDatabase {
  if (!existsSync(filePath)) {
    throw new Error(`Risk database file not found: ${filePath}`);
  }

  const format = detectFormat(filePath);
  const content = readFileSync(filePath, 'utf-8');
  const raw = parseDatabaseFile(content, format);
  const validationErrors = validateDatabase(raw);

  if (validationErrors.length > 0) {
    throw new Error(
      `Risk database validation failed (${validationErrors.length} error${validationErrors.length > 1 ? 's' : ''}):\n` +
        validationErrors.map((e) => `  - ${e}`).join('\n'),
    );
  }

  // Normalize entries
  const entries: RiskEntry[] = (raw.entries || []).map((rawEntry) => ({
    name: rawEntry.name.trim(),
    versions: normalizeVersions(rawEntry),
    reason: rawEntry.reason.trim(),
    severity: rawEntry.severity || 'medium',
  }));

  return {
    entries,
    lastUpdated: raw.lastUpdated || new Date().toISOString(),
  };
}

/**
 * Create a new empty risk database and write it to disk.
 *
 * @param filePath - Path where the database file will be created
 * @param options - Optional metadata
 * @returns The created RiskDatabase
 */
export function createRiskDatabase(
  filePath: string,
  options?: { name?: string; description?: string; version?: string },
): RiskDatabase {
  const db: RawRiskDatabase = {
    entries: [],
    lastUpdated: new Date().toISOString(),
    metadata: {
      name: options?.name || 'sentry-dep risk database',
      description: options?.description || 'Local risk database for sentry-dep',
      version: options?.version || '1.0.0',
    },
  };

  const format = detectFormat(filePath);
  const content = format === 'json' ? JSON.stringify(db, null, 2) : yaml.dump(db);
  writeFileSync(filePath, content, 'utf-8');

  return {
    entries: [],
    lastUpdated: db.lastUpdated!,
  };
}

/**
 * Add a risk entry to an existing database file.
 *
 * @param filePath - Path to the risk database file
 * @param entry - The risk entry to add
 * @throws Error if the file cannot be read or the entry is invalid
 */
export function addRiskEntry(filePath: string, entry: Omit<RiskEntry, 'name'> & { name: string }): void {
  const db = loadRiskDatabase(filePath);

  // Check for duplicate
  const existingIndex = db.entries.findIndex(
    (e) => e.name.toLowerCase() === entry.name.toLowerCase() && e.versions.includes(entry.versions[0]),
  );

  if (existingIndex >= 0) {
    // Update existing entry
    db.entries[existingIndex] = { ...entry };
  } else {
    db.entries.push(entry);
  }

  db.lastUpdated = new Date().toISOString();

  const format = detectFormat(filePath);
  const raw: RawRiskDatabase = {
    entries: db.entries.map((e) => ({
      name: e.name,
      versions: e.versions,
      reason: e.reason,
      severity: e.severity,
    })),
    lastUpdated: db.lastUpdated,
  };

  const content = format === 'json' ? JSON.stringify(raw, null, 2) : yaml.dump(raw);
  writeFileSync(filePath, content, 'utf-8');
}

/**
 * Remove a risk entry from an existing database file.
 *
 * @param filePath - Path to the risk database file
 * @param packageName - Name of the package to remove entries for
 * @param versions - Specific versions to remove (empty array removes all versions for the package)
 * @returns The number of entries removed
 */
export function removeRiskEntry(
  filePath: string,
  packageName: string,
  versions?: string[],
): number {
  const db = loadRiskDatabase(filePath);
  let removed = 0;

  if (versions && versions.length > 0) {
    // Remove specific versions
    for (const entry of db.entries) {
      if (entry.name.toLowerCase() === packageName.toLowerCase()) {
        const before = entry.versions.length;
        entry.versions = entry.versions.filter((v) => !versions.includes(v));
        removed += before - entry.versions.length;
      }
    }
    // Remove entries that now have no versions
    db.entries = db.entries.filter((e) => e.versions.length > 0);
  } else {
    // Remove all entries for the package
    const before = db.entries.length;
    db.entries = db.entries.filter((e) => e.name.toLowerCase() !== packageName.toLowerCase());
    removed = before - db.entries.length;
  }

  if (removed > 0) {
    db.lastUpdated = new Date().toISOString();
    const format = detectFormat(filePath);
    const raw: RawRiskDatabase = {
      entries: db.entries.map((e) => ({
        name: e.name,
        versions: e.versions,
        reason: e.reason,
        severity: e.severity,
      })),
      lastUpdated: db.lastUpdated,
    };
    const content = format === 'json' ? JSON.stringify(raw, null, 2) : yaml.dump(raw);
    writeFileSync(filePath, content, 'utf-8');
  }

  return removed;
}

/**
 * List all risk entries in a database file.
 *
 * @param filePath - Path to the risk database file
 * @returns The validated RiskDatabase
 */
export function listRiskEntries(filePath: string): RiskDatabase {
  return loadRiskDatabase(filePath);
}

/**
 * Check if a specific package/version combination is risky.
 *
 * @param db - A RiskDatabase object
 * @param packageName - Name of the package
 * @param version - Version to check
 * @returns The matching RiskEntry, or undefined if not found
 */
export function findRiskEntry(db: RiskDatabase, packageName: string, version: string): RiskEntry | undefined {
  return db.entries.find(
    (entry) =>
      entry.name.toLowerCase() === packageName.toLowerCase() && entry.versions.includes(version),
  );
}

/**
 * Check if a specific package has any risky versions.
 *
 * @param db - A RiskDatabase object
 * @param packageName - Name of the package
 * @returns Array of risky versions for the package
 */
export function findRiskyVersions(db: RiskDatabase, packageName: string): string[] {
  const entries = db.entries.filter((e) => e.name.toLowerCase() === packageName.toLowerCase());
  const versions: string[] = [];
  for (const entry of entries) {
    versions.push(...entry.versions);
  }
  return versions;
}

/**
 * Get all risky entries for a given severity level.
 *
 * @param db - A RiskDatabase object
 * @param severity - The severity level to filter by
 * @returns Array of RiskEntry matching the severity
 */
export function getEntriesBySeverity(db: RiskDatabase, severity: RiskLevel): RiskEntry[] {
  return db.entries.filter((entry) => entry.severity === severity);
}
