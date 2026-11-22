/**
 * sentry-dep - CVE scanning via the OSV (Open Source Vulnerabilities) API.
 *
 * Queries the OSV API for known vulnerabilities affecting project dependencies,
 * with a local JSON cache file to minimize network calls.
 *
 * Design notes:
 * - The cache is loaded once per scan and written once at the end, so parallel
 *   lookups never race on the cache file.
 * - Failed network requests are never cached; only successful OSV answers
 *   (including "no vulnerabilities") are stored.
 * - With `skipNetwork` the scanner works fully offline from the cache.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import fetch from 'node-fetch';
import type { ProjectManifest, CVEInfo, OSVCacheEntry } from './index.js';

export type { OSVCacheEntry };

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * A single vulnerability record returned by the OSV API.
 * Only the fields used by sentry-dep are declared.
 */
export interface OSVVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  affected?: Array<{
    package?: {
      name: string;
      ecosystem?: string;
      purl?: string;
    };
    versions?: string[];
    ecosystem_specific?: Record<string, unknown>;
    database_specific?: Record<string, unknown>;
  }>;
  severity?: Array<{
    type: string;
    score: string;
  }>;
  database_specific?: Record<string, unknown>;
}

/**
 * The response body from the OSV `/v1/query` endpoint.
 */
interface OSVQueryResponse {
  vulns?: OSVVuln[];
  next_page_token?: string;
}

/**
 * The full cache file structure.
 */
export interface OSVCacheFile {
  entries: OSVCacheEntry[];
  lastUpdated: string;
}

/**
 * Minimal fetch signature used by the scanner. Defaults to node-fetch;
 * tests inject a mock so no real network calls are made.
 */
export type FetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/**
 * Options shared by the CVE scanning functions.
 */
export interface CVEScanOptions {
  /** AbortSignal for cancelling in-flight requests */
  signal?: AbortSignal;
  /** If true, only the local cache is used (no network calls) */
  skipNetwork?: boolean;
  /** Custom fetch implementation (defaults to node-fetch) */
  fetchFn?: FetchLike;
  /** Cache time-to-live in milliseconds (defaults to 24 hours) */
  cacheTtlMs?: number;
  /** Maximum number of concurrent OSV requests (defaults to 8) */
  concurrency?: number;
}

/**
 * The CVE scan result for a single dependency.
 */
export interface PackageCVEResult {
  name: string;
  /** The version specifier as written in the manifest */
  version: string;
  /** The concrete version sent to OSV, or '' if none could be derived */
  queriedVersion: string;
  isDevDependency: boolean;
  cves: CVEInfo[];
  /** True if the result came from the local cache */
  fromCache: boolean;
  /** True if the lookup was skipped (no concrete version, offline miss, or request failure) */
  skipped: boolean;
  /** Error message when the OSV request failed */
  error?: string;
}

/**
 * Error thrown when an OSV request fails (network error or non-2xx status).
 */
export class OSVRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OSVRequestError';
  }
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const OSV_API_URL = 'https://api.osv.dev/v1/query';
export const OSV_CACHE_FILENAME = 'osv-cache.json';
export const DEFAULT_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_CONCURRENCY = 8;
const MAX_PAGES = 10;

const defaultFetch: FetchLike = (url, init) => fetch(url, init);

// ---------------------------------------------------------------------------
// Version / ecosystem helpers
// ---------------------------------------------------------------------------

/**
 * Map a manifest type to the OSV ecosystem identifier.
 *
 * @param manifestType - The manifest type ('node' or 'python')
 * @returns The OSV ecosystem string
 */
export function getOSVEcosystem(manifestType: 'node' | 'python'): string {
  return manifestType === 'node' ? 'npm' : 'PyPI';
}

/**
 * Derive a concrete version to send to OSV from a manifest version specifier.
 *
 * OSV needs an exact version. Range operators are stripped and the lower bound
 * is used (e.g. `^4.18.0` → `4.18.0`, `>=2.0,<3` → `2.0`). Specifiers without
 * a concrete version (`*`, `latest`, `1.x`, git/file URLs) return ''.
 *
 * @param spec - The version specifier from the manifest
 * @returns The concrete version, or '' if none can be derived
 */
export function normalizeVersionForOSV(spec: string): string {
  if (!spec) return '';

  // Strip leading operators, then take the first clause of compound ranges
  // ("a,b", "a || b", "a <b")
  const withoutOps = spec.trim().replace(/^[~^>=<!\s]+/, '');
  const first = withoutOps.split(/\s*\|\|\s*|\s*,\s*|\s+/)[0] ?? '';
  const cleaned = first.replace(/^v/i, '').trim();

  if (!/^\d/.test(cleaned)) return '';
  if (/(^|\.)(\*|x|X)(\.|$)/.test(cleaned)) return '';

  return cleaned;
}

// ---------------------------------------------------------------------------
// Cache helpers
// ---------------------------------------------------------------------------

/**
 * Get the path to the OSV cache file within the given directory.
 */
export function getCachePath(cacheDir: string): string {
  return join(cacheDir, OSV_CACHE_FILENAME);
}

function emptyCache(): OSVCacheFile {
  return { entries: [], lastUpdated: new Date().toISOString() };
}

function isValidCacheEntry(value: unknown): value is OSVCacheEntry {
  if (!value || typeof value !== 'object') return false;
  const e = value as Record<string, unknown>;
  return (
    typeof e['name'] === 'string' &&
    typeof e['version'] === 'string' &&
    typeof e['cachedAt'] === 'string' &&
    Array.isArray(e['cves'])
  );
}

/**
 * Load the OSV cache from disk.
 *
 * @param cacheDir - Directory where the cache file resides
 * @returns The cache file structure, or an empty cache if missing or corrupted
 */
export function loadOSVCache(cacheDir: string): OSVCacheFile {
  const cachePath = getCachePath(cacheDir);

  if (!existsSync(cachePath)) {
    return emptyCache();
  }

  try {
    const content = readFileSync(cachePath, 'utf-8');
    const parsed = JSON.parse(content) as Partial<OSVCacheFile> | null;

    if (!parsed || !Array.isArray(parsed.entries)) {
      return emptyCache();
    }

    return {
      entries: parsed.entries.filter(isValidCacheEntry),
      lastUpdated: typeof parsed.lastUpdated === 'string' ? parsed.lastUpdated : new Date().toISOString(),
    };
  } catch {
    // Corrupted cache — start fresh
    return emptyCache();
  }
}

/**
 * Save the OSV cache to disk, creating the directory if needed.
 *
 * @param cacheDir - Directory where the cache file will be written
 * @param cache - The cache data to persist
 */
export function saveOSVCache(cacheDir: string, cache: OSVCacheFile): void {
  if (!existsSync(cacheDir)) {
    mkdirSync(cacheDir, { recursive: true });
  }
  writeFileSync(getCachePath(cacheDir), JSON.stringify(cache, null, 2), 'utf-8');
}

function entryMatches(
  entry: OSVCacheEntry,
  packageName: string,
  version: string,
  ecosystem: string,
): boolean {
  if (entry.name.toLowerCase() !== packageName.toLowerCase()) return false;
  if (entry.version !== version) return false;
  // Entries without an ecosystem (older caches) match any ecosystem
  if (entry.ecosystem && entry.ecosystem.toLowerCase() !== ecosystem.toLowerCase()) return false;
  return true;
}

/**
 * Find a fresh cache entry for a package/version.
 *
 * @returns The cache entry, or undefined if missing or expired
 */
function getCacheEntry(
  cache: OSVCacheFile,
  packageName: string,
  version: string,
  ecosystem: string,
  ttlMs: number,
): OSVCacheEntry | undefined {
  const entry = cache.entries.find((e) => entryMatches(e, packageName, version, ecosystem));
  if (!entry) return undefined;

  const cachedAt = new Date(entry.cachedAt).getTime();
  if (Number.isNaN(cachedAt) || Date.now() - cachedAt >= ttlMs) {
    return undefined;
  }
  return entry;
}

/**
 * Store CVE results in the cache (replacing any existing entry).
 */
function setCacheEntry(
  cache: OSVCacheFile,
  packageName: string,
  version: string,
  ecosystem: string,
  cves: CVEInfo[],
): void {
  cache.entries = cache.entries.filter((e) => !entryMatches(e, packageName, version, ecosystem));
  const now = new Date().toISOString();
  cache.entries.push({ name: packageName, version, ecosystem, cves, cachedAt: now });
  cache.lastUpdated = now;
}

// ---------------------------------------------------------------------------
// Severity parsing
// ---------------------------------------------------------------------------

function roundUp1(value: number): number {
  // CVSS v3.1 "Roundup" (avoids floating point artefacts)
  const intInput = Math.round(value * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Compute the CVSS v3.x base score from a vector string.
 *
 * @param vector - e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
 * @returns The base score (0-10), or undefined if the vector is invalid
 */
export function cvss3BaseScore(vector: string): number | undefined {
  if (!/^CVSS:3\.[01]\//.test(vector)) return undefined;

  const metrics: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [key, value] = part.split(':');
    if (key && value) metrics[key] = value;
  }

  const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const AC: Record<string, number> = { L: 0.77, H: 0.44 };
  const UI: Record<string, number> = { N: 0.85, R: 0.62 };
  const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const scope = metrics['S'];
  if (scope !== 'U' && scope !== 'C') return undefined;
  const changed = scope === 'C';

  const PR: Record<string, number> = changed
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };

  const av = AV[metrics['AV'] ?? ''];
  const ac = AC[metrics['AC'] ?? ''];
  const pr = PR[metrics['PR'] ?? ''];
  const ui = UI[metrics['UI'] ?? ''];
  const c = CIA[metrics['C'] ?? ''];
  const i = CIA[metrics['I'] ?? ''];
  const a = CIA[metrics['A'] ?? ''];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) return undefined;

  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;

  if (impact <= 0) return 0;

  return changed
    ? roundUp1(Math.min(1.08 * (impact + exploitability), 10))
    : roundUp1(Math.min(impact + exploitability, 10));
}

function severityFromScore(score: number): CVEInfo['severity'] {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

/**
 * Parse an OSV severity value (CVSS v3 vector, numeric score or textual
 * level such as GHSA's "MODERATE") into a CVEInfo severity.
 *
 * @param severity - The severity string
 * @returns The mapped severity
 */
export function parseSeverity(severity: string | undefined): CVEInfo['severity'] {
  if (!severity) return 'unknown';
  const trimmed = severity.trim();

  if (trimmed.startsWith('CVSS:3')) {
    const score = cvss3BaseScore(trimmed);
    return score === undefined ? 'unknown' : severityFromScore(score);
  }

  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return severityFromScore(parseFloat(trimmed));
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith('cvss:')) return 'unknown'; // e.g. CVSS v4 vectors
  if (lower.includes('critical')) return 'critical';
  if (lower.includes('high') || lower.includes('important')) return 'high';
  if (lower.includes('medium') || lower.includes('moderate')) return 'medium';
  if (lower.includes('low')) return 'low';

  return 'unknown';
}

function stringField(obj: Record<string, unknown> | undefined, key: string): string | undefined {
  const value = obj?.[key];
  return typeof value === 'string' ? value : undefined;
}

/**
 * Parse an OSV vulnerability record into a CVEInfo object.
 *
 * The CVE alias is preferred as the ID so that the same vulnerability reported
 * by several databases (GHSA, PYSEC, ...) is deduplicated.
 *
 * @param vuln - The OSV vulnerability record
 * @returns A CVEInfo object
 */
export function parseVulnToCVEInfo(vuln: OSVVuln): CVEInfo {
  let severity: CVEInfo['severity'] = 'unknown';

  // 1. Textual severity from the source database (e.g. GHSA: LOW/MODERATE/HIGH/CRITICAL)
  severity = parseSeverity(stringField(vuln.database_specific, 'severity'));

  // 2. CVSS vectors / scores
  if (severity === 'unknown' && vuln.severity) {
    for (const s of vuln.severity) {
      severity = parseSeverity(s.score);
      if (severity !== 'unknown') break;
    }
  }

  // 3. Per-affected-package severity
  if (severity === 'unknown' && vuln.affected) {
    for (const a of vuln.affected) {
      severity = parseSeverity(
        stringField(a.ecosystem_specific, 'severity') ?? stringField(a.database_specific, 'severity'),
      );
      if (severity !== 'unknown') break;
    }
  }

  const cveAlias = /^CVE-/i.test(vuln.id)
    ? vuln.id
    : vuln.aliases?.find((alias) => /^CVE-/i.test(alias));

  const summary =
    vuln.summary?.trim() ||
    vuln.details?.trim().split(/\r?\n/)[0] ||
    `Vulnerability ${vuln.id}`;

  return {
    id: cveAlias ?? vuln.id,
    severity,
    summary,
    url: `https://osv.dev/vulnerability/${vuln.id}`,
  };
}

/**
 * Convert OSV records to CVEInfo, deduplicating by ID.
 */
function vulnsToCVEInfos(vulns: OSVVuln[]): CVEInfo[] {
  const seen = new Map<string, CVEInfo>();
  for (const vuln of vulns) {
    const info = parseVulnToCVEInfo(vuln);
    const existing = seen.get(info.id);
    if (!existing || (existing.severity === 'unknown' && info.severity !== 'unknown')) {
      seen.set(info.id, info);
    }
  }
  return [...seen.values()];
}

// ---------------------------------------------------------------------------
// OSV API
// ---------------------------------------------------------------------------

/**
 * Query the OSV API for vulnerabilities affecting a package (optionally a
 * specific version). Follows pagination.
 *
 * @param packageName - The package name
 * @param ecosystem - The OSV ecosystem identifier (e.g. 'npm', 'PyPI')
 * @param options - Optional version, AbortSignal and fetch implementation
 * @returns Array of OSV vulnerability records
 * @throws OSVRequestError if the request fails
 */
export async function queryOSV(
  packageName: string,
  ecosystem: string,
  options?: { version?: string; signal?: AbortSignal; fetchFn?: FetchLike },
): Promise<OSVVuln[]> {
  const fetchFn = options?.fetchFn ?? defaultFetch;
  const vulns: OSVVuln[] = [];
  let pageToken: string | undefined;

  for (let page = 0; page < MAX_PAGES; page++) {
    const query: Record<string, unknown> = {
      package: { name: packageName, ecosystem },
    };
    if (options?.version) query['version'] = options.version;
    if (pageToken) query['page_token'] = pageToken;

    let response: Awaited<ReturnType<FetchLike>>;
    try {
      response = await fetchFn(OSV_API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(query),
        signal: options?.signal,
      });
    } catch (err) {
      throw new OSVRequestError(
        `OSV request failed for ${packageName}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (!response.ok) {
      throw new OSVRequestError(`OSV request failed for ${packageName}: HTTP ${response.status}`);
    }

    let data: OSVQueryResponse;
    try {
      data = ((await response.json()) ?? {}) as OSVQueryResponse;
    } catch {
      throw new OSVRequestError(`OSV returned invalid JSON for ${packageName}`);
    }

    if (Array.isArray(data.vulns)) {
      vulns.push(...data.vulns);
    }

    if (!data.next_page_token) break;
    pageToken = data.next_page_token;
  }

  return vulns;
}

/**
 * Query the OSV API for vulnerabilities affecting a specific package version.
 *
 * @throws OSVRequestError if the request fails
 */
export async function queryOSVVersion(
  packageName: string,
  ecosystem: string,
  version: string,
  options?: { signal?: AbortSignal; fetchFn?: FetchLike },
): Promise<OSVVuln[]> {
  return queryOSV(packageName, ecosystem, { ...options, version });
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

interface ScanTarget {
  name: string;
  version: string;
  isDevDependency: boolean;
}

/**
 * Look up CVEs for a list of packages against one in-memory cache.
 * Mutates `cache` with fresh results; returns whether the cache changed.
 */
async function resolveTargets(
  targets: ScanTarget[],
  ecosystem: string,
  cache: OSVCacheFile,
  options: CVEScanOptions,
): Promise<{ results: PackageCVEResult[]; changed: boolean }> {
  const ttlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const concurrency = Math.max(1, options.concurrency ?? DEFAULT_CONCURRENCY);
  const results: PackageCVEResult[] = new Array(targets.length);
  const pending: number[] = [];
  let changed = false;

  targets.forEach((target, index) => {
    const queriedVersion = normalizeVersionForOSV(target.version);
    const base = { ...target, queriedVersion };

    if (!queriedVersion) {
      results[index] = { ...base, cves: [], fromCache: false, skipped: true };
      return;
    }

    const cached = getCacheEntry(cache, target.name, queriedVersion, ecosystem, ttlMs);
    if (cached) {
      results[index] = { ...base, cves: cached.cves, fromCache: true, skipped: false };
      return;
    }

    if (options.skipNetwork) {
      results[index] = { ...base, cves: [], fromCache: false, skipped: true };
      return;
    }

    pending.push(index);
  });

  // Fetch cache misses with bounded concurrency
  let cursor = 0;
  const worker = async (): Promise<void> => {
    while (cursor < pending.length) {
      const index = pending[cursor++]!;
      const target = targets[index]!;
      const queriedVersion = normalizeVersionForOSV(target.version);

      try {
        const vulns = await queryOSVVersion(target.name, ecosystem, queriedVersion, {
          signal: options.signal,
          fetchFn: options.fetchFn,
        });
        const cves = vulnsToCVEInfos(vulns);
        setCacheEntry(cache, target.name, queriedVersion, ecosystem, cves);
        changed = true;
        results[index] = { ...target, queriedVersion, cves, fromCache: false, skipped: false };
      } catch (err) {
        // Do not cache failures — the next run will retry
        results[index] = {
          ...target,
          queriedVersion,
          cves: [],
          fromCache: false,
          skipped: true,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, pending.length) }, () => worker()));

  return { results, changed };
}

/**
 * Get CVE information for a specific package/version.
 *
 * Checks the local cache first, then queries the OSV API if the entry is
 * missing or expired.
 *
 * @param packageName - The package name
 * @param version - The version (specifier prefixes like `^` are stripped)
 * @param ecosystem - The OSV ecosystem identifier ('npm' or 'PyPI')
 * @param cacheDir - Directory for the cache file
 * @param options - Scan options (signal, skipNetwork, fetchFn, cacheTtlMs)
 * @returns Array of CVEInfo objects ([] on cache miss offline or request failure)
 */
export async function getCVEs(
  packageName: string,
  version: string,
  ecosystem: string,
  cacheDir: string,
  options: CVEScanOptions = {},
): Promise<CVEInfo[]> {
  const cache = loadOSVCache(cacheDir);
  const { results, changed } = await resolveTargets(
    [{ name: packageName, version, isDevDependency: false }],
    ecosystem,
    cache,
    options,
  );

  if (changed) {
    saveOSVCache(cacheDir, cache);
  }

  return results[0]?.cves ?? [];
}

/**
 * Collect the packages to scan from a manifest (devDependencies for Node only).
 */
function collectTargets(manifest: ProjectManifest): ScanTarget[] {
  const targets: ScanTarget[] = [];
  for (const [name, version] of manifest.dependencies) {
    targets.push({ name, version, isDevDependency: false });
  }
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      targets.push({ name, version, isDevDependency: true });
    }
  }
  return targets;
}

/**
 * Scan all dependencies in a manifest and return per-package results.
 *
 * The cache file is read once and written at most once.
 *
 * @param manifest - The parsed project manifest
 * @param cacheDir - Directory for the cache file
 * @param options - Scan options
 * @returns One result per dependency, in manifest order
 */
export async function scanDependenciesDetailed(
  manifest: ProjectManifest,
  cacheDir: string,
  options: CVEScanOptions = {},
): Promise<PackageCVEResult[]> {
  const targets = collectTargets(manifest);
  if (targets.length === 0) return [];

  const cache = loadOSVCache(cacheDir);
  const { results, changed } = await resolveTargets(
    targets,
    getOSVEcosystem(manifest.type),
    cache,
    options,
  );

  if (changed) {
    saveOSVCache(cacheDir, cache);
  }

  return results;
}

/**
 * Scan all dependencies in a project manifest for CVEs.
 *
 * @param manifest - The parsed project manifest
 * @param cacheDir - Directory for the cache file
 * @param options - Scan options
 * @returns All CVEs found across dependencies (may contain the same ID for different packages)
 */
export async function scanDependencies(
  manifest: ProjectManifest,
  cacheDir: string,
  options: CVEScanOptions = {},
): Promise<CVEInfo[]> {
  const results = await scanDependenciesDetailed(manifest, cacheDir, options);
  return results.flatMap((r) => r.cves);
}

// ---------------------------------------------------------------------------
// Reporting helpers
// ---------------------------------------------------------------------------

const SEVERITIES: CVEInfo['severity'][] = ['critical', 'high', 'medium', 'low', 'unknown'];

function normalizeSeverityKey(severity: string): CVEInfo['severity'] {
  return (SEVERITIES as string[]).includes(severity) ? (severity as CVEInfo['severity']) : 'unknown';
}

/**
 * Get the number of unique CVEs found across all dependencies.
 */
export function countUniqueCVEs(cves: CVEInfo[]): number {
  return new Set(cves.map((c) => c.id)).size;
}

/**
 * Get CVEs grouped by severity.
 */
export function groupCVEsBySeverity(cves: CVEInfo[]): Record<string, CVEInfo[]> {
  const groups: Record<string, CVEInfo[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
    unknown: [],
  };

  for (const cve of cves) {
    groups[normalizeSeverityKey(cve.severity)]!.push(cve);
  }

  return groups;
}

/**
 * Get a summary of CVE findings with counts by severity.
 */
export function getCVESummary(cves: CVEInfo[]): {
  total: number;
  unique: number;
  bySeverity: Record<string, number>;
} {
  const bySeverity: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };

  for (const cve of cves) {
    bySeverity[normalizeSeverityKey(cve.severity)]!++;
  }

  return {
    total: cves.length,
    unique: countUniqueCVEs(cves),
    bySeverity,
  };
}

// ---------------------------------------------------------------------------
// Cache management
// ---------------------------------------------------------------------------

/**
 * Clear the OSV cache file (no-op if it does not exist).
 */
export function clearOSVCache(cacheDir: string): void {
  if (existsSync(getCachePath(cacheDir))) {
    saveOSVCache(cacheDir, emptyCache());
  }
}

/**
 * Remove expired entries from the cache file.
 *
 * @returns The number of entries removed
 */
export function pruneOSVCache(cacheDir: string, ttlMs = DEFAULT_CACHE_TTL_MS): number {
  if (!existsSync(getCachePath(cacheDir))) return 0;

  const cache = loadOSVCache(cacheDir);
  const now = Date.now();
  const before = cache.entries.length;
  cache.entries = cache.entries.filter((e) => {
    const cachedAt = new Date(e.cachedAt).getTime();
    return !Number.isNaN(cachedAt) && now - cachedAt < ttlMs;
  });

  const removed = before - cache.entries.length;
  if (removed > 0) {
    cache.lastUpdated = new Date().toISOString();
    saveOSVCache(cacheDir, cache);
  }
  return removed;
}

/**
 * Get cache statistics.
 */
export function getCacheStats(cacheDir: string): {
  entryCount: number;
  lastUpdated: string;
  cachePath: string;
  sizeBytes: number;
} {
  const cachePath = getCachePath(cacheDir);
  const cache = loadOSVCache(cacheDir);

  let sizeBytes = 0;
  try {
    if (existsSync(cachePath)) {
      sizeBytes = statSync(cachePath).size;
    }
  } catch {
    // Ignore stat errors
  }

  return {
    entryCount: cache.entries.length,
    lastUpdated: cache.lastUpdated,
    cachePath,
    sizeBytes,
  };
}
