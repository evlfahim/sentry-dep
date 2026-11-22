/**
 * sentry-dep - CVE scanning via the OSV (Open Source Vulnerabilities) API.
 *
 * Queries the OSV API for known vulnerabilities affecting project dependencies,
 * with a local JSON cache file to minimize network calls.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import fetch from 'node-fetch';
import type { ProjectManifest, CVEInfo, RiskLevel } from './index.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * A single vulnerability record returned by the OSV API.
 */
interface OSVVuln {
  id: string;
  details: string;
  affected: Array<{
    package: {
      name: string;
      ecosystem?: string;
      purl?: string;
    };
    versions?: string[];
    ecosystem_specific?: {
      severity?: string;
    };
  }>;
  severity?: Array<{
    type: string;
    score: string;
  }>;
  database_specific?: Record<string, unknown>;
}

/**
 * The response body from the OSV API query endpoint.
 */
interface OSVQueryResponse {
  vulns?: OSVVuln[];
}

/**
 * A single cache entry for a package/version combination.
 */
export interface OSVCacheEntry {
  name: string;
  version: string;
  cves: CVEInfo[];
  cachedAt: string;
}

/**
 * The full cache file structure.
 */
interface OSVCacheFile {
  entries: OSVCacheEntry[];
  lastUpdated: string;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const OSV_API_URL = 'https://osv.dev/v1/query';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const BATCH_SIZE = 100; // Max packages per batch query

// ---------------------------------------------------------------------------
// Cache helpers
// ---------------------------------------------------------------------------

/**
 * Get the path to the OSV cache file within the given directory.
 */
function getCachePath(cacheDir: string): string {
  return join(cacheDir, 'osv-cache.json');
}

/**
 * Load the OSV cache from disk.
 *
 * @param cacheDir - Directory where the cache file resides
 * @returns The cache file structure, or an empty cache if not found
 */
export function loadOSVCache(cacheDir: string): OSVCacheFile {
  const cachePath = getCachePath(cacheDir);

  if (!existsSync(cachePath)) {
    return { entries: [], lastUpdated: new Date().toISOString() };
  }

  try {
    const content = readFileSync(cachePath, 'utf-8');
    const cache = JSON.parse(content) as OSVCacheFile;

    // Validate structure
    if (!Array.isArray(cache.entries)) {
      return { entries: [], lastUpdated: new Date().toISOString() };
    }

    return cache;
  } catch {
    // Corrupted cache — start fresh
    return { entries: [], lastUpdated: new Date().toISOString() };
  }
}

/**
 * Save the OSV cache to disk.
 *
 * @param cacheDir - Directory where the cache file will be written
 * @param cache - The cache data to persist
 */
export function saveOSVCache(cacheDir: string, cache: OSVCacheFile): void {
  const cachePath = getCachePath(cacheDir);

  // Ensure directory exists
  try {
    if (!existsSync(cacheDir)) {
      mkdirSync(cacheDir, { recursive: true });
    }
  } catch {
    // Directory already exists or can't be created — proceed anyway
  }

  writeFileSync(cachePath, JSON.stringify(cache, null, 2), 'utf-8');
}

/**
 * Find a cache entry for a specific package/version.
 *
 * @param cache - The cache file structure
 * @param packageName - Package name
 * @param version - Version string
 * @returns The cache entry, or undefined if not found or expired
 */
function getCacheEntry(
  cache: OSVCacheFile,
  packageName: string,
  version: string,
): OSVCacheEntry | undefined {
  const key = `${packageName}@${version}`;

  for (const entry of cache.entries) {
    const entryKey = `${entry.name}@${entry.version}`;
    if (entryKey.toLowerCase() === key.toLowerCase()) {
      // Check if cache is still valid
      const cachedAt = new Date(entry.cachedAt).getTime();
      const now = Date.now();

      if (now - cachedAt < CACHE_TTL_MS) {
        return entry;
      }
      // Cache expired — caller will re-fetch
      return undefined;
    }
  }

  return undefined;
}

/**
 * Store CVE results in the cache.
 *
 * @param cache - The cache file structure (mutated)
 * @param packageName - Package name
 * @param version - Version string
 * @param cves - CVE information to cache
 */
function setCacheEntry(
  cache: OSVCacheFile,
  packageName: string,
  version: string,
  cves: CVEInfo[],
): void {
  const key = `${packageName}@${version}`;

  // Remove existing entry if present
  cache.entries = cache.entries.filter(
    (e) => `${e.name}@${e.version}`.toLowerCase() !== key.toLowerCase(),
  );

  cache.entries.push({
    name: packageName,
    version,
    cves,
    cachedAt: new Date().toISOString(),
  });

  cache.lastUpdated = new Date().toISOString();
}

// ---------------------------------------------------------------------------
// OSV API helpers
// ---------------------------------------------------------------------------

/**
 * Map a package ecosystem to the OSV ecosystem identifier.
 *
 * @param manifestType - The manifest type ('node' or 'python')
 * @returns The OSV ecosystem string
 */
function getOSEcosystem(manifestType: 'node' | 'python'): string {
  return manifestType === 'node' ? 'npm' : 'PyPI';
}

/**
 * Query the OSV API for vulnerabilities affecting a single package.
 *
 * @param packageName - The package name
 * @param ecosystem - The OSV ecosystem identifier (e.g., 'npm', 'PyPI')
 * @param signal - Optional AbortSignal for cancellation
 * @returns Array of OSV vulnerability records
 */
async function queryOSVSingle(
  packageName: string,
  ecosystem: string,
  signal?: AbortSignal,
): Promise<OSVVuln[]> {
  const body = JSON.stringify({
    queries: [
      {
        package: {
          name: packageName,
          ecosystem,
        },
      },
    ],
  });

  try {
    const response = await fetch(OSV_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body,
      signal,
    });

    if (!response.ok) {
      return [];
    }

    const data = (await response.json()) as OSVQueryResponse;
    return data.vulns || [];
  } catch {
    return [];
  }
}

/**
 * Query the OSV API for vulnerabilities affecting a single package/version.
 *
 * @param packageName - The package name
 * @param ecosystem - The OSV ecosystem identifier
 * @param version - The specific version to check
 * @param signal - Optional AbortSignal for cancellation
 * @returns Array of OSV vulnerability records
 */
async function queryOSVSingleVersion(
  packageName: string,
  ecosystem: string,
  version: string,
  signal?: AbortSignal,
): Promise<OSVVuln[]> {
  const body = JSON.stringify({
    queries: [
      {
        package: {
          name: packageName,
          ecosystem,
        },
        version,
      },
    ],
  });

  try {
    const response = await fetch(OSV_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body,
      signal,
    });

    if (!response.ok) {
      return [];
    }

    const data = (await response.json()) as OSVQueryResponse;
    return data.vulns || [];
  } catch {
    return [];
  }
}

/**
 * Parse an OSV severity score string into a CVEInfo severity.
 *
 * @param severity - The severity string (CVSS score or ecosystem-specific)
 * @returns The mapped severity string
 */
function parseSeverity(severity: string | undefined): CVEInfo['severity'] {
  if (!severity) return 'unknown';

  // Try to extract CVSS score from CVSS_V3 string
  const cvssMatch = severity.match(/CVSS:3\.\d\/[^\/]*\/[^\/]*\/[^\/]*\/[^\/]*\/[^\/]*\/[^\/]*\/([^\/]*)/);
  if (cvssMatch) {
    const score = parseFloat(cvssMatch[1]);
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    return 'low';
  }

  // Try ecosystem-specific severity
  const lower = severity.toLowerCase();
  if (lower.includes('critical')) return 'critical';
  if (lower.includes('high')) return 'high';
  if (lower.includes('medium')) return 'medium';
  if (lower.includes('low')) return 'low';

  return 'unknown';
}

/**
 * Parse an OSV vulnerability record into a CVEInfo object.
 *
 * @param vuln - The OSV vulnerability record
 * @returns A CVEInfo object
 */
function parseVulnToCVEInfo(vuln: OSVVuln): CVEInfo {
  // Determine severity
  let severity: CVEInfo['severity'] = 'unknown';

  if (vuln.severity && vuln.severity.length > 0) {
    const firstSeverity = vuln.severity[0];
    severity = parseSeverity(firstSeverity.score);
  }

  // Check database_specific for additional severity info
  if (severity === 'unknown' && vuln.database_specific) {
    const dbSpecific = vuln.database_specific as Record<string, unknown>;
    if (dbSpecific['severity'] && typeof dbSpecific['severity'] === 'string') {
      severity = parseSeverity(dbSpecific['severity'] as string);
    }
  }

  // Build URL
  let url = vuln.id.toLowerCase().includes('cve')
    ? `https://nvd.nist.gov/vuln/detail/${vuln.id}`
    : `https://osv.dev/vulnerability/${vuln.id}`;

  // Try to get a better URL from database_specific
  if (vuln.database_specific) {
    const dbSpecific = vuln.database_specific as Record<string, unknown>;
    if (dbSpecific['url'] && typeof dbSpecific['url'] === 'string') {
      url = dbSpecific['url'] as string;
    }
  }

  return {
    id: vuln.id,
    severity,
    summary: vuln.details || `Vulnerability ${vuln.id}`,
    url,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Query the OSV API for vulnerabilities affecting a package.
 *
 * @param packageName - The package name
 * @param ecosystem - The OSV ecosystem identifier (e.g., 'npm', 'PyPI')
 * @param signal - Optional AbortSignal for cancellation
 * @returns Array of OSV vulnerability records
 */
export async function queryOSV(
  packageName: string,
  ecosystem: string,
  signal?: AbortSignal,
): Promise<OSVVuln[]> {
  return queryOSVSingle(packageName, ecosystem, signal);
}

/**
 * Query the OSV API for vulnerabilities affecting a specific package version.
 *
 * @param packageName - The package name
 * @param ecosystem - The OSV ecosystem identifier
 * @param version - The specific version to check
 * @param signal - Optional AbortSignal for cancellation
 * @returns Array of OSV vulnerability records
 */
export async function queryOSVVersion(
  packageName: string,
  ecosystem: string,
  version: string,
  signal?: AbortSignal,
): Promise<OSVVuln[]> {
  return queryOSVSingleVersion(packageName, ecosystem, version, signal);
}

/**
 * Get CVE information for a specific package/version.
 *
 * Checks the local cache first, then queries the OSV API if not cached or
 * cache is expired.
 *
 * @param packageName - The package name
 * @param version - The version string
 * @param ecosystem - The OSV ecosystem identifier
 * @param cacheDir - Directory for the cache file
 * @param signal - Optional AbortSignal for cancellation
 * @param skipNetwork - If true, only use cache (no network calls)
 * @returns Array of CVEInfo objects
 */
export async function getCVEs(
  packageName: string,
  version: string,
  ecosystem: string,
  cacheDir: string,
  signal?: AbortSignal,
  skipNetwork = false,
): Promise<CVEInfo[]> {
  const cache = loadOSVCache(cacheDir);

  // Check cache first
  const cachedEntry = getCacheEntry(cache, packageName, version);
  if (cachedEntry) {
    return cachedEntry.cves;
  }

  // Skip network if requested
  if (skipNetwork) {
    return [];
  }

  // Query OSV API
  const vulns = await queryOSVVersion(packageName, ecosystem, version, signal);

  // Parse to CVEInfo
  const cves = vulns.map(parseVulnToCVEInfo);

  // Update cache
  setCacheEntry(cache, packageName, version, cves);
  saveOSVCache(cacheDir, cache);

  return cves;
}

/**
 * Scan all dependencies in a project manifest for CVEs.
 *
 * @param manifest - The parsed project manifest
 * @param cacheDir - Directory for the cache file
 * @param options - Optional configuration
 * @param options.signal - AbortSignal for cancelling the request
 * @param options.skipNetwork - If true, only use cache (no network calls)
 * @returns Array of CVEInfo objects for all dependencies
 */
export async function scanDependencies(
  manifest: ProjectManifest,
  cacheDir: string,
  options?: {
    signal?: AbortSignal;
    skipNetwork?: boolean;
  },
): Promise<CVEInfo[]> {
  const ecosystem = getOSEcosystem(manifest.type);
  const allCves: CVEInfo[] = [];

  // Collect all package/version pairs
  const packages: Array<{ name: string; version: string }> = [];

  for (const [name, version] of manifest.dependencies) {
    packages.push({ name, version });
  }

  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      packages.push({ name, version });
    }
  }

  // Process in batches to avoid overwhelming the API
  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const batch = packages.slice(i, i + BATCH_SIZE);

    const promises = batch.map(async (pkg) => {
      try {
        return await getCVEs(
          pkg.name,
          pkg.version,
          ecosystem,
          cacheDir,
          options?.signal,
          options?.skipNetwork,
        );
      } catch {
        return [];
      }
    });

    const results = await Promise.all(promises);
    for (const cves of results) {
      allCves.push(...cves);
    }
  }

  return allCves;
}

/**
 * Get the number of unique CVEs found across all dependencies.
 *
 * @param cves - Array of CVEInfo objects
 * @returns The count of unique CVE IDs
 */
export function countUniqueCVEs(cves: CVEInfo[]): number {
  const ids = new Set(cves.map((c) => c.id));
  return ids.size;
}

/**
 * Get CVEs grouped by severity.
 *
 * @param cves - Array of CVEInfo objects
 * @returns A map of severity level → CVEInfo[]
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
    if (groups[cve.severity]) {
      groups[cve.severity].push(cve);
    } else {
      groups.unknown.push(cve);
    }
  }

  return groups;
}

/**
 * Get a summary of CVE findings.
 *
 * @param cves - Array of CVEInfo objects
 * @returns A summary object with counts by severity
 */
export function getCVESummary(cves: CVEInfo[]): {
  total: number;
  unique: number;
  bySeverity: Record<string, number>;
} {
  const uniqueIds = new Set(cves.map((c) => c.id));
  const bySeverity: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };

  for (const cve of cves) {
    bySeverity[cve.severity]++;
  }

  return {
    total: cves.length,
    unique: uniqueIds.size,
    bySeverity,
  };
}

/**
 * Clear the OSV cache file.
 *
 * @param cacheDir - Directory where the cache file resides
 */
export function clearOSVCache(cacheDir: string): void {
  const cachePath = getCachePath(cacheDir);

  if (existsSync(cachePath)) {
    try {
      writeFileSync(cachePath, JSON.stringify({ entries: [], lastUpdated: new Date().toISOString() }, null, 2), 'utf-8');
    } catch {
      // Ignore write errors
    }
  }
}

/**
 * Get cache statistics.
 *
 * @param cacheDir - Directory where the cache file resides
 * @returns Cache statistics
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
