/**
 * sentry-dep - Dependency health checker core library
 *
 * This module exports all analysis logic for use by the CLI and VS Code extension.
 *
 * The main entry point is `analyzeProject()`, which orchestrates all sub-modules
 * (outdated detection, risky version checking, CVE scanning, upgrade planning,
 * and license aggregation) and returns a single `AnalysisResult`.
 */

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export interface DependencyInfo {
  name: string;
  version: string;
  latestVersion?: string;
  license?: string;
  licenses?: string[];
  isOutdated: boolean;
  riskLevel?: RiskLevel;
  cves?: CVEInfo[];
}

export interface CVEInfo {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  summary: string;
  url: string;
}

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'none';

export interface RiskEntry {
  name: string;
  versions: string[];
  reason: string;
  severity: RiskLevel;
}

export interface LicenseConflict {
  license: string;
  reason: string;
}

export interface UpgradeSuggestion {
  name: string;
  fromVersion: string;
  toVersion: string;
  isBreaking: boolean;
  reason: string;
}

export interface AnalysisResult {
  dependencies: DependencyInfo[];
  licenseSummary: {
    licenses: Map<string, number>;
    conflicts: LicenseConflict[];
    unknownLicenses: string[];
  };
  riskyVersions: RiskEntry[];
  upgradePlan: UpgradeSuggestion[];
  cves: CVEInfo[];
  summary: {
    totalDependencies: number;
    outdatedCount: number;
    riskyCount: number;
    cveCount: number;
    licenseConflictCount: number;
  };
}

export interface ProjectManifest {
  type: 'node' | 'python';
  dependencies: Map<string, string>;
  devDependencies?: Map<string, string>;
  path: string;
}

export interface RiskDatabase {
  entries: RiskEntry[];
  lastUpdated: string;
}

export interface OSVCacheEntry {
  name: string;
  version: string;
  /** OSV ecosystem ('npm' or 'PyPI'); optional for caches written by older versions */
  ecosystem?: string;
  cves: CVEInfo[];
  cachedAt: string;
}

// ---------------------------------------------------------------------------
// Re-exports from sub-modules (for consumers who want fine-grained access)
// ---------------------------------------------------------------------------

export {
  loadRiskDatabase,
  createRiskDatabase,
  addRiskEntry,
  removeRiskEntry,
  listRiskEntries,
  findRiskEntry,
  findRiskyVersions,
  getEntriesBySeverity,
} from './riskDb.js';

export {
  parsePackageJson,
  parseRequirementsTxt,
  parsePyprojectToml,
  detectAndParseManifest,
} from './parsers.js';

export {
  getNpmLicense,
  getPyPiLicense,
  normalizeLicense,
  checkLicenseConflict,
  detectLicenseConflicts,
  flagUnknownLicenses,
  getLicenseInfo,
  aggregateLicenses,
} from './licenses.js';

export {
  checkSingleRisk,
  checkRiskyVersions,
  getRiskyFindings,
  getFindingsBySeverity,
  getRiskSummary,
  getRiskyPackageNames,
  type RiskFinding,
} from './riskyVersions.js';

export {
  isOutdated,
  getNpmLatestVersion,
  getPyPiLatestVersion,
  checkPackageVersion,
  detectOutdated,
} from './outdated.js';

export {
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
} from './upgradePlan.js';

export {
  queryOSV,
  queryOSVVersion,
  getCVEs,
  scanDependencies,
  scanDependenciesDetailed,
  countUniqueCVEs,
  groupCVEsBySeverity,
  getCVESummary,
  clearOSVCache,
  pruneOSVCache,
  getCacheStats,
  getCachePath,
  loadOSVCache,
  saveOSVCache,
  getOSVEcosystem,
  normalizeVersionForOSV,
  parseSeverity,
  parseVulnToCVEInfo,
  cvss3BaseScore,
  OSVRequestError,
  OSV_API_URL,
  OSV_CACHE_FILENAME,
  DEFAULT_CACHE_TTL_MS,
  type OSVVuln,
  type OSVCacheFile,
  type FetchLike,
  type CVEScanOptions,
  type PackageCVEResult,
} from './cveScan.js';

// ---------------------------------------------------------------------------
// Internal imports for analyzeProject
// ---------------------------------------------------------------------------

import { detectOutdated } from './outdated.js';
import { checkRiskyVersions, getRiskyFindings } from './riskyVersions.js';
import { generateUpgradePlan } from './upgradePlan.js';
import { scanDependenciesDetailed } from './cveScan.js';
import { aggregateLicenses } from './licenses.js';
import type { RiskFinding } from './riskyVersions.js';

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Analyze a project's dependencies for health issues.
 *
 * This is the single entry point for both CLI and VS Code extension. It
 * orchestrates all analysis sub-modules (outdated detection, risky version
 * checking, CVE scanning, upgrade planning, and license aggregation) and
 * returns a unified `AnalysisResult`.
 *
 * @param manifest - The parsed project manifest (from `detectAndParseManifest` etc.)
 * @param riskDb - The risk database (from `loadRiskDatabase` or an empty object)
 * @param options - Optional configuration
 * @param options.cacheDir - Directory for the OSV cache file (default: '.')
 * @param options.skipNetwork - If true, skip all network calls (outdated detection,
 *   CVE scanning, and license aggregation will return empty results)
 * @returns A complete analysis result
 */
export async function analyzeProject(
  manifest: ProjectManifest,
  riskDb: RiskDatabase,
  options?: {
    cacheDir?: string;
    skipNetwork?: boolean;
  },
): Promise<AnalysisResult> {
  const cacheDir = options?.cacheDir || '.';
  const skipNetwork = options?.skipNetwork || false;

  // 1. Detect outdated dependencies
  const outdatedResults = await detectOutdated(manifest, { skipNetwork });

  // 2. Check risky versions
  const riskFindings = checkRiskyVersions(manifest, riskDb);
  const riskyFindings = getRiskyFindings(riskFindings);

  // 3. Scan for CVEs (offline mode uses the local OSV cache only)
  const cveResults = await scanDependenciesDetailed(manifest, cacheDir, { skipNetwork });
  const cves = cveResults.flatMap((r) => r.cves);

  // 4. Generate upgrade plan
  const upgradePlan = generateUpgradePlan(manifest, riskDb, outdatedResults);

  // 5. Aggregate licenses (best-effort, network-dependent)
  let licenseSummary = {
    licenses: new Map<string, number>(),
    conflicts: [] as LicenseConflict[],
    unknownLicenses: [] as string[],
  };

  if (!skipNetwork) {
    try {
      const licResult = await aggregateLicenses(manifest, { skipNetwork: false });
      licenseSummary = {
        licenses: new Map(licResult.licenses),
        conflicts: licResult.conflicts.map((c) => ({
          license: `${c.licenseA} ↔ ${c.licenseB}`,
          reason: c.reason,
        })),
        unknownLicenses: licResult.unknownLicenses,
      };
    } catch {
      // License aggregation is best-effort; continue without it
    }
  }

  // 6. Build a lookup map from outdated results (name → result)
  const outdatedMap = new Map<string, { latestVersion?: string; isOutdated: boolean }>();
  for (const outdated of outdatedResults) {
    outdatedMap.set(outdated.name, {
      latestVersion: outdated.latestVersion,
      isOutdated: outdated.isOutdated,
    });
  }

  // 7. Build a set of names already covered by outdatedResults
  const coveredNames = new Set<string>();
  for (const name of outdatedMap.keys()) {
    coveredNames.add(name);
  }

  // 8. Build dependency info from all dependencies in the manifest
  const dependencies: DependencyInfo[] = [];

  // Map of package name → CVEs
  const depCveMap = new Map<string, CVEInfo[]>();
  for (const result of cveResults) {
    depCveMap.set(result.name, [...(depCveMap.get(result.name) ?? []), ...result.cves]);
  }

  // Process all dependencies from the manifest
  for (const [name, version] of manifest.dependencies) {
    const outdatedInfo = outdatedMap.get(name);
    const riskEntry = riskFindings.find(
      (f: RiskFinding) => f.name.toLowerCase() === name.toLowerCase(),
    );

    dependencies.push({
      name,
      version,
      latestVersion: outdatedInfo?.latestVersion,
      isOutdated: outdatedInfo?.isOutdated ?? false,
      riskLevel: riskEntry?.isRisky ? riskEntry.severity : 'none',
      cves: depCveMap.get(name) || [],
    });
  }

  // Add devDependencies for Node.js that weren't already covered by outdatedResults
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      if (coveredNames.has(name)) continue;

      const outdatedInfo = outdatedMap.get(name);
      const riskEntry = riskFindings.find(
        (f: RiskFinding) => f.name.toLowerCase() === name.toLowerCase(),
      );

      dependencies.push({
        name,
        version,
        latestVersion: outdatedInfo?.latestVersion,
        isOutdated: outdatedInfo?.isOutdated ?? false,
        riskLevel: riskEntry?.isRisky ? riskEntry.severity : 'none',
        cves: depCveMap.get(name) || [],
      });
    }
  }

  // Count unique CVEs
  const uniqueCveIds = new Set(cves.map((c: CVEInfo) => c.id));

  return {
    dependencies,
    licenseSummary,
    riskyVersions: riskyFindings
      .map((f: RiskFinding) => f.riskEntry!)
      .filter((f: RiskEntry | undefined): f is RiskEntry => f !== undefined),
    upgradePlan,
    cves: Array.from(uniqueCveIds)
      .map((id: string) => cves.find((c: CVEInfo) => c.id === id))
      .filter((c: CVEInfo | undefined): c is CVEInfo => c !== undefined),
    summary: {
      totalDependencies: dependencies.length,
      outdatedCount: dependencies.filter((d: DependencyInfo) => d.isOutdated).length,
      riskyCount: riskyFindings.length,
      cveCount: uniqueCveIds.size,
      licenseConflictCount: licenseSummary.conflicts.length,
    },
  };
}
