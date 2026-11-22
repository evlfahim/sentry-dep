/**
 * sentry-dep - Dependency health checker core library
 *
 * This module exports all analysis logic for use by the CLI and VS Code extension.
 */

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
// Re-exports from sub-modules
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
import type { RiskFinding } from './riskyVersions.js';

/**
 * Analyze a project's dependencies for health issues.
 * This is the main entry point for both CLI and VS Code extension.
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

  // 5. Build dependency info with CVEs attached
  const dependencies: DependencyInfo[] = [];

  // Map of package name → CVEs
  const depCveMap = new Map<string, CVEInfo[]>();
  for (const result of cveResults) {
    depCveMap.set(result.name, [...(depCveMap.get(result.name) ?? []), ...result.cves]);
  }

  // Build a set of names already covered by outdatedResults (includes devDeps for Node)
  const coveredNames = new Set<string>();

  for (const outdated of outdatedResults) {
    coveredNames.add(outdated.name);

    const riskEntry = riskFindings.find(
      (f: RiskFinding) => f.name.toLowerCase() === outdated.name.toLowerCase(),
    );

    dependencies.push({
      name: outdated.name,
      version: outdated.currentVersion,
      latestVersion: outdated.latestVersion,
      isOutdated: outdated.isOutdated,
      riskLevel: riskEntry?.isRisky ? riskEntry.severity : 'none',
      cves: depCveMap.get(outdated.name) || [],
    });
  }

  // Add devDependencies for Node.js that weren't already covered by outdatedResults
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      if (coveredNames.has(name)) continue;

      const outdated = outdatedResults.find((o: { name: string }) => o.name === name);
      const riskEntry = riskFindings.find(
        (f: RiskFinding) => f.name.toLowerCase() === name.toLowerCase(),
      );

      dependencies.push({
        name,
        version,
        latestVersion: outdated?.latestVersion,
        isOutdated: outdated?.isOutdated || false,
        riskLevel: riskEntry?.isRisky ? riskEntry.severity : 'none',
        cves: depCveMap.get(name) || [],
      });
    }
  }

  // Count unique CVEs
  const uniqueCveIds = new Set(cves.map((c: CVEInfo) => c.id));

  return {
    dependencies,
    licenseSummary: {
      licenses: new Map(),
      conflicts: [],
      unknownLicenses: [],
    },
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
      licenseConflictCount: 0,
    },
  };
}
