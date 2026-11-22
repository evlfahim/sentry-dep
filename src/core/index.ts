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
  // Placeholder - full implementation in later steps
  return {
    dependencies: [],
    licenseSummary: {
      licenses: new Map(),
      conflicts: [],
      unknownLicenses: [],
    },
    riskyVersions: [],
    upgradePlan: [],
    cves: [],
    summary: {
      totalDependencies: 0,
      outdatedCount: 0,
      riskyCount: 0,
      cveCount: 0,
      licenseConflictCount: 0,
    },
  };
}
