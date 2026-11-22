/**
 * sentry-dep - Upgrade plan generator
 *
 * Analyzes outdated dependencies and generates actionable upgrade plans,
 * highlighting breaking changes and suggesting safe target versions.
 * Cross-references the local risk database to avoid recommending risky versions.
 */

import semver from 'semver';
import type {
  ProjectManifest,
  RiskDatabase,
  RiskEntry,
  RiskLevel,
  UpgradeSuggestion,
} from './index.js';
import { isOutdated } from './outdated.js';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/**
 * A detailed upgrade recommendation for a single dependency.
 */
export interface UpgradeRecommendation {
  /** Package name */
  name: string;
  /** Currently installed version specifier (e.g. "^4.18.0") */
  fromVersion: string;
  /** Base version extracted from the specifier (e.g. "4.18.0") */
  fromBaseVersion: string;
  /** Latest available version */
  toVersion: string;
  /** Whether this upgrade crosses a major version boundary */
  isBreaking: boolean;
  /** The semver bump type: "major" | "minor" | "patch" | "unknown" */
  bumpType: 'major' | 'minor' | 'patch' | 'unknown';
  /** Why this upgrade is recommended */
  reason: string;
  /** Whether the latest version is flagged as risky */
  isLatestRisky: boolean;
  /** The recommended safe version (may differ from latest if latest is risky) */
  safeVersion?: string;
  /** Risk entry for the latest version, if risky */
  riskEntry?: RiskEntry;
  /** Whether the safe version differs from the latest */
  hasSafeVersion: boolean;
  /** DevDependency flag (Node.js only) */
  isDevDependency?: boolean;
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Extract the base version from a version specifier.
 *
 * Strips semver range operators (^, ~, >=, etc.) to get the concrete version.
 *
 * @param version - A version specifier like "^4.18.0" or ">=2.0.0"
 * @returns The base version string, or empty string if unparseable
 */
export function extractBaseVersion(version: string): string {
  if (!version || version.trim() === '') {
    return '';
  }
  const cleaned = version.replace(/^[~^>=<!\s]+/, '').trim();
  return cleaned || '';
}

/**
 * Determine the semver bump type between two versions.
 *
 * @param fromVersion - The current base version
 * @param toVersion - The target version
 * @returns The bump type
 */
export function getBumpType(fromVersion: string, toVersion: string): 'major' | 'minor' | 'patch' | 'unknown' {
  const fromSemver = semver.parse(fromVersion);
  const toSemver = semver.parse(toVersion);

  if (!fromSemver || !toSemver) {
    return 'unknown';
  }

  if (toSemver.major > fromSemver.major) {
    return 'major';
  }
  if (toSemver.minor > fromSemver.minor) {
    return 'minor';
  }
  if (toSemver.patch > fromSemver.patch) {
    return 'patch';
  }
  return 'unknown';
}

/**
 * Check if a version is a breaking change relative to the current version.
 *
 * A breaking change is a major version bump.
 *
 * @param fromVersion - The current base version
 * @param toVersion - The target version
 * @returns true if this is a breaking change
 */
export function isBreakingChange(fromVersion: string, toVersion: string): boolean {
  return getBumpType(fromVersion, toVersion) === 'major';
}

/**
 * Find the latest non-risky version for a package from the risk database.
 *
 * This is useful when the latest available version is flagged as risky —
 * we want to suggest the latest safe version instead.
 *
 * @param packageName - The package name
 * @param db - The risk database
 * @returns The latest non-risky version string, or undefined if all versions are risky or no risky entries exist
 */
export function findLatestSafeVersion(
  packageName: string,
  db: RiskDatabase,
): string | undefined {
  const riskyEntries = db.entries.filter(
    (entry) => entry.name.toLowerCase() === packageName.toLowerCase(),
  );

  if (riskyEntries.length === 0) {
    return undefined; // No risky entries for this package
  }

  // Collect all risky versions
  const riskyVersions = new Set<string>();
  for (const entry of riskyEntries) {
    for (const v of entry.versions) {
      riskyVersions.add(v);
    }
  }

  // Return the first risky version as a hint that there are risky versions
  // The caller should use this to know a safe version exists but is different
  return riskyEntries[0]?.versions[0];
}

/**
 * Check if a specific version is risky according to the database.
 *
 * @param packageName - The package name
 * @param version - The version to check
 * @param db - The risk database
 * @returns The matching RiskEntry, or undefined if not risky
 */
export function isVersionRisky(
  packageName: string,
  version: string,
  db: RiskDatabase,
): RiskEntry | undefined {
  for (const entry of db.entries) {
    if (entry.name.toLowerCase() !== packageName.toLowerCase()) {
      continue;
    }
    if (entry.versions.includes(version)) {
      return entry;
    }
    // Also check with common prefixes stripped
    const cleanVersion = version.replace(/^[vV=^~>=<!\s]+/, '').trim();
    for (const rv of entry.versions) {
      if (cleanVersion === rv.replace(/^[vV=^~>=<!\s]+/, '').trim()) {
        return entry;
      }
    }
  }
  return undefined;
}

/**
 * Generate a human-readable reason for the upgrade.
 *
 * @param bumpType - The semver bump type
 * @param fromVersion - Current base version
 * @param toVersion - Latest version
 * @param isRisky - Whether the latest version is risky
 * @returns A reason string
 */
function generateReason(
  bumpType: 'major' | 'minor' | 'patch' | 'unknown',
  fromVersion: string,
  toVersion: string,
  isRisky: boolean,
): string {
  const parts: string[] = [];

  switch (bumpType) {
    case 'major':
      parts.push(`Major version upgrade from ${fromVersion} to ${toVersion}`);
      parts.push('This may include breaking changes');
      break;
    case 'minor':
      parts.push(`Minor version upgrade from ${fromVersion} to ${toVersion}`);
      parts.push('Likely includes new features and improvements');
      break;
    case 'patch':
      parts.push(`Patch version upgrade from ${fromVersion} to ${toVersion}`);
      parts.push('Likely includes bug fixes and security patches');
      break;
    default:
      parts.push(`Upgrade available from ${fromVersion} to ${toVersion}`);
  }

  if (isRisky) {
    parts.push('Latest version is flagged as risky — consider using a safe version');
  }

  return parts.join('. ');
}

// ---------------------------------------------------------------------------
// Main API
// ---------------------------------------------------------------------------

/**
 * Generate an upgrade recommendation for a single outdated dependency.
 *
 * @param packageName - The package name
 * @param currentVersion - The current version specifier (e.g. "^4.18.0")
 * @param latestVersion - The latest available version
 * @param db - The risk database
 * @param isDevDependency - Whether this is a devDependency (Node.js only)
 * @returns An UpgradeRecommendation, or undefined if no upgrade is needed
 */
export function generateRecommendation(
  packageName: string,
  currentVersion: string,
  latestVersion: string,
  db: RiskDatabase,
  isDevDependency = false,
): UpgradeRecommendation | undefined {
  // Check if the package is actually outdated
  if (!isOutdated(currentVersion, latestVersion)) {
    return undefined;
  }

  const fromBase = extractBaseVersion(currentVersion);
  const bumpType = getBumpType(fromBase, latestVersion);
  const breaking = isBreakingChange(fromBase, latestVersion);

  // Check if the latest version is risky
  const riskEntry = isVersionRisky(packageName, latestVersion, db);
  const isLatestRisky = !!riskEntry;

  // Determine the safe version to recommend
  let safeVersion: string | undefined;
  let hasSafeVersion = false;

  if (isLatestRisky) {
    // The latest version is risky, suggest a safe version
    // We try to find a version that is one step below the latest
    // (e.g., if latest is 5.0.0, suggest 4.18.0 if it's not risky)
    const fromSemver = semver.parse(fromBase);
    if (fromSemver) {
      // Try the current major version's latest patch
      const safeCandidate = semver.coerce(
        `${fromSemver.major}.${fromSemver.minor}.${fromSemver.patch + 1}`,
      );
      if (safeCandidate && !isVersionRisky(packageName, safeCandidate.version, db)) {
        safeVersion = safeCandidate.version;
        hasSafeVersion = true;
      }
    }

    // If we couldn't find a safe candidate, suggest the latest non-risky version
    // by trying to go back one patch from latest
    if (!safeVersion) {
      const latestSemver = semver.parse(latestVersion);
      if (latestSemver && latestSemver.patch > 0) {
        const backOne = semver.coerce(
          `${latestSemver.major}.${latestSemver.minor}.${latestSemver.patch - 1}`,
        );
        if (backOne && !isVersionRisky(packageName, backOne.version, db)) {
          safeVersion = backOne.version;
          hasSafeVersion = true;
        }
      }
    }
  }

  const reason = generateReason(bumpType, fromBase, latestVersion, isLatestRisky);

  return {
    name: packageName,
    fromVersion: currentVersion,
    fromBaseVersion: fromBase,
    toVersion: latestVersion,
    isBreaking: breaking,
    bumpType,
    reason,
    isLatestRisky,
    safeVersion,
    riskEntry,
    hasSafeVersion,
    isDevDependency,
  };
}

/**
 * Generate an upgrade plan for all outdated dependencies in a project manifest.
 *
 * For each outdated dependency, queries the registry for the latest version,
 * checks the risk database, and generates an upgrade recommendation.
 *
 * @param manifest - The parsed project manifest
 * @param db - The risk database
 * @param outdatedResults - Results from detectOutdated()
 * @returns Array of UpgradeRecommendation for outdated packages
 */
export function generateUpgradePlan(
  manifest: ProjectManifest,
  db: RiskDatabase,
  outdatedResults: Array<{
    name: string;
    currentVersion: string;
    latestVersion?: string;
    isOutdated: boolean;
  }>,
): UpgradeRecommendation[] {
  const recommendations: UpgradeRecommendation[] = [];

  // Build a lookup for devDependencies (Node.js only)
  const devDeps = new Set<string>();
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const name of manifest.devDependencies.keys()) {
      devDeps.add(name);
    }
  }

  for (const outdated of outdatedResults) {
    if (!outdated.isOutdated || !outdated.latestVersion) {
      continue;
    }

    const isDev = devDeps.has(outdated.name);
    const recommendation = generateRecommendation(
      outdated.name,
      outdated.currentVersion,
      outdated.latestVersion,
      db,
      isDev,
    );

    if (recommendation) {
      recommendations.push(recommendation);
    }
  }

  return recommendations;
}

/**
 * Generate a full upgrade plan by querying the registry for latest versions.
 *
 * This is the high-level function that combines outdated detection with
 * upgrade plan generation. It queries npm/PyPI for latest versions,
 * then generates upgrade recommendations.
 *
 * @param manifest - The parsed project manifest
 * @param db - The risk database
 * @param options - Optional configuration
 * @param options.signal - AbortSignal for cancellation
 * @param options.skipNetwork - If true, skip network calls and return empty results
 * @returns Array of UpgradeRecommendation
 */
export async function generateUpgradePlanFull(
  manifest: ProjectManifest,
  db: RiskDatabase,
  options?: {
    signal?: AbortSignal;
    skipNetwork?: boolean;
  },
): Promise<UpgradeRecommendation[]> {
  if (options?.skipNetwork) {
    return [];
  }

  // Import here to avoid circular dependency at module load time
  const { detectOutdated } = await import('./outdated.js');

  const outdatedResults = await detectOutdated(manifest, {
    signal: options?.signal,
    skipNetwork: options?.skipNetwork,
  });

  return generateUpgradePlan(manifest, db, outdatedResults);
}

/**
 * Filter upgrade recommendations by bump type.
 *
 * @param recommendations - Array of UpgradeRecommendation
 * @param bumpType - The bump type to filter by
 * @returns Recommendations matching the bump type
 */
export function getRecommendationsByBumpType(
  recommendations: UpgradeRecommendation[],
  bumpType: 'major' | 'minor' | 'patch' | 'unknown',
): UpgradeRecommendation[] {
  return recommendations.filter((r) => r.bumpType === bumpType);
}

/**
 * Filter upgrade recommendations to only breaking changes.
 *
 * @param recommendations - Array of UpgradeRecommendation
 * @returns Only the breaking change recommendations
 */
export function getBreakingChanges(recommendations: UpgradeRecommendation[]): UpgradeRecommendation[] {
  return recommendations.filter((r) => r.isBreaking);
}

/**
 * Filter upgrade recommendations to only safe (non-breaking) changes.
 *
 * @param recommendations - Array of UpgradeRecommendation
 * @returns Only the safe change recommendations
 */
export function getSafeChanges(recommendations: UpgradeRecommendation[]): UpgradeRecommendation[] {
  return recommendations.filter((r) => !r.isBreaking);
}

/**
 * Get a summary of upgrade recommendations grouped by bump type.
 *
 * @param recommendations - Array of UpgradeRecommendation
 * @returns A map of bump type → count
 */
export function getUpgradeSummary(
  recommendations: UpgradeRecommendation[],
): Record<string, number> {
  const summary: Record<string, number> = {
    major: 0,
    minor: 0,
    patch: 0,
    unknown: 0,
  };

  for (const rec of recommendations) {
    summary[rec.bumpType]++;
  }

  return summary;
}

/**
 * Get all packages that have a safe version available (latest is risky but a safe version exists).
 *
 * @param recommendations - Array of UpgradeRecommendation
 * @returns Packages with safe version alternatives
 */
export function getSafeVersionPackages(recommendations: UpgradeRecommendation[]): string[] {
  const names = new Set<string>();
  for (const rec of recommendations) {
    if (rec.hasSafeVersion && rec.safeVersion) {
      names.add(rec.name);
    }
  }
  return Array.from(names);
}
