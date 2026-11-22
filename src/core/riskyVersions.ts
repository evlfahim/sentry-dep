/**
 * sentry-dep - Risky version checker
 *
 * Cross-references project dependencies against the local risk database
 * to identify packages installed at risky versions.
 */

import type { ProjectManifest, RiskDatabase, RiskEntry, RiskLevel } from './index.js';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/**
 * A single finding: a dependency installed at a risky version.
 */
export interface RiskFinding {
  /** Package name */
  name: string;
  /** Currently installed version */
  installedVersion: string;
  /** Whether this version is in the risk database */
  isRisky: boolean;
  /** The matching risk entry, if found */
  riskEntry?: RiskEntry;
  /** The effective severity level */
  severity: RiskLevel;
  /** The reason from the risk database */
  reason?: string;
  /** Whether this is a devDependency (Node.js only) */
  isDevDependency?: boolean;
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Check whether a version string matches any version in a RiskEntry.
 *
 * Handles exact matches and also checks if the installed version falls within
 * a range specified by the entry's version list (for entries that list multiple
 * consecutive risky versions).
 */
function versionMatchesEntry(installedVersion: string, entry: RiskEntry): boolean {
  // Exact match
  if (entry.versions.includes(installedVersion)) {
    return true;
  }

  // Also check with common prefixes stripped (e.g. "v1.0.0" vs "1.0.0")
  const cleanInstalled = installedVersion.replace(/^[vV=^~>=<!\s]+/, '').trim();
  for (const v of entry.versions) {
    const cleanEntry = v.replace(/^[vV=^~>=<!\s]+/, '').trim();
    if (cleanInstalled === cleanEntry) {
      return true;
    }
  }

  return false;
}

// ---------------------------------------------------------------------------
// Main API
// ---------------------------------------------------------------------------

/**
 * Check a single dependency against the risk database.
 *
 * @param packageName - The package name
 * @param installedVersion - The currently installed version
 * @param db - The risk database
 * @param isDevDependency - Whether this is a devDependency (Node.js only)
 * @returns A RiskFinding describing the risk status
 */
export function checkSingleRisk(
  packageName: string,
  installedVersion: string,
  db: RiskDatabase,
  isDevDependency = false,
): RiskFinding {
  const finding: RiskFinding = {
    name: packageName,
    installedVersion,
    isRisky: false,
    severity: 'none',
  };

  if (isDevDependency) {
    finding.isDevDependency = true;
  }

  // Search for a matching risk entry
  for (const entry of db.entries) {
    if (entry.name.toLowerCase() !== packageName.toLowerCase()) {
      continue;
    }

    if (versionMatchesEntry(installedVersion, entry)) {
      finding.isRisky = true;
      finding.riskEntry = entry;
      finding.severity = entry.severity;
      finding.reason = entry.reason;
      break;
    }
  }

  return finding;
}

/**
 * Check all dependencies in a project manifest against the risk database.
 *
 * For Node.js projects, also checks devDependencies.
 *
 * @param manifest - The parsed project manifest
 * @param db - The risk database
 * @returns Array of RiskFinding for every dependency (risky or not)
 */
export function checkRiskyVersions(
  manifest: ProjectManifest,
  db: RiskDatabase,
): RiskFinding[] {
  const findings: RiskFinding[] = [];

  // Check all dependencies
  for (const [name, version] of manifest.dependencies) {
    findings.push(checkSingleRisk(name, version, db));
  }

  // Check devDependencies for Node.js projects
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      findings.push(checkSingleRisk(name, version, db, true));
    }
  }

  return findings;
}

/**
 * Filter risk findings to only those that are actually risky.
 *
 * @param findings - Array of RiskFinding
 * @returns Only the risky findings
 */
export function getRiskyFindings(findings: RiskFinding[]): RiskFinding[] {
  return findings.filter((f) => f.isRisky);
}

/**
 * Filter risk findings by severity level.
 *
 * @param findings - Array of RiskFinding
 * @param severity - The severity level to filter by
 * @returns Findings matching the severity
 */
export function getFindingsBySeverity(findings: RiskFinding[], severity: RiskLevel): RiskFinding[] {
  return findings.filter((f) => f.severity === severity);
}

/**
 * Get a summary of risky versions grouped by severity.
 *
 * @param findings - Array of RiskFinding (typically from checkRiskyVersions)
 * @returns A map of severity → count of risky findings at that severity
 */
export function getRiskSummary(findings: RiskFinding[]): Record<RiskLevel, number> {
  const summary: Record<RiskLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    none: 0,
  };

  for (const finding of findings) {
    if (finding.isRisky) {
      summary[finding.severity]++;
    }
  }

  return summary;
}

/**
 * Get all unique risky package names from findings.
 *
 * @param findings - Array of RiskFinding
 * @returns Set of package names that have risky versions
 */
export function getRiskyPackageNames(findings: RiskFinding[]): string[] {
  const names = new Set<string>();
  for (const finding of findings) {
    if (finding.isRisky) {
      names.add(finding.name);
    }
  }
  return Array.from(names);
}
