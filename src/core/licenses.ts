/**
 * sentry-dep - License summary module
 *
 * Aggregates licenses from project dependencies, detects known license
 * conflicts, and flags unknown or non-standard license types.
 */

import fetch from 'node-fetch';
import type { ProjectManifest } from './index.js';

// ---------------------------------------------------------------------------
// SPDX license data
// ---------------------------------------------------------------------------

/**
 * A curated list of common SPDX license identifiers.
 * Used to flag licenses that are not recognized SPDX identifiers.
 */
const KNOWN_SPDX_LICENSES = new Set([
  // Permissive
  'MIT', 'MIT-0', 'Apache-2.0', 'Apache-2.0 WITH LLVM-exception',
  'BSD-2-Clause', 'BSD-3-Clause', 'BSD-2-Clause-Patent',
  'ISC', 'Unlicense', '0BSD', 'Zlib', 'BSL-1.0',
  'PostgreSQL', 'X11', 'CC0-1.0',
  // Copyleft
  'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later',
  'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later',
  'AGPL-3.0-only', 'AGPL-3.0-or-later',
  'MPL-2.0', 'EPL-1.0', 'EPL-2.0',
  'CDDL-1.0', 'CDDL-1.1',
  'EUPL-1.2',
  // Special / Other
  'Artistic-2.0', 'WTFPL',
  'BlueOak-1.0.0', 'NCSA', 'OFL-1.1',
  'SSPL-1.0', 'BUSL-1.1',
  // Dual / Custom
  'CC-BY-4.0', 'CC-BY-SA-4.0', 'CC-BY-NC-4.0',
  'CC-BY-NC-SA-4.0', 'CC-BY-ND-4.0', 'CC-BY-NC-ND-4.0',
  // Common non-standard but widely used
  'proprietary',
]);

/**
 * Known license incompatibilities.
 * Each entry describes a pair of licenses that are incompatible together.
 * The `reason` field explains why they conflict.
 */
const KNOWN_LICENSE_CONFLICTS: Array<{
  licenseA: string;
  licenseB: string;
  reason: string;
}> = [
  {
    licenseA: 'GPL-2.0-only',
    licenseB: 'GPL-3.0-only',
    reason: 'GPL-2.0-only is incompatible with GPL-3.0-only without the "or later" clause',
  },
  {
    licenseA: 'GPL-2.0-only',
    licenseB: 'GPL-3.0-or-later',
    reason: 'GPL-2.0-only is incompatible with GPL-3.0-or-later without the "or later" clause',
  },
  {
    licenseA: 'GPL-2.0-only',
    licenseB: 'AGPL-3.0-only',
    reason: 'GPL-2.0-only is incompatible with AGPL-3.0-only',
  },
  {
    licenseA: 'GPL-2.0-only',
    licenseB: 'AGPL-3.0-or-later',
    reason: 'GPL-2.0-only is incompatible with AGPL-3.0-or-later',
  },
  {
    licenseA: 'GPL-3.0-only',
    licenseB: 'AGPL-3.0-only',
    reason: 'GPL-3.0-only is incompatible with AGPL-3.0-only without the "or later" clause',
  },
  {
    licenseA: 'GPL-2.0-only',
    licenseB: 'Apache-2.0',
    reason: 'Apache-2.0 is incompatible with GPL-2.0-only due to additional restrictions',
  },
  {
    licenseA: 'GPL-3.0-only',
    licenseB: 'Apache-2.0',
    reason: 'Apache-2.0 is incompatible with GPL-3.0-only without the "or later" clause',
  },
  {
    licenseA: 'GPL-3.0-only',
    licenseB: 'SSPL-1.0',
    reason: 'SSPL-1.0 is incompatible with GPL-3.0-only due to additional service-usage restrictions',
  },
  {
    licenseA: 'GPL-3.0-or-later',
    licenseB: 'SSPL-1.0',
    reason: 'SSPL-1.0 is incompatible with GPL-3.0-or-later due to additional service-usage restrictions',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'GPL-2.0-only',
    reason: 'Proprietary licenses are incompatible with GPL-2.0-only copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'GPL-2.0-or-later',
    reason: 'Proprietary licenses are incompatible with GPL-2.0-or-later copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'GPL-3.0-only',
    reason: 'Proprietary licenses are incompatible with GPL-3.0-only copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'GPL-3.0-or-later',
    reason: 'Proprietary licenses are incompatible with GPL-3.0-or-later copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'AGPL-3.0-only',
    reason: 'Proprietary licenses are incompatible with AGPL-3.0-only copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'AGPL-3.0-or-later',
    reason: 'Proprietary licenses are incompatible with AGPL-3.0-or-later copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'LGPL-2.1-only',
    reason: 'Proprietary licenses may be incompatible with LGPL-2.1-only copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'LGPL-2.1-or-later',
    reason: 'Proprietary licenses may be incompatible with LGPL-2.1-or-later copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'LGPL-3.0-only',
    reason: 'Proprietary licenses may be incompatible with LGPL-3.0-only copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'LGPL-3.0-or-later',
    reason: 'Proprietary licenses may be incompatible with LGPL-3.0-or-later copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'MPL-2.0',
    reason: 'Proprietary licenses may be incompatible with MPL-2.0 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'EPL-1.0',
    reason: 'Proprietary licenses are incompatible with EPL-1.0 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'EPL-2.0',
    reason: 'Proprietary licenses are incompatible with EPL-2.0 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'CDDL-1.0',
    reason: 'Proprietary licenses are incompatible with CDDL-1.0 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'CDDL-1.1',
    reason: 'Proprietary licenses are incompatible with CDDL-1.1 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'EUPL-1.2',
    reason: 'Proprietary licenses are incompatible with EUPL-1.2 copyleft requirements',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'BUSL-1.1',
    reason: 'Proprietary licenses are incompatible with BUSL-1.1 commercial use restrictions',
  },
  {
    licenseA: 'proprietary',
    licenseB: 'SSPL-1.0',
    reason: 'SSPL-1.0 is incompatible with proprietary licenses due to additional service-usage restrictions',
  },
];

// ---------------------------------------------------------------------------
// Registry API helpers
// ---------------------------------------------------------------------------

/**
 * Fetch the license of a package from the npm registry.
 *
 * @param packageName - The npm package name
 * @param signal - Optional AbortSignal
 * @returns The license string, or undefined if not found
 */
export async function getNpmLicense(
  packageName: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const url = `https://registry.npmjs.org/${encodeURIComponent(packageName)}`;

  try {
    const response = await fetch(url, { signal });
    if (!response.ok) {
      return undefined;
    }
    const data = (await response.json()) as {
      license?: string | { type?: string; url?: string };
    };
    if (typeof data.license === 'string') {
      return data.license;
    }
    if (typeof data.license === 'object' && data.license !== null && 'type' in data.license) {
      return data.license.type;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Fetch the license of a package from the PyPI metadata API.
 *
 * @param packageName - The PyPI package name
 * @param signal - Optional AbortSignal
 * @returns The license string, or undefined if not found
 */
export async function getPyPiLicense(
  packageName: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const url = `https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`;

  try {
    const response = await fetch(url, { signal });
    if (!response.ok) {
      return undefined;
    }
    const data = (await response.json()) as {
      info?: {
        license?: string;
        classifiers?: string[];
      };
    };
    if (data.info?.license) {
      return data.info.license;
    }
    // Try to infer from classifiers
    if (data.info?.classifiers) {
      for (const classifier of data.info.classifiers) {
        if (classifier.startsWith('License ::')) {
          // Extract the license part after "License :: OSI Approved :: " etc.
          const match = classifier.match(/License ::[^:]*::\s*(.+)/);
          if (match) {
            return match[1];
          }
        }
      }
    }
    return undefined;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// License normalization
// ---------------------------------------------------------------------------

/**
 * Normalize a license string to a canonical SPDX identifier.
 *
 * Handles common variations:
 *   "MIT License" → "MIT"
 *   "Apache License 2.0" → "Apache-2.0"
 *   "BSD 2-Clause License" → "BSD-2-Clause"
 *   "ISC License" → "ISC"
 *   "The Unlicense" → "Unlicense"
 *
 * @param license - Raw license string from a registry
 * @returns Normalized SPDX identifier or the original string if no match
 */
export function normalizeLicense(license: string): string {
  if (!license || license.trim() === '') {
    return '';
  }

  const normalized = license.trim();

  // Direct match against known SPDX licenses
  if (KNOWN_SPDX_LICENSES.has(normalized)) {
    return normalized;
  }

  const lower = normalized.toLowerCase();

  // MIT variants
  if (lower === 'mit' || lower === 'mit license' || lower === 'the mit license' || lower === 'mit/x11' || lower.includes('permission is hereby granted, free of charge')) {
    return 'MIT';
  }

  // Apache 2.0 variants
  if (lower === 'apache 2.0' || lower === 'apache-2.0' || lower === 'apache license 2.0' || lower === 'apache license, version 2.0' || lower.includes('apache license') || lower.includes('apache-2.0')) {
    return 'Apache-2.0';
  }

  // BSD variants
  if (lower === 'bsd' || lower === 'bsd license' || lower.includes('bsd 2-clause') || lower.includes('bsd-2-clause')) {
    return 'BSD-2-Clause';
  }
  if (lower.includes('bsd 3-clause') || lower.includes('bsd-3-clause')) {
    return 'BSD-3-Clause';
  }

  // ISC
  if (lower === 'isc' || lower === 'isc license' || lower.includes('isc license')) {
    return 'ISC';
  }

  // Unlicense
  if (lower === 'the unlicense' || lower === 'unlicense' || lower.includes('this is free and unencumbered')) {
    return 'Unlicense';
  }

  // LGPL variants (must be checked before GPL to avoid "lgplv3" matching "gplv3")
  if (lower.includes('lgpl-3.0') || lower.includes('lgplv3') || lower.includes('lesser general public license v3')) {
    return 'LGPL-3.0-only';
  }
  if (lower.includes('lgpl-2.1') || lower.includes('lesser general public license v2.1')) {
    return 'LGPL-2.1-only';
  }

  // GPL variants
  if (lower.includes('gpl-3.0') || lower.includes('gplv3') || lower.includes('gnu general public license v3')) {
    return 'GPL-3.0-only';
  }
  if (lower.includes('gpl-2.0') || lower.includes('gplv2') || lower.includes('gnu general public license v2')) {
    return 'GPL-2.0-only';
  }

  // AGPL (check for "affero" before "agpl" to catch full name)
  if (lower.includes('affero') || lower.includes('agpl')) {
    return 'AGPL-3.0-only';
  }

  // MPL
  if (lower.includes('mozilla public license 2.0') || lower.includes('mpl-2.0')) {
    return 'MPL-2.0';
  }

  // Proprietary
  if (lower.includes('proprietary') || lower.includes('commercial') || lower.includes('all rights reserved')) {
    return 'proprietary';
  }

  // CC-BY-4.0
  if (lower.includes('cc-by-4.0') || lower.includes('creative commons attribution 4.0')) {
    return 'CC-BY-4.0';
  }

  // CC0
  if (lower.includes('cc0') || lower.includes('public domain')) {
    return 'CC0-1.0';
  }

  // Return the original string if no match found
  return normalized;
}

// ---------------------------------------------------------------------------
// Conflict detection
// ---------------------------------------------------------------------------

/**
 * Check if two license strings are known to be incompatible.
 *
 * @param licenseA - First license (normalized)
 * @param licenseB - Second license (normalized)
 * @returns Conflict info or undefined if no conflict
 */
export function checkLicenseConflict(
  licenseA: string,
  licenseB: string,
): { licenseA: string; licenseB: string; reason: string } | undefined {
  const a = licenseA.toLowerCase();
  const b = licenseB.toLowerCase();

  for (const conflict of KNOWN_LICENSE_CONFLICTS) {
    const aLower = conflict.licenseA.toLowerCase();
    const bLower = conflict.licenseB.toLowerCase();

    if ((a === aLower && b === bLower) || (a === bLower && b === aLower)) {
      return {
        licenseA: conflict.licenseA,
        licenseB: conflict.licenseB,
        reason: conflict.reason,
      };
    }
  }

  return undefined;
}

/**
 * Detect all license conflicts in a set of licenses.
 *
 * @param licenses - Map of license name → count
 * @returns Array of conflict descriptions
 */
export function detectLicenseConflicts(
  licenses: Map<string, number>,
): Array<{ licenseA: string; licenseB: string; reason: string }> {
  const conflicts: Array<{ licenseA: string; licenseB: string; reason: string }> = [];
  const licenseKeys = Array.from(licenses.keys());

  for (let i = 0; i < licenseKeys.length; i++) {
    for (let j = i + 1; j < licenseKeys.length; j++) {
      const conflict = checkLicenseConflict(licenseKeys[i], licenseKeys[j]);
      if (conflict) {
        conflicts.push(conflict);
      }
    }
  }

  return conflicts;
}

/**
 * Flag licenses that are not recognized SPDX identifiers.
 *
 * @param licenses - Map of license name → count
 * @returns Array of unknown license names
 */
export function flagUnknownLicenses(
  licenses: Map<string, number>,
): string[] {
  const unknown: string[] = [];

  for (const license of licenses.keys()) {
    if (!KNOWN_SPDX_LICENSES.has(license)) {
      unknown.push(license);
    }
  }

  return unknown;
}

// ---------------------------------------------------------------------------
// Main aggregation function
// ---------------------------------------------------------------------------

/**
 * Get license information for a single package.
 *
 * @param packageName - The package name
 * @param currentVersion - The current version specifier
 * @param registryType - 'npm' or 'pypi'
 * @param signal - Optional AbortSignal
 * @returns The normalized license string, or undefined if not found
 */
export async function getLicenseInfo(
  packageName: string,
  _currentVersion: string,
  registryType: 'npm' | 'pypi',
  signal?: AbortSignal,
): Promise<string | undefined> {
  let rawLicense: string | undefined;

  if (registryType === 'npm') {
    rawLicense = await getNpmLicense(packageName, signal);
  } else {
    rawLicense = await getPyPiLicense(packageName, signal);
  }

  if (!rawLicense) {
    return undefined;
  }

  return normalizeLicense(rawLicense);
}

/**
 * Aggregate licenses from all dependencies in a project manifest.
 *
 * Queries the appropriate registry (npm or PyPI) for each dependency's
 * license information, normalizes it, and returns a summary.
 *
 * @param manifest - The parsed project manifest
 * @param options - Optional configuration
 * @param options.signal - AbortSignal for cancellation
 * @param options.skipNetwork - If true, skip network calls and return empty results
 * @returns License summary with aggregated counts, conflicts, and unknown licenses
 */
export async function aggregateLicenses(
  manifest: ProjectManifest,
  options?: {
    signal?: AbortSignal;
    skipNetwork?: boolean;
  },
): Promise<{
  licenses: Map<string, number>;
  conflicts: Array<{ licenseA: string; licenseB: string; reason: string }>;
  unknownLicenses: string[];
}> {
  const licenses = new Map<string, number>();

  if (options?.skipNetwork) {
    return {
      licenses,
      conflicts: [],
      unknownLicenses: [],
    };
  }

  const registryType = manifest.type === 'node' ? 'npm' : 'pypi';

  // Collect all packages to check
  const packages: Array<{ name: string; version: string }> = [];

  for (const [name, version] of manifest.dependencies) {
    packages.push({ name, version });
  }

  if (manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      packages.push({ name, version });
    }
  }

  // Fetch licenses for all packages
  for (const pkg of packages) {
    const license = await getLicenseInfo(
      pkg.name,
      pkg.version,
      registryType,
      options?.signal,
    );

    if (license) {
      licenses.set(license, (licenses.get(license) ?? 0) + 1);
    }
  }

  // Detect conflicts and unknown licenses
  const conflicts = detectLicenseConflicts(licenses);
  const unknownLicenses = flagUnknownLicenses(licenses);

  return {
    licenses,
    conflicts,
    unknownLicenses,
  };
}
