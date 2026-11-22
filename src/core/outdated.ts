/**
 * sentry-dep - Outdated package detection using npm and PyPI registries.
 *
 * Checks npm registry for Node.js packages and PyPI metadata API for Python
 * packages to determine the latest available version and whether the
 * currently installed version is outdated.
 */

import fetch from 'node-fetch';
import semver from 'semver';
import type { ProjectManifest } from './index.js';

// ---------------------------------------------------------------------------
// Registry API helpers
// ---------------------------------------------------------------------------

/**
 * Fetch the latest version of a package from the npm registry.
 *
 * @param packageName - The npm package name (with or without @scope)
 * @returns The latest version string, or undefined if the package is not found
 */
export async function getNpmLatestVersion(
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
      'dist-tags'?: Record<string, string>;
    };
    return data['dist-tags']?.latest;
  } catch {
    return undefined;
  }
}

/**
 * Fetch the latest version of a package from the PyPI metadata API.
 *
 * @param packageName - The PyPI package name
 * @returns The latest version string, or undefined if the package is not found
 */
export async function getPyPiLatestVersion(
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
      info?: { version?: string };
    };
    return data.info?.version;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// Version comparison helpers
// ---------------------------------------------------------------------------

/**
 * Compare two semver-compatible version strings.
 *
 * @returns -1 if a < b, 0 if a === b, 1 if a > b, 0 if either is invalid
 */
function compareSemver(a: string, b: string): number {
  if (!semver.valid(a) || !semver.valid(b)) {
    return compareVersionStrings(a, b);
  }
  return semver.compare(a, b);
}

/**
 * Compare two version strings as numeric tuples (works for both semver and PEP 440).
 *
 * Handles versions like "1.2.3", "1.2.3-beta.1", "2024.01.15", etc.
 */
function compareVersionStrings(a: string, b: string): number {
  // Strip common prefixes/suffixes
  const cleanA = a.replace(/^[vV=^~>=<!\s]+/, '').trim();
  const cleanB = b.replace(/^[vV=^~>=<!\s]+/, '').trim();

  // Split on dots and hyphens to get version parts
  const partsA = splitVersionParts(cleanA);
  const partsB = splitVersionParts(cleanB);

  const maxLen = Math.max(partsA.length, partsB.length);

  for (let i = 0; i < maxLen; i++) {
    const partA = i < partsA.length ? partsA[i] : { type: 'num', value: 0 };
    const partB = i < partsB.length ? partsB[i] : { type: 'num', value: 0 };

    if (partA.type === 'num' && partB.type === 'num') {
      if (partA.value < partB.value) return -1;
      if (partA.value > partB.value) return 1;
    } else if (partA.type === 'num' && partB.type === 'str') {
      // Numeric part is "greater" than a pre-release string
      return 1;
    } else if (partA.type === 'str' && partB.type === 'num') {
      return -1;
    } else {
      // Both strings (pre-release identifiers)
      if (partA.value < partB.value) return -1;
      if (partA.value > partB.value) return 1;
    }
  }

  return 0;
}

/**
 * Split a version string into numeric and string parts.
 *
 * "1.2.3-beta.1" → [{type:'num',value:1}, {type:'num',value:2}, {type:'num',value:3}, {type:'str',value:'beta'}, {type:'num',value:1}]
 */
function splitVersionParts(version: string): Array<{ type: 'num'; value: number } | { type: 'str'; value: string }> {
  const parts: Array<{ type: 'num'; value: number } | { type: 'str'; value: string }> = [];

  // Split on dots and hyphens, but keep them separate
  const tokens = version.split(/(?<=\d)(?=[a-zA-Z])|(?<=[a-zA-Z])(?=\d)|[.\-]+/).filter(Boolean);

  for (const token of tokens) {
    if (/^\d+$/.test(token)) {
      parts.push({ type: 'num', value: parseInt(token, 10) });
    } else {
      parts.push({ type: 'str', value: token });
    }
  }

  return parts;
}

/**
 * Check if a version string represents a pre-release version.
 */
function isPreRelease(version: string): boolean {
  return /-(alpha|beta|rc|dev|pre|preview|a|b|rc)/i.test(version);
}

/**
 * Check if a current version is outdated compared to the latest version.
 *
 * @param currentVersion - The currently installed version (may contain semver ranges like "^4.18.0")
 * @param latestVersion - The latest available version
 * @returns true if the current version is outdated
 */
export function isOutdated(currentVersion: string, latestVersion: string): boolean {
  // If no current version specified, it's not outdated (no version to compare)
  if (!currentVersion || currentVersion.trim() === '') {
    return false;
  }

  // If no latest version available, can't determine
  if (!latestVersion || latestVersion.trim() === '') {
    return false;
  }

  // Strip range operators from current version to get the base version
  const baseVersion = currentVersion.replace(/^[~^>=<!\s]+/, '').trim();

  if (!baseVersion) {
    return false;
  }

  // If latest is a pre-release and current is not, current is not outdated
  if (isPreRelease(latestVersion) && !isPreRelease(baseVersion)) {
    return false;
  }

  // If both are pre-releases, compare them
  if (isPreRelease(latestVersion) && isPreRelease(baseVersion)) {
    return compareVersionStrings(baseVersion, latestVersion) < 0;
  }

  // Standard comparison
  return compareVersionStrings(baseVersion, latestVersion) < 0;
}

// ---------------------------------------------------------------------------
// Main detection function
// ---------------------------------------------------------------------------

/**
 * Check a single package's version against its registry.
 *
 * @param packageName - The package name
 * @param currentVersion - The current version specifier
 * @param registryType - 'npm' or 'pypi'
 * @param signal - Optional AbortSignal for cancellation
 * @returns The latest version, or undefined if not found
 */
export async function checkPackageVersion(
  packageName: string,
  currentVersion: string,
  registryType: 'npm' | 'pypi',
  signal?: AbortSignal,
): Promise<{ latestVersion: string | undefined; isOutdated: boolean }> {
  let latestVersion: string | undefined;

  if (registryType === 'npm') {
    latestVersion = await getNpmLatestVersion(packageName, signal);
  } else {
    latestVersion = await getPyPiLatestVersion(packageName, signal);
  }

  const outdated = latestVersion ? isOutdated(currentVersion, latestVersion) : false;

  return { latestVersion, isOutdated: outdated };
}

/**
 * Detect outdated dependencies in a project manifest.
 *
 * For Node.js projects (package.json), queries the npm registry.
 * For Python projects (requirements.txt, pyproject.toml), queries the PyPI metadata API.
 *
 * @param manifest - The parsed project manifest
 * @param options - Optional configuration
 * @param options.signal - AbortSignal for cancelling the request
 * @param options.skipNetwork - If true, skip network calls and return empty results
 * @returns Array of outdated dependency info
 */
export async function detectOutdated(
  manifest: ProjectManifest,
  options?: {
    signal?: AbortSignal;
    skipNetwork?: boolean;
  },
): Promise<
  Array<{
    name: string;
    currentVersion: string;
    latestVersion?: string;
    isOutdated: boolean;
  }>
> {
  if (options?.skipNetwork) {
    return [];
  }

  const registryType = manifest.type === 'node' ? 'npm' : 'pypi';
  const results: Array<{
    name: string;
    currentVersion: string;
    latestVersion?: string;
    isOutdated: boolean;
  }> = [];

  // Check all dependencies
  for (const [name, version] of manifest.dependencies) {
    const { latestVersion, isOutdated } = await checkPackageVersion(
      name,
      version,
      registryType,
      options?.signal,
    );

    results.push({
      name,
      currentVersion: version,
      latestVersion,
      isOutdated,
    });
  }

  // Check devDependencies for Node.js projects
  if (manifest.type === 'node' && manifest.devDependencies) {
    for (const [name, version] of manifest.devDependencies) {
      const { latestVersion, isOutdated } = await checkPackageVersion(
        name,
        version,
        registryType,
        options?.signal,
      );

      results.push({
        name,
        currentVersion: version,
        latestVersion,
        isOutdated,
      });
    }
  }

  return results;
}
