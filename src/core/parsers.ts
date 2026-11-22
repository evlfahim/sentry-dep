/**
 * sentry-dep - Dependency manifest parsers
 *
 * Parses package.json (Node.js), requirements.txt, and pyproject.toml (Python)
 * into a unified ProjectManifest representation.
 */

import { readFileSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import toml from '@iarna/toml';
import type { ProjectManifest } from './index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Resolve a manifest file path relative to a project directory.
 */
function resolvePath(projectPath: string, filename: string): string {
  return join(projectPath, filename);
}

/**
 * Check whether a file exists synchronously.
 */
function fileExists(path: string): boolean {
  try {
    readFileSync(path);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// package.json parser
// ---------------------------------------------------------------------------

/**
 * Parse a Node.js package.json file.
 *
 * Extracts `dependencies` and `devDependencies` into a unified Map.
 */
export function parsePackageJson(projectPath: string): ProjectManifest {
  const filePath = resolvePath(projectPath, 'package.json');
  const raw = readFileSync(filePath, 'utf-8');
  const pkg = JSON.parse(raw) as {
    name?: string;
    version?: string;
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  const dependencies = new Map<string, string>();
  if (pkg.dependencies) {
    for (const [name, version] of Object.entries(pkg.dependencies)) {
      dependencies.set(name, version);
    }
  }

  const devDependencies = new Map<string, string>();
  if (pkg.devDependencies) {
    for (const [name, version] of Object.entries(pkg.devDependencies)) {
      devDependencies.set(name, version);
    }
  }

  return {
    type: 'node',
    dependencies,
    devDependencies,
    path: filePath,
  };
}

// ---------------------------------------------------------------------------
// requirements.txt parser
// ---------------------------------------------------------------------------

/**
 * Parse a Python requirements.txt file.
 *
 * Handles:
 *   - `package==1.0.0`  (exact version)
 *   - `package>=1.0.0`  (minimum version)
 *   - `package~=1.0.0`  (compatible release)
 *   - `package`         (no version pin)
 *   - Lines starting with `-` (flags like -r, -e, --index-url) are skipped
 *   - Lines starting with `#` (comments) are skipped
 *   - Blank lines are skipped
 *   - Inline comments (`# ...`) are stripped
 */
export function parseRequirementsTxt(projectPath: string): ProjectManifest {
  const filePath = resolvePath(projectPath, 'requirements.txt');
  const lines = readFileSync(filePath, 'utf-8').split(/\r?\n/);

  const dependencies = new Map<string, string>();

  for (const rawLine of lines) {
    const line = rawLine.trim();

    // Skip empty lines and comments
    if (!line || line.startsWith('#')) continue;

    // Skip flags like -r, -e, --index-url, -c, etc.
    if (line.startsWith('-')) continue;

    // Strip inline comments
    const withoutComment = line.split('#')[0].trim();
    if (!withoutComment) continue;

    // Parse version specifiers
    // Supported operators: ==, >=, <=, ~=, !=, >, <
    const match = withoutComment.match(/^([a-zA-Z0-9_][a-zA-Z0-9._-]*)([><=!~]+.+)?$/);
    if (!match) continue;

    const name = match[1];
    const versionSpec = match[2] ? match[2].trim() : '';

    // Extract the version number from the spec (e.g. ">=1.2.3" → "1.2.3")
    const versionMatch = versionSpec.match(/([0-9][0-9a-zA-Z.*-]*)/);
    const version = versionMatch ? versionMatch[1] : '';

    dependencies.set(name, version);
  }

  return {
    type: 'python',
    dependencies,
    path: filePath,
  };
}

// ---------------------------------------------------------------------------
// pyproject.toml parser
// ---------------------------------------------------------------------------

/**
 * Parse a Python pyproject.toml file.
 *
 * Handles two common formats:
 *
 * 1. **PEP 621** (standard):
 *    ```toml
 *    [project]
 *    dependencies = ["requests>=2.28.0", "flask"]
 *    ```
 *
 * 2. **Poetry** (tool.poetry):
 *    ```toml
 *    [tool.poetry.dependencies]
 *    python = "^3.9"
 *    requests = "^2.28"
 *    flask = {version = "^2.0", optional = true}
 *    ```
 *
 * Poetry dev dependencies are under `[tool.poetry.group.dev.dependencies]`.
 */
export function parsePyprojectToml(projectPath: string): ProjectManifest {
  const filePath = resolvePath(projectPath, 'pyproject.toml');
  const raw = readFileSync(filePath, 'utf-8');
  const parsed = toml.parse(raw) as Record<string, unknown>;

  const dependencies = new Map<string, string>();

  // --- PEP 621: [project] dependencies ---
  const projectSection = parsed['project'] as Record<string, unknown> | undefined;
  if (projectSection && Array.isArray(projectSection['dependencies'])) {
    for (const dep of projectSection['dependencies'] as string[]) {
      parsePep508Dependency(dep, dependencies);
    }
  }

  // --- PEP 621: [project.optional-dependencies] ---
  const optDeps = projectSection?.['optional-dependencies'] as
    | Record<string, string[]>
    | undefined;
  if (optDeps) {
    for (const _group of Object.keys(optDeps)) {
      const groupDeps = optDeps[_group] as string[];
      for (const dep of groupDeps) {
        parsePep508Dependency(dep, dependencies);
      }
    }
  }

  // --- Poetry: [tool.poetry.dependencies] ---
  const toolSection = parsed['tool'] as Record<string, unknown> | undefined;
  const poetrySection = toolSection?.['poetry'] as Record<string, unknown> | undefined;
  if (poetrySection) {
    const poetryDeps = poetrySection['dependencies'] as
      | Record<string, string | Record<string, unknown>>
      | undefined;
    if (poetryDeps) {
      for (const [name, value] of Object.entries(poetryDeps)) {
        // Skip the python constraint itself
        if (name.toLowerCase() === 'python') continue;

        if (typeof value === 'string') {
          const version = extractPoetryVersion(value);
          dependencies.set(name, version);
        } else if (typeof value === 'object' && value !== null) {
          const obj = value as Record<string, unknown>;
          if (typeof obj['version'] === 'string') {
            const version = extractPoetryVersion(obj['version'] as string);
            dependencies.set(name, version);
          }
        }
      }
    }

    // --- Poetry dev dependencies: [tool.poetry.group.dev.dependencies] ---
    const groups = poetrySection['group'] as
      | Record<string, Record<string, unknown>>
      | undefined;
    if (groups) {
      const devGroupObj = groups['dev'] as
        | Record<string, unknown>
        | undefined;
      if (devGroupObj) {
        // Poetry nests dev deps under a "dependencies" key inside the group
        const devDeps = devGroupObj['dependencies'] as
          | Record<string, string | Record<string, unknown>>
          | undefined;
        if (devDeps) {
          for (const [name, value] of Object.entries(devDeps)) {
            if (name.toLowerCase() === 'python') continue;

            if (typeof value === 'string') {
              const version = extractPoetryVersion(value);
              dependencies.set(name, version);
            } else if (typeof value === 'object' && value !== null) {
              const obj = value as Record<string, unknown>;
              if (typeof obj['version'] === 'string') {
                const version = extractPoetryVersion(obj['version'] as string);
                dependencies.set(name, version);
              }
            }
          }
        }
      }
    }
  }

  return {
    type: 'python',
    dependencies,
    path: filePath,
  };
}

/**
 * Parse a PEP 508 dependency string like "requests>=2.28.0,<3.0" or "flask".
 * Extracts the package name and the first version constraint.
 */
function parsePep508Dependency(raw: string, deps: Map<string, string>): void {
  // Strip extras like [security]
  let cleaned = raw.replace(/\[.*?\]/g, '');

  // Strip environment markers (everything after ;)
  cleaned = cleaned.split(';')[0].trim();

  // Split on version specifiers
  const match = cleaned.match(/^([a-zA-Z0-9_][a-zA-Z0-9._-]*)(?:[><=!~]+(.+))?$/);
  if (!match) return;

  const name = match[1];
  const versionSpec = match[2] ? match[2].trim() : '';

  // Extract the first version number
  const versionMatch = versionSpec.match(/([0-9][0-9a-zA-Z.*-]*)/);
  const version = versionMatch ? versionMatch[1] : '';

  deps.set(name, version);
}

/**
 * Extract a clean version string from a Poetry version constraint.
 *
 * Poetry uses caret (^) and tilde (~) ranges. We extract the base version.
 *   "^2.28"    → "2.28"
 *   "~1.2.3"   → "1.2.3"
 *   ">=1.0.0"  → "1.0.0"
 *   "1.0.0"    → "1.0.0"
 */
function extractPoetryVersion(raw: string): string {
  // Strip leading operators
  const cleaned = raw.replace(/^[~^><=!]+/, '').trim();
  // Extract the first version token
  const match = cleaned.match(/([0-9][0-9a-zA-Z.*-]*)/);
  return match ? match[1] : '';
}

// ---------------------------------------------------------------------------
// Auto-detection
// ---------------------------------------------------------------------------

/**
 * Detect and parse the manifest file in a project directory.
 *
 * Tries package.json first (Node.js), then requirements.txt, then pyproject.toml.
 * Returns null if no manifest is found.
 */
export function detectAndParseManifest(projectPath: string): ProjectManifest | null {
  if (fileExists(resolvePath(projectPath, 'package.json'))) {
    return parsePackageJson(projectPath);
  }
  if (fileExists(resolvePath(projectPath, 'requirements.txt'))) {
    return parseRequirementsTxt(projectPath);
  }
  if (fileExists(resolvePath(projectPath, 'pyproject.toml'))) {
    return parsePyprojectToml(projectPath);
  }
  return null;
}
