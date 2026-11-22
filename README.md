# sentry-dep

> A local-first dependency health checker for Node.js and Python that combines CVE scanning, license analysis, and actionable upgrade plans using a customizable local risk database.

[![Tests](https://img.shields.io/badge/tests-353%20passed-brightgreen)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Table of Contents

- [Features](#features)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [CLI Usage](#cli-usage)
- [Programmatic API](#programmatic-api)
- [VS Code Extension](#vs-code-extension)
- [Risk Database](#risk-database)
- [Supported Projects](#supported-projects)
- [OSV Cache](#osv-cache)
- [Running Tests](#running-tests)
- [Building](#building)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **Outdated package detection** — Queries npm and PyPI registries to find outdated dependencies
- **CVE scanning** — Cross-references dependencies against the Open Source Vulnerability (OSV) database with local caching
- **License analysis** — Aggregates licenses across all dependencies and flags conflicts or unknown types
- **Risky version checking** — Uses a local risk database to identify known problematic versions
- **Upgrade planning** — Generates actionable upgrade suggestions with breaking-change warnings
- **Zero paid dependencies** — Fully offline-capable with a local database
- **Plugin-ready architecture** — Core logic exported as a library for VS Code integration
- **Dual language support** — Works with both Node.js (`package.json`) and Python (`requirements.txt`, `pyproject.toml`)

---

## Quick Start

### Install globally

```bash
npm install -g sentry-dep
```

### Check a project

```bash
# Analyze the current directory
sentry-dep check

# Analyze a specific project
sentry-dep check /path/to/project

# Use a custom risk database
sentry-dep check /path/to/project --db /path/to/risk-db.json

# Skip network calls (use local cache only)
sentry-dep check --no-network

# Output as JSON
sentry-dep check --output json
```

### Install locally and build

```bash
git clone <repo-url>
cd sentry-dep
npm install
npm run build
npx sentry-dep check
```

---

## Architecture

```
sentry-dep/
├── src/
│   ├── core/              # Core analysis library (reusable)
│   │   ├── index.ts       # Main entry point: analyzeProject()
│   │   ├── parsers.ts     # Manifest parsers (package.json, requirements.txt, pyproject.toml)
│   │   ├── outdated.ts    # Outdated detection via npm/PyPI registries
│   │   ├── cveScan.ts     # CVE scanning via OSV API with local caching
│   │   ├── licenses.ts    # License aggregation and conflict detection
│   │   ├── riskDb.ts      # Local risk database schema and loader (JSON/YAML)
│   │   ├── riskyVersions.ts # Risky version cross-referencing
│   │   └── upgradePlan.ts # Upgrade plan generator with breaking-change detection
│   └── cli/
│       └── index.ts       # CLI entry point (Commander.js)
├── extension/             # VS Code extension
│   ├── src/extension.ts   # Extension activation, tree view, commands
│   ├── package.json       # Extension manifest
│   └── esbuild.mjs        # Build configuration
├── tests/
│   ├── core/              # Unit tests for each module
│   ├── cli/               # CLI integration tests
│   └── integration/       # End-to-end tests with mock projects
└── README.md
```

### Core Library (`src/core`)

The core library is a standalone, framework-agnostic module that exports all analysis logic. It can be imported by the CLI, the VS Code extension, or any other consumer.

**Main entry point:**

```typescript
import {
  analyzeProject,
  detectAndParseManifest,
  loadRiskDatabase,
} from 'sentry-dep';

const manifest = detectAndParseManifest('/path/to/project');
const riskDb = await loadRiskDatabase('./risk-db.json');
const result = await analyzeProject(manifest, riskDb, {
  cacheDir: '.sentry-dep-cache',
  skipNetwork: false,
});
```

**`analyzeProject()` orchestrates:**

1. **Outdated detection** — Queries npm/PyPI for latest versions
2. **Risky version checking** — Cross-references against the local risk database
3. **CVE scanning** — Queries the OSV API (with local cache)
4. **Upgrade planning** — Generates safe upgrade suggestions with breaking-change warnings
5. **License aggregation** — Collects and validates licenses (best-effort, network-dependent)

**Exported sub-modules:**

| Module | Key Exports |
|--------|-------------|
| `parsers` | `detectAndParseManifest`, `parsePackageJson`, `parseRequirementsTxt`, `parsePyprojectToml` |
| `outdated` | `detectOutdated`, `isOutdated`, `getNpmLatestVersion`, `getPyPiLatestVersion` |
| `riskDb` | `loadRiskDatabase`, `createRiskDatabase`, `addRiskEntry`, `removeRiskEntry`, `listRiskEntries` |
| `riskyVersions` | `checkRiskyVersions`, `getRiskyFindings`, `getFindingsBySeverity` |
| `upgradePlan` | `generateUpgradePlan`, `isBreakingChange`, `getSafeChanges` |
| `cveScan` | `scanDependencies`, `scanDependenciesDetailed`, `queryOSV`, `pruneOSVCache` |
| `licenses` | `aggregateLicenses`, `checkLicenseConflict`, `detectLicenseConflicts` |

---

## CLI Usage

### Check a project

```bash
# Analyze the current directory
sentry-dep check

# Analyze a specific project
sentry-dep check /path/to/project

# Use a custom risk database
sentry-dep check /path/to/project --db /path/to/risk-db.json

# Skip network calls (use local cache only)
sentry-dep check --no-network

# Output as JSON
sentry-dep check --output json

# Custom cache directory
sentry-dep check --cache-dir /path/to/cache
```

### Generate a report

```bash
# Generate a detailed JSON report
sentry-dep report /path/to/project

# Write report to a file
sentry-dep report /path/to/project -o report.json

# Skip network calls
sentry-dep report --no-network
```

### Manage the risk database

```bash
# Create a new risk database
sentry-dep db create my-risk-db.json

# Add a risky version
sentry-dep db add my-risk-db.json lodash 4.17.20 "Prototype pollution" --severity high

# List entries
sentry-dep db list my-risk-db.json

# List entries filtered by severity
sentry-dep db list my-risk-db.json --severity critical

# Show full database as JSON
sentry-dep db show my-risk-db.json

# Remove an entry
sentry-dep db remove my-risk-db.json lodash 4.17.20

# Remove all entries for a package
sentry-dep db remove my-risk-db.json lodash
```

### CLI Options Summary

| Option | Description |
|--------|-------------|
| `-d, --db <path>` | Path to the risk database file |
| `-o, --output <format>` | Output format: `text` (default) or `json` |
| `--no-network` | Skip network calls (use local cache only) |
| `--cache-dir <path>` | Directory for the OSV cache (default: `.sentry-dep-cache`) |

---

## Programmatic API

### Basic usage

```typescript
import { analyzeProject, detectAndParseManifest, loadRiskDatabase } from 'sentry-dep';

// Detect and parse the manifest
const manifest = detectAndParseManifest('/path/to/project');
if (!manifest) {
  throw new Error('No supported manifest found');
}

// Load the risk database
const riskDb = await loadRiskDatabase('./risk-db.json');

// Run the full analysis
const result = await analyzeProject(manifest, riskDb, {
  cacheDir: '.sentry-dep-cache',
  skipNetwork: false,
});

// Access results
console.log(`Total dependencies: ${result.summary.totalDependencies}`);
console.log(`Outdated: ${result.summary.outdatedCount}`);
console.log(`Risky: ${result.summary.riskyCount}`);
console.log(`CVEs: ${result.summary.cveCount}`);
console.log(`License conflicts: ${result.summary.licenseConflictCount}`);
```

### Offline mode

```typescript
// Skip all network calls — uses local cache only
const result = await analyzeProject(manifest, riskDb, {
  skipNetwork: true,
});
```

### Custom cache directory

```typescript
const result = await analyzeProject(manifest, riskDb, {
  cacheDir: '/tmp/sentry-dep-cache',
});
```

---

## VS Code Extension

The VS Code extension imports the core library and exposes analysis through commands and a tree view.

### Installation

1. Open the `extension/` directory in VS Code
2. Install dependencies: `npm install`
3. Build: `npm run compile`
4. Press `F5` to launch the Extension Development Host
5. Or package for distribution: `npm run package`

### Commands

| Command | Description |
|---------|-------------|
| `Sentry Dep: Analyze Dependencies` | Analyze the current workspace's dependencies |
| `Sentry Dep: Analyze Workspace Dependencies` | Same as above, explicitly targets the workspace |
| `Sentry Dep: Refresh Results` | Re-run analysis if no results are loaded |

### Tree View

The extension adds a **Sentry Dep** panel (shield icon in the activity bar) with a tree view displaying:

- **Dependencies** — Each dependency with its current version, latest version, and status icons (outdated, risky, CVE, healthy)
- **Risky Versions** — Packages with known problematic versions from the risk database
- **Upgrade Suggestions** — Recommended upgrades with breaking-change warnings
- **CVEs** — Known vulnerabilities from the OSV database
- **License Conflicts** — Conflicting or unknown licenses

### Configuration

The extension supports the following settings (accessible via VS Code settings UI or `settings.json`):

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `sentry-dep.riskDbPath` | string | `""` | Path to a custom risk database file (JSON or YAML). Leave empty to use the bundled default. |
| `sentry-dep.cacheDir` | string | `""` | Directory for the OSV cache file. Leave empty to use the project root. |
| `sentry-dep.skipNetwork` | boolean | `false` | Skip all network calls (outdated detection, CVE scanning, license aggregation). |

### Usage

1. Open a Node.js or Python project in VS Code
2. Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`)
3. Run `Sentry Dep: Analyze Dependencies`
4. View results in the **Sentry Dep** sidebar (shield icon in the activity bar)

---

## Risk Database

The risk database is a JSON file with the following structure:

```json
{
  "entries": [
    {
      "name": "lodash",
      "versions": ["4.17.20"],
      "reason": "Prototype pollution vulnerability",
      "severity": "high"
    },
    {
      "name": "express",
      "versions": ["4.17.0", "4.17.1"],
      "reason": "Open redirect vulnerability",
      "severity": "medium"
    }
  ],
  "lastUpdated": "2024-01-01T00:00:00.000Z"
}
```

**Severity levels:** `critical`, `high`, `medium`, `low`

### Creating a risk database

```bash
# Create a new database
sentry-dep db create my-risk-db.json

# Add entries
sentry-dep db add my-risk-db.json lodash 4.17.20 "Prototype pollution" --severity high
sentry-dep db add my-risk-db.json express 4.17.0 "Open redirect" --severity medium

# Verify
sentry-dep db list my-risk-db.json
```

---

## Supported Projects

| Language | Manifest Files |
|----------|---------------|
| Node.js | `package.json` |
| Python | `requirements.txt`, `pyproject.toml` |

---

## OSV Cache

CVE scanning results are cached locally in `.sentry-dep-cache/osv-cache.json` to minimize network calls. The cache is automatically pruned based on age.

### Cache configuration

```bash
# Use a custom cache directory
sentry-dep check --cache-dir /path/to/cache

# Skip network calls entirely (uses only the local cache)
sentry-dep check --no-network
```

---

## Running Tests

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch
```

Tests create temporary files and databases in the OS temp folder and clean them up automatically.

---

## Building

```bash
# Build the core library and CLI
npm run build

# Build the VS Code extension
cd extension
npm run compile
```

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes and add tests
4. Run the test suite: `npm test`
5. Ensure the build succeeds: `npm run build`
6. Submit a pull request

---

## License

MIT
