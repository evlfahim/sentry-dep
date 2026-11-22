# sentry-dep

> A local-first dependency health checker for Node and Python that combines CVE scanning, license analysis, and actionable upgrade plans using a customizable local risk database.

## Features

- **Outdated package detection** — Queries npm and PyPI registries to find outdated dependencies
- **CVE scanning** — Cross-references dependencies against the Open Source Vulnerability (OSV) database with local caching
- **License analysis** — Aggregates licenses across all dependencies and flags conflicts or unknown types
- **Risky version checking** — Uses a local risk database to identify known problematic versions
- **Upgrade planning** — Generates actionable upgrade suggestions with breaking-change warnings
- **Zero paid dependencies** — Fully offline-capable with a local database
- **Plugin-ready architecture** — Core logic exported as a library for VS Code integration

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
import { analyzeProject, detectAndParseManifest, loadRiskDatabase } from 'sentry-dep';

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

### CLI (`src/cli`)

The CLI provides three commands: `check`, `report`, and `db` management.

### VS Code Extension (`extension/`)

The VS Code extension imports the core library and exposes analysis through:

- **Commands** — `Sentry Dep: Analyze Dependencies`, `Sentry Dep: Analyze Workspace`, `Sentry Dep: Refresh Results`
- **Tree View** — Displays dependencies, risky versions, upgrade suggestions, CVEs, and license conflicts
- **Configuration** — Users can point to a custom risk database, set cache directory, and skip network calls

## Installation

### CLI

```bash
npm install -g sentry-dep
```

Or use it directly from the project:

```bash
npm install
npm run build
npx sentry-dep --help
```

### VS Code Extension

1. Open the `extension/` directory in VS Code
2. Install dependencies: `npm install`
3. Build: `npm run compile`
4. Press `F5` to launch the Extension Development Host
5. Or package for distribution: `npm run package`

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

## VS Code Setup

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

The tree view displays:

- **Dependencies** — Each dependency with its current version, latest version, and status icons (outdated, risky, CVE, healthy)
- **Risky Versions** — Packages with known problematic versions from the risk database
- **Upgrade Suggestions** — Recommended upgrades with breaking-change warnings
- **CVEs** — Known vulnerabilities from the OSV database
- **License Conflicts** — Conflicting or unknown licenses

## Risk Database Format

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

## Supported Projects

| Language | Manifest Files |
|----------|---------------|
| Node.js | `package.json` |
| Python | `requirements.txt`, `pyproject.toml` |

## OSV Cache

CVE scanning results are cached locally in `.sentry-dep-cache/osv-cache.json` to minimize network calls. The cache is automatically pruned based on age.

## Running Tests

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch
```

Tests create temporary files and databases in the OS temp folder and clean them up automatically.

## Building

```bash
# Build the core library and CLI
npm run build

# Build the VS Code extension
cd extension
npm run compile
```

## License

MIT
