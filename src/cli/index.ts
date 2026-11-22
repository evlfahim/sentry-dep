#!/usr/bin/env node

/**
 * sentry-dep - CLI entry point
 *
 * Commands:
 *   check   — Analyze a project's dependencies for health issues
 *   report  — Generate a detailed text report
 *   db      — Manage the local risk database (create, add, remove, list)
 */

import { Command } from 'commander';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  detectAndParseManifest,
  loadRiskDatabase,
  createRiskDatabase,
  addRiskEntry,
  removeRiskEntry,
  listRiskEntries,
  analyzeProject,
  aggregateLicenses,
  type RiskDatabase,
  type RiskEntry,
  type AnalysisResult,
} from '../core/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// Default path to the bundled risk database (ships with the package)
const DEFAULT_RISK_DB = join(__dirname, 'risk-db.json');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Load the risk database from a file path or use the bundled default.
 */
function getRiskDb(dbPath?: string): RiskDatabase {
  const path = dbPath || DEFAULT_RISK_DB;
  if (existsSync(path)) {
    return loadRiskDatabase(path);
  }
  // Create a minimal default database if none exists
  return { entries: [], lastUpdated: new Date().toISOString() };
}

/**
 * Print a formatted analysis result to stdout.
 */
function printAnalysis(result: AnalysisResult): void {
  console.log('');
  console.log('╔══════════════════════════════════════════════════════════╗');
  console.log('║              sentry-dep — Dependency Health Check        ║');
  console.log('╚══════════════════════════════════════════════════════════╝');
  console.log('');

  // Summary
  const s = result.summary;
  console.log(`  Total dependencies : ${s.totalDependencies}`);
  console.log(`  Outdated           : ${s.outdatedCount}`);
  console.log(`  Risky versions     : ${s.riskyCount}`);
  console.log(`  Known CVEs         : ${s.cveCount}`);
  console.log(`  License conflicts  : ${s.licenseConflictCount}`);
  console.log('');

  // Outdated dependencies
  const outdatedDeps = result.dependencies.filter((d) => d.isOutdated);
  if (outdatedDeps.length > 0) {
    console.log('  ── Outdated Dependencies ──');
    for (const dep of outdatedDeps) {
      console.log(`    ${dep.name}: ${dep.version} → ${dep.latestVersion ?? 'unknown'}`);
    }
    console.log('');
  }

  // Risky versions
  if (result.riskyVersions.length > 0) {
    console.log('  ── Risky Versions ──');
    for (const entry of result.riskyVersions) {
      console.log(`    [${entry.severity.toUpperCase()}] ${entry.name} — ${entry.versions.join(', ')} (${entry.reason})`);
    }
    console.log('');
  }

  // CVEs
  if (result.cves.length > 0) {
    console.log('  ── Known CVEs ──');
    for (const cve of result.cves) {
      console.log(`    ${cve.id} [${cve.severity.toUpperCase()}] — ${cve.summary}`);
      if (cve.url) console.log(`      ${cve.url}`);
    }
    console.log('');
  }

  // Upgrade plan
  if (result.upgradePlan.length > 0) {
    console.log('  ── Upgrade Plan ──');
    for (const sug of result.upgradePlan) {
      const breaking = sug.isBreaking ? ' ⚠️ BREAKING' : '';
      console.log(`    ${sug.name}: ${sug.fromVersion} → ${sug.toVersion}${breaking}`);
      console.log(`      ${sug.reason}`);
    }
    console.log('');
  }

  // Licenses
  if (result.licenseSummary.licenses.size > 0) {
    console.log('  ── License Summary ──');
    for (const [license, count] of result.licenseSummary.licenses) {
      console.log(`    ${license}: ${count} package${count > 1 ? 's' : ''}`);
    }
    if (result.licenseSummary.unknownLicenses.length > 0) {
      console.log(`    Unknown licenses: ${result.licenseSummary.unknownLicenses.join(', ')}`);
    }
    if (result.licenseSummary.conflicts.length > 0) {
      console.log('    Conflicts:');
      for (const conflict of result.licenseSummary.conflicts) {
        console.log(`      ${conflict.license} — ${conflict.reason}`);
      }
    }
    console.log('');
  }

  // Overall health
  const issues = s.outdatedCount + s.riskyCount + s.cveCount + s.licenseConflictCount;
  if (issues === 0) {
    console.log('  ✅ Project looks healthy!');
  } else {
    console.log(`  ⚠️  ${issues} issue${issues > 1 ? 's' : ''} found. Review the details above.`);
  }
  console.log('');
}

/**
 * Print a detailed JSON report.
 */
function printJsonReport(result: AnalysisResult): void {
  // Convert Maps to plain objects for JSON serialization
  const serializable = {
    ...result,
    licenseSummary: {
      ...result.licenseSummary,
      licenses: Object.fromEntries(result.licenseSummary.licenses),
    },
  };
  console.log(JSON.stringify(serializable, null, 2));
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/**
 * `check` command — Run a full analysis on a project directory.
 */
function createCheckCommand(): Command {
  return new Command('check')
    .description('Analyze a project\'s dependencies for health issues')
    .argument('[projectPath]', 'Path to the project directory (default: current directory)', '.')
    .option('-d, --db <path>', 'Path to the risk database file')
    .option('-o, --output <format>', 'Output format: text (default), json', 'text')
    .option('--no-network', 'Skip network calls (use local cache only)')
    .option('--cache-dir <path>', 'Directory for the OSV cache (default: .sentry-dep-cache)')
    .action(async (projectPath: string, options: {
      db?: string;
      output?: string;
      noNetwork?: boolean;
      cacheDir?: string;
    }) => {
      // Detect and parse manifest
      const manifest = detectAndParseManifest(projectPath);
      if (!manifest) {
        console.error(`Error: No supported manifest found in "${projectPath}".`);
        console.error('  Supported: package.json (Node.js), requirements.txt or pyproject.toml (Python)');
        process.exitCode = 1;
        return;
      }

      console.error(`Detected ${manifest.type === 'node' ? 'Node.js' : 'Python'} project at ${projectPath}`);

      // Load risk database
      const riskDb = getRiskDb(options.db);

      // Run analysis
      const cacheDir = options.cacheDir || '.sentry-dep-cache';
      const result = await analyzeProject(manifest, riskDb, {
        cacheDir,
        skipNetwork: options.noNetwork,
      });

      // Aggregate licenses if network is available
      if (!options.noNetwork) {
        try {
          const licResult = await aggregateLicenses(manifest, { skipNetwork: false });
          // Convert to AnalysisResult.licenseSummary shape
          const licMap = new Map<string, number>();
          for (const [k, v] of licResult.licenses) {
            licMap.set(k, v);
          }
          result.licenseSummary = {
            licenses: licMap,
            conflicts: licResult.conflicts.map((c) => ({ license: `${c.licenseA} ↔ ${c.licenseB}`, reason: c.reason })),
            unknownLicenses: licResult.unknownLicenses,
          };
          result.summary.licenseConflictCount = licResult.conflicts.length;
        } catch {
          // License aggregation is best-effort; continue without it
        }
      }

      // Output
      if (options.output === 'json') {
        printJsonReport(result);
      } else {
        printAnalysis(result);
      }
    });
}

/**
 * `report` command — Generate a detailed report.
 */
function createReportCommand(): Command {
  return new Command('report')
    .description('Generate a detailed report of dependency health')
    .argument('[projectPath]', 'Path to the project directory (default: current directory)', '.')
    .option('-d, --db <path>', 'Path to the risk database file')
    .option('-o, --output <file>', 'Write report to a file instead of stdout')
    .option('--no-network', 'Skip network calls (use local cache only)')
    .option('--cache-dir <path>', 'Directory for the OSV cache (default: .sentry-dep-cache)')
    .action(async (projectPath: string, options: {
      db?: string;
      output?: string;
      noNetwork?: boolean;
      cacheDir?: string;
    }) => {
      const manifest = detectAndParseManifest(projectPath);
      if (!manifest) {
        console.error(`Error: No supported manifest found in "${projectPath}".`);
        process.exitCode = 1;
        return;
      }

      const riskDb = getRiskDb(options.db);
      const cacheDir = options.cacheDir || '.sentry-dep-cache';
      const result = await analyzeProject(manifest, riskDb, {
        cacheDir,
        skipNetwork: options.noNetwork,
      });

      // Aggregate licenses
      if (!options.noNetwork) {
        try {
          const licResult = await aggregateLicenses(manifest, { skipNetwork: false });
          const licMap = new Map<string, number>();
          for (const [k, v] of licResult.licenses) {
            licMap.set(k, v);
          }
          result.licenseSummary = {
            licenses: licMap,
            conflicts: licResult.conflicts.map((c) => ({ license: `${c.licenseA} ↔ ${c.licenseB}`, reason: c.reason })),
            unknownLicenses: licResult.unknownLicenses,
          };
          result.summary.licenseConflictCount = licResult.conflicts.length;
        } catch {
          // best-effort
        }
      }

      const report = JSON.stringify({
        ...result,
        licenseSummary: {
          ...result.licenseSummary,
          licenses: Object.fromEntries(result.licenseSummary.licenses),
        },
      }, null, 2);

      if (options.output) {
        writeFileSync(options.output, report, 'utf-8');
        console.error(`Report written to ${options.output}`);
      } else {
        console.log(report);
      }
    });
}

/**
 * `db` command — Manage the local risk database.
 */
function createDbCommand(): Command {
  const db = new Command('db')
    .description('Manage the local risk database');

  // db create
  const dbCreate = new Command('create')
    .description('Create a new risk database file')
    .argument('[filePath]', 'Path for the new database file (default: risk-db.json)', 'risk-db.json')
    .option('--name <name>', 'Database name')
    .option('--description <desc>', 'Database description')
    .action((filePath: string, options: { name?: string; description?: string }) => {
      if (existsSync(filePath)) {
        console.error(`Error: File already exists: ${filePath}`);
        process.exitCode = 1;
        return;
      }
      const db = createRiskDatabase(filePath, {
        name: options.name,
        description: options.description,
      });
      console.log(`Created risk database at ${filePath}`);
      console.log(`  Entries: ${db.entries.length}`);
      console.log(`  Last updated: ${db.lastUpdated}`);
    });

  // db add
  const dbAdd = new Command('add')
    .description('Add a risk entry to the database')
    .argument('<filePath>', 'Path to the risk database file')
    .argument('<package>', 'Package name')
    .argument('<version>', 'Risky version')
    .argument('<reason>', 'Reason this version is risky')
    .option('-s, --severity <level>', 'Severity level: critical, high, medium, low (default: medium)', 'medium')
    .action((filePath: string, packageName: string, version: string, reason: string, options: { severity: string }) => {
      if (!existsSync(filePath)) {
        console.error(`Error: Database file not found: ${filePath}`);
        console.error('  Create one with: sentry-dep db create <path>');
        process.exitCode = 1;
        return;
      }

      const validSeverities = ['critical', 'high', 'medium', 'low'];
      if (!validSeverities.includes(options.severity)) {
        console.error(`Error: Severity must be one of: ${validSeverities.join(', ')}`);
        process.exitCode = 1;
        return;
      }

      const entry: RiskEntry = {
        name: packageName,
        versions: [version],
        reason,
        severity: options.severity as RiskEntry['severity'],
      };

      try {
        addRiskEntry(filePath, entry);
        console.log(`Added risk entry for ${packageName}@${version} (${options.severity})`);
      } catch (err) {
        console.error(`Error adding entry: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
    });

  // db remove
  const dbRemove = new Command('remove')
    .description('Remove a risk entry from the database')
    .argument('<filePath>', 'Path to the risk database file')
    .argument('<package>', 'Package name')
    .argument('[version]', 'Specific version to remove (omit to remove all versions for the package)')
    .action((filePath: string, packageName: string, version?: string) => {
      if (!existsSync(filePath)) {
        console.error(`Error: Database file not found: ${filePath}`);
        process.exitCode = 1;
        return;
      }

      try {
        const removed = removeRiskEntry(filePath, packageName, version ? [version] : undefined);
        if (removed > 0) {
          console.log(`Removed ${removed} entry${removed > 1 ? 's' : ''} for ${packageName}`);
        } else {
          console.log(`No entries found for ${packageName}`);
        }
      } catch (err) {
        console.error(`Error removing entry: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
    });

  // db list
  const dbList = new Command('list')
    .description('List all risk entries in the database')
    .argument('[filePath]', 'Path to the risk database file (default: risk-db.json)', 'risk-db.json')
    .option('-s, --severity <level>', 'Filter by severity level')
    .action((filePath: string, options: { severity?: string }) => {
      if (!existsSync(filePath)) {
        console.error(`Error: Database file not found: ${filePath}`);
        process.exitCode = 1;
        return;
      }

      try {
        const db = listRiskEntries(filePath);
        let entries = db.entries;

        if (options.severity) {
          entries = entries.filter((e) => e.severity === options.severity);
        }

        if (entries.length === 0) {
          console.log('No entries found.');
          return;
        }

        console.log(`\n  Risk Database: ${basename(filePath)}`);
        console.log(`  Last updated: ${db.lastUpdated}`);
        console.log(`  Entries: ${entries.length}\n`);

        for (const entry of entries) {
          console.log(`  [${entry.severity.toUpperCase().padEnd(8)}] ${entry.name} — ${entry.versions.join(', ')}`);
          console.log(`    ${entry.reason}`);
        }
        console.log('');
      } catch (err) {
        console.error(`Error reading database: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
    });

  // db show
  const dbShow = new Command('show')
    .description('Show the full database as JSON')
    .argument('[filePath]', 'Path to the risk database file (default: risk-db.json)', 'risk-db.json')
    .action((filePath: string) => {
      if (!existsSync(filePath)) {
        console.error(`Error: Database file not found: ${filePath}`);
        process.exitCode = 1;
        return;
      }

      try {
        const db = listRiskEntries(filePath);
        console.log(JSON.stringify(db, null, 2));
      } catch (err) {
        console.error(`Error reading database: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
    });

  db.addCommand(dbCreate);
  db.addCommand(dbAdd);
  db.addCommand(dbRemove);
  db.addCommand(dbList);
  db.addCommand(dbShow);

  return db;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const program = new Command();

program
  .name('sentry-dep')
  .description('Dependency health checker — outdated packages, CVE scanning, license analysis, and upgrade plans')
  .version('1.0.0');

program.addCommand(createCheckCommand());
program.addCommand(createReportCommand());
program.addCommand(createDbCommand());

program.parse();
