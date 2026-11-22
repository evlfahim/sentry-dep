import { mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';

const execFileP = promisify(execFile);

/**
 * Create a temporary directory for tests and ensure cleanup.
 */
async function createTempDir(prefix = 'sentry-dep-cli-test'): Promise<{ dir: string; cleanup: () => Promise<void> }> {
  const dir = await mkdtemp(join(tmpdir(), prefix + '-'));
  return {
    dir,
    cleanup: async () => {
      try {
        await rm(dir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors
      }
    },
  };
}

/**
 * Run the CLI with given arguments and return stdout/stderr.
 */
async function runCli(args: string[], cwd?: string): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  try {
    const result = await execFileP('node', ['dist/cli/index.js', ...args], {
      cwd: cwd || process.cwd(),
      timeout: 30000,
    });
    return { stdout: result.stdout, stderr: result.stderr, exitCode: 0 };
  } catch (err: any) {
    return {
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
      exitCode: err.code ?? 1,
    };
  }
}

describe('CLI: check command', { timeout: 30000 }, () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    const temp = await createTempDir('sentry-dep-cli-check');
    dir = temp.dir;
    cleanup = temp.cleanup;
  });

  afterEach(async () => {
    await cleanup();
  });

  it('detects a Node.js project with package.json', async () => {
    await writeFile(join(dir, 'package.json'), JSON.stringify({
      name: 'test',
      version: '1.0.0',
      dependencies: { express: '^4.18.0' },
      devDependencies: { jest: '^29.0.0' },
    }, null, 2));

    const { stdout, stderr, exitCode } = await runCli(['check', dir, '--no-network']);
    expect(exitCode).toBe(0);
    expect(stderr).toContain('Detected Node.js project');
    expect(stdout).toContain('express');
    expect(stdout).toContain('jest');
  });

  it('detects a Python project with requirements.txt', async () => {
    await writeFile(join(dir, 'requirements.txt'), 'requests>=2.28.0\nflask\n');

    const { stdout, stderr, exitCode } = await runCli(['check', dir, '--no-network']);
    expect(exitCode).toBe(0);
    expect(stderr).toContain('Detected Python project');
    expect(stdout).toContain('requests');
    // flask has no version pin, so it won't appear in outdated output, but it's still parsed
  });

  it('outputs JSON when -o json is specified', async () => {
    await writeFile(join(dir, 'package.json'), JSON.stringify({
      name: 'test',
      version: '1.0.0',
      dependencies: { express: '^4.18.0' },
    }, null, 2));

    const { stdout, exitCode } = await runCli(['check', dir, '--no-network', '-o', 'json']);
    expect(exitCode).toBe(0);
    const parsed = JSON.parse(stdout);
    expect(parsed.dependencies).toBeDefined();
    expect(parsed.summary).toBeDefined();
  });

  it('returns error for unsupported project', async () => {
    const { exitCode } = await runCli(['check', dir, '--no-network']);
    expect(exitCode).toBe(1);
  });

  it('respects custom risk database path', async () => {
    await writeFile(join(dir, 'package.json'), JSON.stringify({
      name: 'test',
      version: '1.0.0',
      dependencies: { express: '^4.18.0' },
    }, null, 2));

    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'express', versions: ['4.17.0'], reason: 'test', severity: 'high' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stderr } = await runCli(['check', dir, '--db', dbPath, '--no-network']);
    expect(stderr).toContain('Detected Node.js project');
  });
});

describe('CLI: report command', { timeout: 30000 }, () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    const temp = await createTempDir('sentry-dep-cli-report');
    dir = temp.dir;
    cleanup = temp.cleanup;
  });

  afterEach(async () => {
    await cleanup();
  });

  it('writes report to file', async () => {
    await writeFile(join(dir, 'package.json'), JSON.stringify({
      name: 'test',
      version: '1.0.0',
      dependencies: { express: '^4.18.0' },
    }, null, 2));

    const reportPath = join(dir, 'report.json');
    const { exitCode } = await runCli(['report', dir, '--no-network', '-o', reportPath]);
    expect(exitCode).toBe(0);
    expect(existsSync(reportPath)).toBe(true);
    const content = await readFile(reportPath, 'utf-8');
    const parsed = JSON.parse(content);
    expect(parsed.dependencies).toBeDefined();
  });

  it('outputs report to stdout when no -o flag', async () => {
    await writeFile(join(dir, 'package.json'), JSON.stringify({
      name: 'test',
      version: '1.0.0',
      dependencies: { express: '^4.18.0' },
    }, null, 2));

    const { stdout, exitCode } = await runCli(['report', dir, '--no-network']);
    expect(exitCode).toBe(0);
    const parsed = JSON.parse(stdout);
    expect(parsed.dependencies).toBeDefined();
  });
});

describe('CLI: db command', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    const temp = await createTempDir('sentry-dep-cli-db');
    dir = temp.dir;
    cleanup = temp.cleanup;
  });

  afterEach(async () => {
    await cleanup();
  });

  it('db create creates a new database file', async () => {
    const dbPath = join(dir, 'risk-db.json');
    const { stdout, exitCode } = await runCli(['db', 'create', dbPath]);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('Created risk database');
    expect(existsSync(dbPath)).toBe(true);
  });

  it('db create fails when file already exists', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({ entries: [], lastUpdated: new Date().toISOString() }, null, 2));

    const { exitCode } = await runCli(['db', 'create', dbPath]);
    expect(exitCode).toBe(1);
  });

  it('db add adds a risk entry', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({ entries: [], lastUpdated: new Date().toISOString() }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'add', dbPath, 'lodash', '4.17.20', 'Prototype pollution', '-s', 'high']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('Added risk entry');
  });

  it('db list shows entries', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'test', severity: 'high' },
        { name: 'express', versions: ['4.17.0'], reason: 'test', severity: 'medium' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'list', dbPath]);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('lodash');
    expect(stdout).toContain('express');
  });

  it('db list with severity filter', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'test', severity: 'high' },
        { name: 'express', versions: ['4.17.0'], reason: 'test', severity: 'medium' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'list', dbPath, '-s', 'high']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('lodash');
    expect(stdout).not.toContain('express');
  });

  it('db show outputs JSON', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'test', severity: 'high' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'show', dbPath]);
    expect(exitCode).toBe(0);
    const parsed = JSON.parse(stdout);
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.entries[0].name).toBe('lodash');
  });

  it('db remove removes an entry', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'lodash', versions: ['4.17.20'], reason: 'test', severity: 'high' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'remove', dbPath, 'lodash']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('Removed 1 entry');
  });

  it('db remove with specific version', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({
      entries: [
        { name: 'lodash', versions: ['4.17.20', '4.17.21'], reason: 'test', severity: 'high' },
      ],
      lastUpdated: new Date().toISOString(),
    }, null, 2));

    const { stdout, exitCode } = await runCli(['db', 'remove', dbPath, 'lodash', '4.17.20']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('Removed 1 entry');
  });

  it('db add with invalid severity fails', async () => {
    const dbPath = join(dir, 'risk-db.json');
    await writeFile(dbPath, JSON.stringify({ entries: [], lastUpdated: new Date().toISOString() }, null, 2));

    const { exitCode } = await runCli(['db', 'add', dbPath, 'lodash', '4.17.20', 'test', '-s', 'invalid']);
    expect(exitCode).toBe(1);
  });

  it('db commands fail when file not found', async () => {
    const { exitCode } = await runCli(['db', 'list', '/nonexistent/path/risk-db.json']);
    expect(exitCode).toBe(1);
  });
});

describe('CLI: help', () => {
  it('shows main help', async () => {
    const { stdout, exitCode } = await runCli(['--help']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('sentry-dep');
    expect(stdout).toContain('check');
    expect(stdout).toContain('report');
    expect(stdout).toContain('db');
  });

  it('shows check help', async () => {
    const { stdout, exitCode } = await runCli(['check', '--help']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('projectPath');
    expect(stdout).toContain('--db');
    expect(stdout).toContain('--output');
  });

  it('shows db help', async () => {
    const { stdout, exitCode } = await runCli(['db', '--help']);
    expect(exitCode).toBe(0);
    expect(stdout).toContain('create');
    expect(stdout).toContain('add');
    expect(stdout).toContain('remove');
    expect(stdout).toContain('list');
    expect(stdout).toContain('show');
  });
});
