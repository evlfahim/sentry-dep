import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  parsePackageJson,
  parseRequirementsTxt,
  parsePyprojectToml,
  detectAndParseManifest,
} from '../../src/core/parsers';
import { createTempDir } from '../helpers';
import { writeFileSync } from 'node:fs';

describe('parsePackageJson', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    ({ dir, cleanup } = await createTempDir('test-package-json'));
  });

  afterEach(async () => {
    await cleanup();
  });

  it('parses dependencies from package.json', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'my-app',
      version: '1.0.0',
      dependencies: {
        express: '^4.18.0',
        lodash: '~4.17.21',
      },
    }));

    const result = parsePackageJson(dir);

    expect(result.type).toBe('node');
    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('express')).toBe('^4.18.0');
    expect(result.dependencies.get('lodash')).toBe('~4.17.21');
  });

  it('parses devDependencies from package.json', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'my-app',
      version: '1.0.0',
      dependencies: {
        express: '^4.18.0',
      },
      devDependencies: {
        jest: '^29.0.0',
        typescript: '^5.0.0',
      },
    }));

    const result = parsePackageJson(dir);

    expect(result.dependencies.size).toBe(1);
    expect(result.dependencies.get('express')).toBe('^4.18.0');
    expect(result.devDependencies).toBeDefined();
    expect(result.devDependencies!.size).toBe(2);
    expect(result.devDependencies!.get('jest')).toBe('^29.0.0');
    expect(result.devDependencies!.get('typescript')).toBe('^5.0.0');
  });

  it('handles package.json with no dependencies', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'empty-app',
      version: '0.1.0',
    }));

    const result = parsePackageJson(dir);

    expect(result.type).toBe('node');
    expect(result.dependencies.size).toBe(0);
    expect(result.devDependencies).toBeDefined();
    expect(result.devDependencies!.size).toBe(0);
  });

  it('handles package.json with empty dependencies object', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'empty-app',
      version: '0.1.0',
      dependencies: {},
      devDependencies: {},
    }));

    const result = parsePackageJson(dir);

    expect(result.dependencies.size).toBe(0);
    expect(result.devDependencies!.size).toBe(0);
  });

  it('sets the path to the package.json file', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({ name: 'test' }));

    const result = parsePackageJson(dir);

    expect(result.path).toBe(`${dir}/package.json`);
  });

  it('handles complex version specifiers', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      dependencies: {
        'my-pkg': '*',
        'another-pkg': '>=1.0.0 <2.0.0',
        'scoped-pkg': '1.2.3-beta.1',
      },
    }));

    const result = parsePackageJson(dir);

    expect(result.dependencies.get('my-pkg')).toBe('*');
    expect(result.dependencies.get('another-pkg')).toBe('>=1.0.0 <2.0.0');
    expect(result.dependencies.get('scoped-pkg')).toBe('1.2.3-beta.1');
  });
});

describe('parseRequirementsTxt', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    ({ dir, cleanup } = await createTempDir('test-requirements'));
  });

  afterEach(async () => {
    await cleanup();
  });

  it('parses simple package with version', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0\nflask==2.3.0\n');

    const result = parseRequirementsTxt(dir);

    expect(result.type).toBe('python');
    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('flask')).toBe('2.3.0');
  });

  it('parses packages with various version specifiers', () => {
    writeFileSync(`${dir}/requirements.txt`, [
      'requests>=2.28.0',
      'flask~=2.3.0',
      'numpy<=1.24.0',
      'pandas>1.5.0',
      'scipy!=1.9.0',
    ].join('\n'));

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('flask')).toBe('2.3.0');
    expect(result.dependencies.get('numpy')).toBe('1.24.0');
    expect(result.dependencies.get('pandas')).toBe('1.5.0');
    expect(result.dependencies.get('scipy')).toBe('1.9.0');
  });

  it('parses packages without version pins', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests\nflask\nnumpy\n');

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.get('requests')).toBe('');
    expect(result.dependencies.get('flask')).toBe('');
    expect(result.dependencies.get('numpy')).toBe('');
  });

  it('skips comments and blank lines', () => {
    writeFileSync(`${dir}/requirements.txt`, [
      '# This is a comment',
      'requests==2.28.0',
      '',
      '# Another comment',
      'flask==2.3.0',
    ].join('\n'));

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('flask')).toBe('2.3.0');
  });

  it('skips flag lines like -r, -e, --index-url', () => {
    writeFileSync(`${dir}/requirements.txt`, [
      '-r base.txt',
      '-e git+https://github.com/user/repo.git',
      '--index-url https://pypi.org/simple',
      '-c constraints.txt',
      'requests==2.28.0',
    ].join('\n'));

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.size).toBe(1);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
  });

  it('strips inline comments', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0  # HTTP library\n');

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.get('requests')).toBe('2.28.0');
  });

  it('handles packages with underscores and hyphens', () => {
    writeFileSync(`${dir}/requirements.txt`, 'my-package==1.0.0\nmy_package==2.0.0\n');

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.get('my-package')).toBe('1.0.0');
    expect(result.dependencies.get('my_package')).toBe('2.0.0');
  });

  it('handles Windows line endings', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0\r\nflask==2.3.0\r\n');

    const result = parseRequirementsTxt(dir);

    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('flask')).toBe('2.3.0');
  });

  it('sets the path to the requirements.txt file', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0\n');

    const result = parseRequirementsTxt(dir);

    expect(result.path).toBe(`${dir}/requirements.txt`);
  });
});

describe('parsePyprojectToml', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    ({ dir, cleanup } = await createTempDir('test-pyproject'));
  });

  afterEach(async () => {
    await cleanup();
  });

  it('parses PEP 621 dependencies', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "my-app"',
      'version = "1.0.0"',
      'dependencies = [',
      '    "requests>=2.28.0",',
      '    "flask",',
      '    "numpy>=1.24,<2.0",',
      ']',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.type).toBe('python');
    expect(result.dependencies.size).toBe(3);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('flask')).toBe('');
    expect(result.dependencies.get('numpy')).toBe('1.24');
  });

  it('parses PEP 621 optional dependencies', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "my-app"',
      'dependencies = ["requests>=2.28.0"]',
      '[project.optional-dependencies]',
      'dev = ["pytest>=7.0", "black>=23.0"]',
      'docs = ["sphinx>=7.0"]',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(4);
    expect(result.dependencies.get('requests')).toBe('2.28.0');
    expect(result.dependencies.get('pytest')).toBe('7.0');
    expect(result.dependencies.get('black')).toBe('23.0');
    expect(result.dependencies.get('sphinx')).toBe('7.0');
  });

  it('parses Poetry dependencies', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[tool.poetry]',
      'name = "my-app"',
      'version = "1.0.0"',
      '[tool.poetry.dependencies]',
      'python = "^3.9"',
      'requests = "^2.28"',
      'flask = "^2.3"',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('requests')).toBe('2.28');
    expect(result.dependencies.get('flask')).toBe('2.3');
  });

  it('parses Poetry dependencies with table syntax', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[tool.poetry.dependencies]',
      'python = "^3.9"',
      'requests = {version = "^2.28", optional = true}',
      'flask = {version = "^2.3"}',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(2);
    expect(result.dependencies.get('requests')).toBe('2.28');
    expect(result.dependencies.get('flask')).toBe('2.3');
  });

  it('parses Poetry dev dependencies', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[tool.poetry.dependencies]',
      'python = "^3.9"',
      'requests = "^2.28"',
      '[tool.poetry.group.dev.dependencies]',
      'pytest = "^7.0"',
      'black = "^23.0"',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(3);
    expect(result.dependencies.get('requests')).toBe('2.28');
    expect(result.dependencies.get('pytest')).toBe('7.0');
    expect(result.dependencies.get('black')).toBe('23.0');
  });

  it('parses Poetry dev dependencies with table syntax', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[tool.poetry.dependencies]',
      'python = "^3.9"',
      '[tool.poetry.group.dev.dependencies]',
      'pytest = {version = "^7.0", python = "^3.8"}',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(1);
    expect(result.dependencies.get('pytest')).toBe('7.0');
  });

  it('sets the path to the pyproject.toml file', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "my-app"',
      'dependencies = ["requests>=2.28.0"]',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.path).toBe(`${dir}/pyproject.toml`);
  });

  it('handles pyproject.toml with no dependencies', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "empty-app"',
      'version = "0.1.0"',
    ].join('\n'));

    const result = parsePyprojectToml(dir);

    expect(result.dependencies.size).toBe(0);
  });
});

describe('detectAndParseManifest', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    ({ dir, cleanup } = await createTempDir('test-detect'));
  });

  afterEach(async () => {
    await cleanup();
  });

  it('detects and parses package.json (Node.js)', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'my-app',
      dependencies: { express: '^4.18.0' },
    }));

    const result = detectAndParseManifest(dir);

    expect(result).not.toBeNull();
    expect(result!.type).toBe('node');
    expect(result!.dependencies.get('express')).toBe('^4.18.0');
  });

  it('detects and parses requirements.txt (Python)', () => {
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0\n');

    const result = detectAndParseManifest(dir);

    expect(result).not.toBeNull();
    expect(result!.type).toBe('python');
    expect(result!.dependencies.get('requests')).toBe('2.28.0');
  });

  it('detects and parses pyproject.toml (Python)', () => {
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "my-app"',
      'dependencies = ["requests>=2.28.0"]',
    ].join('\n'));

    const result = detectAndParseManifest(dir);

    expect(result).not.toBeNull();
    expect(result!.type).toBe('python');
    expect(result!.dependencies.get('requests')).toBe('2.28.0');
  });

  it('returns null when no manifest is found', () => {
    const result = detectAndParseManifest(dir);

    expect(result).toBeNull();
  });

  it('prefers package.json over requirements.txt and pyproject.toml', () => {
    writeFileSync(`${dir}/package.json`, JSON.stringify({
      name: 'node-app',
      dependencies: { express: '^4.18.0' },
    }));
    writeFileSync(`${dir}/requirements.txt`, 'requests==2.28.0\n');
    writeFileSync(`${dir}/pyproject.toml`, [
      '[project]',
      'name = "python-app"',
      'dependencies = ["flask"]',
    ].join('\n'));

    const result = detectAndParseManifest(dir);

    expect(result).not.toBeNull();
    expect(result!.type).toBe('node');
    expect(result!.dependencies.get('express')).toBe('^4.18.0');
  });
});
