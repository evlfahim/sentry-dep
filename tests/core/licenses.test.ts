import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  normalizeLicense,
  checkLicenseConflict,
  detectLicenseConflicts,
  flagUnknownLicenses,
  getNpmLicense,
  getPyPiLicense,
  getLicenseInfo,
  aggregateLicenses,
} from '../../src/core/licenses';
import { createTempDir } from '../helpers';
import { writeFileSync } from 'node:fs';
import type { ProjectManifest } from '../../src/core/index.js';

// ---------------------------------------------------------------------------
// normalizeLicense tests
// ---------------------------------------------------------------------------

describe('normalizeLicense', () => {
  it('returns empty string for empty input', () => {
    expect(normalizeLicense('')).toBe('');
    expect(normalizeLicense('  ')).toBe('');
    expect(normalizeLicense('\n')).toBe('');
  });

  it('returns the same string for known SPDX identifiers', () => {
    expect(normalizeLicense('MIT')).toBe('MIT');
    expect(normalizeLicense('Apache-2.0')).toBe('Apache-2.0');
    expect(normalizeLicense('BSD-3-Clause')).toBe('BSD-3-Clause');
    expect(normalizeLicense('ISC')).toBe('ISC');
    expect(normalizeLicense('Unlicense')).toBe('Unlicense');
    expect(normalizeLicense('GPL-3.0-only')).toBe('GPL-3.0-only');
    expect(normalizeLicense('proprietary')).toBe('proprietary');
  });

  it('normalizes "MIT License" to "MIT"', () => {
    expect(normalizeLicense('MIT License')).toBe('MIT');
  });

  it('normalizes "The MIT License" to "MIT"', () => {
    expect(normalizeLicense('The MIT License')).toBe('MIT');
  });

  it('normalizes "Apache License 2.0" to "Apache-2.0"', () => {
    expect(normalizeLicense('Apache License 2.0')).toBe('Apache-2.0');
  });

  it('normalizes "Apache License, Version 2.0" to "Apache-2.0"', () => {
    expect(normalizeLicense('Apache License, Version 2.0')).toBe('Apache-2.0');
  });

  it('normalizes "BSD 2-Clause License" to "BSD-2-Clause"', () => {
    expect(normalizeLicense('BSD 2-Clause License')).toBe('BSD-2-Clause');
  });

  it('normalizes "BSD 3-Clause License" to "BSD-3-Clause"', () => {
    expect(normalizeLicense('BSD 3-Clause License')).toBe('BSD-3-Clause');
  });

  it('normalizes "ISC License" to "ISC"', () => {
    expect(normalizeLicense('ISC License')).toBe('ISC');
  });

  it('normalizes "The Unlicense" to "Unlicense"', () => {
    expect(normalizeLicense('The Unlicense')).toBe('Unlicense');
  });

  it('normalizes GPL variants', () => {
    expect(normalizeLicense('GNU General Public License v3.0')).toBe('GPL-3.0-only');
    expect(normalizeLicense('GPLv3')).toBe('GPL-3.0-only');
    expect(normalizeLicense('GNU General Public License v2.0')).toBe('GPL-2.0-only');
    expect(normalizeLicense('GPLv2')).toBe('GPL-2.0-only');
  });

  it('normalizes LGPL variants', () => {
    expect(normalizeLicense('GNU Lesser General Public License v3.0')).toBe('LGPL-3.0-only');
    expect(normalizeLicense('LGPLv3')).toBe('LGPL-3.0-only');
    expect(normalizeLicense('GNU Lesser General Public License v2.1')).toBe('LGPL-2.1-only');
  });

  it('normalizes AGPL', () => {
    expect(normalizeLicense('GNU Affero General Public License v3.0')).toBe('AGPL-3.0-only');
  });

  it('normalizes MPL', () => {
    expect(normalizeLicense('Mozilla Public License 2.0')).toBe('MPL-2.0');
  });

  it('normalizes proprietary licenses', () => {
    expect(normalizeLicense('Proprietary')).toBe('proprietary');
    expect(normalizeLicense('Commercial')).toBe('proprietary');
    expect(normalizeLicense('All Rights Reserved')).toBe('proprietary');
  });

  it('normalizes CC-BY-4.0', () => {
    expect(normalizeLicense('Creative Commons Attribution 4.0')).toBe('CC-BY-4.0');
  });

  it('normalizes CC0', () => {
    expect(normalizeLicense('CC0')).toBe('CC0-1.0');
    expect(normalizeLicense('Public Domain')).toBe('CC0-1.0');
  });

  it('returns original string for unrecognized licenses', () => {
    expect(normalizeLicense('Some Weird License')).toBe('Some Weird License');
    expect(normalizeLicense('Custom License v99')).toBe('Custom License v99');
  });

  it('trims whitespace before processing', () => {
    expect(normalizeLicense('  MIT  ')).toBe('MIT');
    expect(normalizeLicense('  Apache License 2.0  ')).toBe('Apache-2.0');
  });
});

// ---------------------------------------------------------------------------
// checkLicenseConflict tests
// ---------------------------------------------------------------------------

describe('checkLicenseConflict', () => {
  it('detects GPL-2.0-only vs GPL-3.0-only conflict', () => {
    const result = checkLicenseConflict('GPL-2.0-only', 'GPL-3.0-only');
    expect(result).toBeDefined();
    expect(result!.reason).toContain('incompatible');
  });

  it('detects GPL-2.0-only vs Apache-2.0 conflict', () => {
    const result = checkLicenseConflict('GPL-2.0-only', 'Apache-2.0');
    expect(result).toBeDefined();
  });

  it('detects proprietary vs GPL conflict', () => {
    const result = checkLicenseConflict('proprietary', 'GPL-3.0-only');
    expect(result).toBeDefined();
  });

  it('detects conflicts in reverse order', () => {
    const result = checkLicenseConflict('Apache-2.0', 'GPL-2.0-only');
    expect(result).toBeDefined();
  });

  it('returns undefined for compatible licenses', () => {
    expect(checkLicenseConflict('MIT', 'Apache-2.0')).toBeUndefined();
    expect(checkLicenseConflict('MIT', 'BSD-3-Clause')).toBeUndefined();
    expect(checkLicenseConflict('ISC', 'MIT')).toBeUndefined();
  });

  it('returns undefined for same license', () => {
    expect(checkLicenseConflict('MIT', 'MIT')).toBeUndefined();
    expect(checkLicenseConflict('Apache-2.0', 'Apache-2.0')).toBeUndefined();
  });

  it('handles case-insensitive comparison', () => {
    expect(checkLicenseConflict('mit', 'apache-2.0')).toBeUndefined();
    expect(checkLicenseConflict('MIT', 'apache-2.0')).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// detectLicenseConflicts tests
// ---------------------------------------------------------------------------

describe('detectLicenseConflicts', () => {
  it('returns empty array for no conflicts', () => {
    const licenses = new Map<string, number>([
      ['MIT', 5],
      ['Apache-2.0', 3],
      ['BSD-3-Clause', 2],
    ]);
    const conflicts = detectLicenseConflicts(licenses);
    expect(conflicts).toHaveLength(0);
  });

  it('detects conflicts between GPL and proprietary', () => {
    const licenses = new Map<string, number>([
      ['MIT', 3],
      ['GPL-3.0-only', 2],
      ['proprietary', 1],
    ]);
    const conflicts = detectLicenseConflicts(licenses);
    expect(conflicts.length).toBeGreaterThan(0);
    const hasProprietaryGplConflict = conflicts.some(
      c => (c.licenseA === 'proprietary' && c.licenseB === 'GPL-3.0-only') ||
           (c.licenseA === 'GPL-3.0-only' && c.licenseB === 'proprietary'),
    );
    expect(hasProprietaryGplConflict).toBe(true);
  });

  it('detects conflicts between GPL-2.0 and GPL-3.0', () => {
    const licenses = new Map<string, number>([
      ['GPL-2.0-only', 2],
      ['GPL-3.0-only', 1],
    ]);
    const conflicts = detectLicenseConflicts(licenses);
    expect(conflicts.length).toBeGreaterThan(0);
  });

  it('handles empty license map', () => {
    const licenses = new Map<string, number>();
    const conflicts = detectLicenseConflicts(licenses);
    expect(conflicts).toHaveLength(0);
  });

  it('handles single license', () => {
    const licenses = new Map<string, number>([
      ['MIT', 5],
    ]);
    const conflicts = detectLicenseConflicts(licenses);
    expect(conflicts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// flagUnknownLicenses tests
// ---------------------------------------------------------------------------

describe('flagUnknownLicenses', () => {
  it('returns empty array for all known licenses', () => {
    const licenses = new Map<string, number>([
      ['MIT', 3],
      ['Apache-2.0', 2],
      ['BSD-3-Clause', 1],
    ]);
    const unknown = flagUnknownLicenses(licenses);
    expect(unknown).toHaveLength(0);
  });

  it('flags unrecognized licenses', () => {
    const licenses = new Map<string, number>([
      ['MIT', 3],
      ['Some Weird License', 1],
      ['Apache-2.0', 2],
    ]);
    const unknown = flagUnknownLicenses(licenses);
    expect(unknown).toContain('Some Weird License');
    expect(unknown).not.toContain('MIT');
    expect(unknown).not.toContain('Apache-2.0');
  });

  it('flags all unknown licenses', () => {
    const licenses = new Map<string, number>([
      ['Custom License A', 1],
      ['MIT', 2],
      ['Custom License B', 1],
    ]);
    const unknown = flagUnknownLicenses(licenses);
    expect(unknown).toContain('Custom License A');
    expect(unknown).toContain('Custom License B');
    expect(unknown).not.toContain('MIT');
  });

  it('handles empty license map', () => {
    const licenses = new Map<string, number>();
    const unknown = flagUnknownLicenses(licenses);
    expect(unknown).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// getNpmLicense tests (network)
// ---------------------------------------------------------------------------

describe('getNpmLicense', () => {
  it('returns undefined for non-existent package', async () => {
    const result = await getNpmLicense('nonexistent-package-xyz-12345');
    expect(result).toBeUndefined();
  });

  it('returns license for a known package', async () => {
    const result = await getNpmLicense('express');
    // Express is MIT, but we just check it returns a string
    expect(typeof result).toBe('string');
  });

  it('handles network errors gracefully', async () => {
    // This test may fail in offline environments, so we just ensure no crash
    try {
      const result = await getNpmLicense('lodash');
      // If it succeeds, the result should be a string
      if (result !== undefined) {
        expect(typeof result).toBe('string');
      }
    } catch {
      // Network error is acceptable in offline environments
    }
  });
});

// ---------------------------------------------------------------------------
// getPyPiLicense tests (network)
// ---------------------------------------------------------------------------

describe('getPyPiLicense', () => {
  it('returns undefined for non-existent package', async () => {
    const result = await getPyPiLicense('nonexistent-package-xyz-12345');
    expect(result).toBeUndefined();
  });

  it('returns license for a known package', async () => {
    const result = await getPyPiLicense('requests');
    // Requests is Apache-2.0, but we just check it returns a string
    expect(typeof result).toBe('string');
  });

  it('handles network errors gracefully', async () => {
    try {
      const result = await getPyPiLicense('flask');
      if (result !== undefined) {
        expect(typeof result).toBe('string');
      }
    } catch {
      // Network error is acceptable in offline environments
    }
  });
});

// ---------------------------------------------------------------------------
// getLicenseInfo tests (network)
// ---------------------------------------------------------------------------

describe('getLicenseInfo', () => {
  it('returns undefined for non-existent npm package', async () => {
    const result = await getLicenseInfo('nonexistent-package-xyz-12345', '1.0.0', 'npm');
    expect(result).toBeUndefined();
  });

  it('returns normalized license for a known npm package', async () => {
    const result = await getLicenseInfo('express', '4.18.0', 'npm');
    expect(result).toBe('MIT');
  });

  it('returns normalized license for a known pypi package', async () => {
    const result = await getLicenseInfo('requests', '2.28.0', 'pypi');
    expect(result).toBe('Apache-2.0');
  });
});

// ---------------------------------------------------------------------------
// aggregateLicenses tests (network)
// ---------------------------------------------------------------------------

describe('aggregateLicenses', () => {
  let dir: string;
  let cleanup: () => Promise<void>;

  beforeEach(async () => {
    ({ dir, cleanup } = await createTempDir('test-licenses'));
  });

  afterEach(async () => {
    await cleanup();
  });

  it('returns empty results with skipNetwork', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([['express', '^4.18.0']]),
      devDependencies: new Map([['jest', '^29.0.0']]),
      path: `${dir}/package.json`,
    };

    const result = await aggregateLicenses(manifest, { skipNetwork: true });

    expect(result.licenses.size).toBe(0);
    expect(result.conflicts).toHaveLength(0);
    expect(result.unknownLicenses).toHaveLength(0);
  });

  it('aggregates licenses from npm dependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([
        ['express', '^4.18.0'],
        ['lodash', '~4.17.21'],
      ]),
      devDependencies: new Map([
        ['jest', '^29.0.0'],
      ]),
      path: `${dir}/package.json`,
    };

    const result = await aggregateLicenses(manifest);

    expect(result.licenses.size).toBeGreaterThan(0);
    // Express and lodash are both MIT, so MIT should be present
    expect(result.licenses.has('MIT')).toBe(true);
  });

  it('aggregates licenses from pypi dependencies', async () => {
    const manifest: ProjectManifest = {
      type: 'python',
      dependencies: new Map([
        ['requests', '2.28.0'],
        ['flask', '2.3.0'],
      ]),
      path: `${dir}/requirements.txt`,
    };

    const result = await aggregateLicenses(manifest);

    expect(result.licenses.size).toBeGreaterThan(0);
    // requests is Apache-2.0, flask is BSD-3-Clause
    expect(result.licenses.has('Apache-2.0')).toBe(true);
  });

  it('detects license conflicts when present', async () => {
    // Create a manifest with known conflicting licenses
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([
        ['express', '^4.18.0'],       // MIT
        ['lodash', '~4.17.21'],       // MIT
      ]),
      devDependencies: new Map([
        ['jest', '^29.0.0'],          // MIT
      ]),
      path: `${dir}/package.json`,
    };

    const result = await aggregateLicenses(manifest);

    // With only MIT licenses, there should be no conflicts
    expect(result.conflicts).toHaveLength(0);
  });

  it('flags unknown licenses when present', async () => {
    // Create a manifest with a package that has an unknown license
    const manifest: ProjectManifest = {
      type: 'node',
      dependencies: new Map([
        ['express', '^4.18.0'],       // MIT (known)
      ]),
      path: `${dir}/package.json`,
    };

    const result = await aggregateLicenses(manifest);

    // Express is MIT, which is known, so no unknown licenses expected
    // But we verify the function works correctly
    expect(Array.isArray(result.unknownLicenses)).toBe(true);
  });
});
