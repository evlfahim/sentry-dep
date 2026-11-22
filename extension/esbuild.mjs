import esbuild from 'esbuild';
import { readFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const packageJson = JSON.parse(readFileSync('../package.json', 'utf8'));

const external = Object.keys(packageJson.dependencies || {});

mkdirSync('dist', { recursive: true });

await esbuild.build({
  entryPoints: ['src/extension.ts'],
  bundle: true,
  outfile: 'dist/extension.js',
  format: 'esm',
  platform: 'node',
  target: 'node20',
  external: ['vscode', ...external],
  banner: {
    js: '#!/usr/bin/env node',
  },
  sourcemap: true,
  logLevel: 'info',
});
