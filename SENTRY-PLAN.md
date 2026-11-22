# sentry-dep

> A local-first dependency health checker for Node and Python that combines CVE scanning, license analysis, and actionable upgrade plans using a customizable local risk database, with a plugin-ready architecture for VS Code.

Task: Dependency health checker for Node and Python projects: outdated packages, known risky versions from a local database, licence summary and an upgrade plan; later a VS Code plugin #plugin #vscode

## Why it is better than what exists
- chefHarun/opencheck
- AjayBThorat-20/devcompass
- agent20usd/deps-audit

## Features
- Node.js and Python project support
- Outdated package detection via registry
- Local risk database for custom risky versions and rules
- License summary with conflict detection
- Actionable upgrade plan with breaking change warnings
- CVE scanning via OSV with local caching
- Core logic separated for VS Code plugin integration
- Zero paid dependencies, fully offline-capable with local DB
- CLI and programmatic API

## Stack
TypeScript, Node.js, vitest, @iarna/toml, semver, commander, node-fetch

## Becoming a plugin
Core logic exported as a library in `src/core`; VS Code extension imports this library to run analysis without duplicating code.

## Steps
- [x] 1. Initialize TypeScript project with Vitest, configure tsconfig, and create a test suite structure.
- [x] 2. Implement parsers for `package.json` and `requirements.txt`/`pyproject.toml` with unit tests.
- [x] 3. Create the local risk database schema and loader supporting JSON/YAML with validation.
- [x] 4. Develop the outdated detection module using npm registry and PyPI metadata APIs.
- [x] 5. Build the license summary module to aggregate licenses and flag conflicts or unknown types.
- [ ] 6. Implement the risky version checker that cross-references dependencies against the local DB.
- [ ] 7. Write the upgrade plan generator that suggests safe versions and highlights breaking changes.
- [ ] 8. Integrate OSV API for CVE scanning with a local cache file to minimize network calls.
- [ ] 9. Assemble the CLI using Commander.js to expose commands for check, report, and db management.
- [ ] 10. Refactor all analysis logic into a pure `analyzeProject` function in `src/core/index.ts`.
- [ ] 11. Create a VS Code extension manifest and activation script that imports `src/core`.
- [ ] 12. Implement the VS Code command to trigger analysis and display results in a tree view.
- [ ] 13. Add configuration support to allow users to point the extension to their local risk DB.
- [ ] 14. Run full integration tests on a mock Node and Python project to verify end-to-end flow.
- [ ] 15. Document the architecture, CLI usage, and VS Code setup in the README.
