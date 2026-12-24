# Dependency audit notes

Last reviewed: 2026-12-24 (`npm audit` on the repository lockfile).

- Critical: 0. High: 0, in production and development dependencies.
- Installing `@promptsonar/cli` from npm: 0 known vulnerabilities.
- Moderate: 6 in production dependencies, all through `@actions/artifact`
  (`archiver`, `archiver-utils`, `glob`, `minimatch`, `zip-stream`), which only the
  GitHub Action uses to upload its report. The fix npm offers is a major
  downgrade of `@actions/artifact`. The patterns those packages receive are
  written by the Action, not taken from the scanned repository.

## Policy

- No release with a critical or high advisory.
- Remaining moderate advisories are listed here with the reason.
- Third-party GitHub Actions are pinned to commit SHAs; Dependabot proposes
  updates.
