# Progress

Read this first when resuming work. Newest entries go at the top of the log.

## Status

All seven phases are done, and the final name is **Patchly**. The version is `1.0.0-rc.1`. Nothing is pushed or published.

## Before release

1. **CI:** push to GitHub and check that the workflow passes. It has never run, so **macOS and Windows are untested**.
2. **Settings on GitHub:** turn on private vulnerability reporting, which `SECURITY.md` refers to.
3. **npm:** publish as `patchly-cli`, because `patchly` belongs to an unrelated project that also installs a `patchly` command. First remove `"private": true` from `packages/cli/package.json` and add the `repository` field. Then update the install section of the README.

## Commands

`pnpm check` runs lint, types, build and tests. `pnpm test:live` uses the real OSV.dev service. `pnpm test:browser` checks the viewer and the HTML report in Chromium. `pnpm examples` rewrites `docs/examples`.

## Known weak spots

- Aliased or wrapped calls are missed, such as `const run = eval` or a custom database helper. There is no data-flow analysis.
- Shared options objects defined in another file are not followed.
- Yarn: a dependency counts as direct when any workspace's manifest asks for the same range.
- pnpm lockfile format 5 and older is reported as unsupported.

## Log

### Day 7: Release candidate

- **Done:** README, contribution and security guides, issue templates, example reports, self-scan in CI, weekly live check, license check (all permissive).
- **Verified:** the packed CLI installs and gives the same results in clean Node 22, 24 and 26 containers on Linux.
- **Renamed** from the working title DevGuard to Patchly.
- **Final review** of the scanner, CLI and report format, by the same author who wrote them. Every problem below was reproduced first and now has a test:
  - A password equal to a report keyword, such as `completed`, stopped the whole scan.
  - A project file named `constructor` crashed the dependency check.
  - Registries set in `pnpm-workspace.yaml` were not read, so private package names could be sent to OSV.dev.
  - When no lockfile could be read, the exit code was still 0. It is now 2.
  - `FOR ALL` policies with only one open condition were not reported, although they let anyone delete or insert rows.
- Tried on twelve public repositories. This led to: no guessed secrets in tests, lower ranks for examples and scripts, and no header findings for example apps.

### Day 6: Reports and hardening

- **Done:** HTML report, ignore settings, `--strict`, the `not-applicable` status, test with 10,000 files.
- **Fixed:** one rule searched the whole file for every function call. A scan of 10,000 files (76 MB) went from 17 to 2.2 seconds on the development machine.
- **Fixed:** the HTML report had no styles in browsers, because the formatter changed the text behind its security hash. A test now compares the two.

### Day 5: Dashboard

- **Done:** import, overview, filters, details, coverage, empty and error states. Checked in Chromium at 1366 and 375 pixels with real reports, including automated accessibility checks.
- `pnpm test:browser` repeats the main parts of this check since Day 7.

### Day 4: Dependencies

- **Done:** npm 1–3, pnpm 6 and 9, Yarn classic and Berry, OSV client, privacy safeguards. The same project locked by all six gives the same findings.
- pnpm 12 writes several YAML documents into one lockfile.

### Day 3: Security detection

- **Done:** secrets, env files, code, CORS, authentication, headers, Supabase. Rules are documented in `docs/RULES.md`, which is generated.
- Secretlint only accepts complete private keys with real line breaks, so there is an own rule for the rest.

### Day 2: Scanning engine

- **Done:** walker, project detection, rule engine, JSON and terminal output.
- JSON output came early because the dashboard depends on it.

### Day 1: Foundation

- **Done:** workspace, strict TypeScript, lint, tests, report format, CI workflow, planning documents.
- pnpm's request to install tsdown's agent skills is denied in `pnpm-workspace.yaml`. It is not needed.
