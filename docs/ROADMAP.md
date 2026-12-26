# Roadmap

Seven phases from an empty folder to a 1.0 release candidate. A "day" is a phase with exit checks, not a calendar day. For what is finished, see [PROGRESS.md](PROGRESS.md).

Every phase ends with lint, typecheck, tests and build passing, `docs/PROGRESS.md` updated, and a commit.

## Day 1: Foundation

- **Objective:** a tested, typed workspace with a stable report format.
- **Tasks:** install Node/pnpm; git init; workspace, strict TypeScript, ESLint, Prettier, Vitest; report schema; detector interface; CLI shell; CI workflow; MIT license.
- **Deliverables:** building monorepo, `patchly --help`, CI file, four docs.
- **Acceptance:** clean install, build, typecheck and tests all succeed; help and version display.
- **Tests:** schema accepts valid and rejects malformed reports; severity ordering; CLI help and exit codes.

## Day 2: Scanning engine

- **Objective:** safely walk a real project and report accurate locations.
- **Tasks:** walker (no symlink following, size and binary limits, default exclusions, `.gitignore` support); project and package-manager detection, including monorepos; rule engine; line/column mapping; first rules; JSON and terminal output.
- **Deliverables:** working `patchly scan [path]` with `--format` and `--output`.
- **Acceptance:** scans a real project; exclusions hold; locations are exact; nothing in the target is executed.
- **Tests:** symlink escape and loops, oversized and binary files, CRLF and Unicode positions, unreadable files. "Tripwire" fixtures contain scripts and configs that would write a marker file if run; a separate test forbids process spawning in scanner code.

## Day 3: Security detection

- **Objective:** useful findings with few false alarms.
- **Tasks:**
  - Secrets: Secretlint integration, generic secrets with entropy and placeholder filtering, central redaction.
  - Env files: flag those not covered by `.gitignore`; flag secrets behind public prefixes (`NEXT_PUBLIC_`, `VITE_`).
  - Config: CORS wildcard or reflected origin with credentials, missing headers, disabled TLS checks, weak cookie and JWT settings, dangerous code patterns.
  - Supabase: `service_role` or `sb_secret_` keys in code (anon and publishable keys are public by design, so not flagged); replay SQL migrations to find tables without RLS and overly permissive policies.
- **Deliverables:** detectors, `docs/RULES.md`, paired vulnerable and safe fixtures.
- **Acceptance:** every rule has positive and negative tests, an explanation and a fix; wording never claims runtime certainty.
- **Tests:** planted fake secrets must not appear in any output, including errors and debug logs.

## Day 4: Dependencies

- **Objective:** accurate vulnerability results or an honest "not checked".
- **Tasks:** parse npm (v1–v3), pnpm (v6, v9) and Yarn (classic, Berry) lockfiles; OSV client with paging, timeouts, retries and concurrency limits; direct vs transitive; remediation advice; `--offline`.
- **Privacy safeguards:** skip workspace, git, file and custom-registry packages; read scope registries from the project's `.npmrc` and `.yarnrc.yml`; `--exclude-package '@acme/*'`.
- **Deliverables:** dependency detector with package, version, range, severity, fix, source and advice.
- **Acceptance:** finds known advisories (e.g. `GHSA-35jh-r3h4-6jhm` in lodash 4.17.20); no lockfile means "not checked", never a guess; network failure is reported and does not crash the scan.
- **Tests:** each lockfile format, recorded OSV responses, timeout, 5xx and malformed responses, and an exact check of what is sent. The live API test runs separately from normal CI.

## Day 5: Dashboard

- **Objective:** a polished viewer for real reports.
- **Tasks:** file picker and drag-and-drop import; overview; severity, category, confidence and text filters; finding details; coverage panel; empty and error states; dark, responsive, keyboard-accessible UI.
- **Deliverables:** static build that runs without a backend.
- **Acceptance:** opens actual CLI output; filters work together; no sample numbers shown as real.
- **Tests:** component and filter tests, invalid/oversized/newer-version reports, script-injection strings, automated accessibility check, browser check at phone and desktop widths.

## Day 6: Reports and hardening

- **Objective:** reliable output and performance on large projects.
- **Tasks:** self-contained HTML report; `--fail-on`, `--strict`, ignore config; error handling; performance profiling; full security and privacy review.
- **Deliverables:** HTML export, integration tests, benchmark notes with measured numbers.
- **Acceptance:** terminal, JSON and HTML totals agree; redaction holds in each; hostile input does not crash or hang the scan.
- **Tests:** end-to-end CLI runs, generated 10,000+ file project, slow-regex inputs, malicious filenames.

## Day 7: Release candidate

- **Objective:** a stranger can install, use and contribute.
- **Tasks:** final code review; README, `CONTRIBUTING.md`, root `SECURITY.md`, issue templates; example reports from real fixture scans; dependency license check; **final name**; version `1.0.0-rc.1`.
- **Deliverables:** installable package tarball, complete docs, release checklist.
- **Acceptance:** the tarball installs and runs in clean Node 22, 24 and 26 containers; the dashboard imports its output; limitations are documented.
- **Tests:** full suite plus the clean-container smoke test.

Publishing to npm, pushing to GitHub and creating a release are manual steps for the maintainer.

## Biggest risks

| Risk                                                                        | Mitigation                                                                                                                                                        |
| --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Too many false alarms, so users stop trusting it                            | Paired safe fixtures, confidence levels, test runs on real open-source projects                                                                                   |
| Patchly leaks a secret it found                                             | Central redaction, planted-secret tests on every output                                                                                                           |
| A hostile project attacks the scanner                                       | No execution, no spawning, no symlinks, size and time limits, escaped output                                                                                      |
| Private package names reach OSV                                             | Safeguards above. **Remaining gap:** a private registry set only in the user's home config is invisible to us; documented, with `--exclude-package` as the remedy |
| Missing headers or RLS flagged when set elsewhere (CDN, Supabase dashboard) | Always "potential", with wording that says so                                                                                                                     |
| Lockfile format differences                                                 | Fixtures per version; unknown versions are reported as unsupported                                                                                                |
| Name conflict                                                               | Published as `patchly-cli`, see decision 13 in ARCHITECTURE.md                                                                                                    |

**Hardest work, in order:** false-positive tuning, RLS analysis across migrations, lockfile coverage with correct direct/transitive advice, CORS and auth detection across frameworks.

## MVP scope (1.0)

CLI scan; secrets; npm, pnpm and Yarn dependencies through OSV; env, CORS, header, auth and Supabase checks for Express and Next.js first; terminal, JSON and HTML output; dashboard with import; CI and docs.

## After 1.0

Git history scanning, live secret verification, automatic fixes, SARIF and a GitHub Action, a VS Code extension, Bun, a downloaded offline vulnerability database (currently about 226 MB), third-party rule plugins, cross-file data-flow analysis, scan history and trends, hosted service or accounts, other languages.
