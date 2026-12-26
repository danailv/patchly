# Architecture

Patchly is a read-only static scanner. The CLI works alone; the dashboard only displays report files.

The displayed name, the command and the name of the settings file come from `packages/shared/src/product.ts`.

## Packages

| Path               | Contains                                                                                                | May depend on   |
| ------------------ | ------------------------------------------------------------------------------------------------------- | --------------- |
| `packages/shared`  | Report format, severity order, grouping by package, product name. No Node APIs, so it runs in a browser | Zod, semver     |
| `packages/scanner` | File walker, project detection, checks, ignore settings, report builder                                 | shared          |
| `packages/cli`     | Commands, terminal and HTML output, exit codes                                                          | shared, scanner |
| `apps/dashboard`   | Static React app that opens report files                                                                | shared          |

`shared` and `scanner` are private packages that export TypeScript source directly, so they have no build step. `tsdown` bundles them into the CLI, the only package meant for publishing.

## Scan flow

1. `walk.ts` lists the files. It leaves out dependencies, build output and files that git ignores.
2. `config.ts` reads the ignore settings and `project.ts` finds out what kind of project it is.
3. The checks run side by side. Each returns findings and its own status. A crash in one becomes the status `failed` and does not affect the others.
4. `scan.ts` applies the ignore settings, and `scrub.ts` removes any secret that a check saw from the whole result.
5. `build-report.ts` sorts, assigns ids, counts and validates. An invalid report is an error, never a file.

| Check                  | Location                    | Method                                                                                    |
| ---------------------- | --------------------------- | ----------------------------------------------------------------------------------------- |
| Secrets                | `secrets/`                  | Secretlint for known formats; own rules for Supabase keys, named values and env files     |
| Dependencies           | `dependencies/`             | Lockfile parsers and the OSV.dev API                                                      |
| Code and configuration | `rules/`                    | Babel syntax tree. Each rule's `trigger` decides whether a file needs parsing at all      |
| Security headers       | `rules/headers-detector.ts` | Text search per app                                                                       |
| Supabase               | `supabase/`                 | PostgreSQL's own parser. Migrations are replayed in order, and the final state is checked |

## The report

`packages/shared/src/report.ts` is the contract between the scanner and everything that reads a report.

- **Severity** is how serious the problem would be. **Confidence** is how sure the rule is. **Status** says whether the fact is visible in the files (`confirmed`) or depends on something that is not (`potential`).
- **Coverage** lists every check with its status. `not-applicable` means there was nothing to check, and `skipped` means there was something but the check did not run.
- **The summary must match the findings**, or the report is rejected.
- **Finding ids** use rule, path and occurrence number, so they survive line shifts.
- A breaking format change must increase `SCHEMA_VERSION`.

## Decisions

| #   | Decision                                                                              | Reason                                                                                                  |
| --- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1   | Never start another program, including package managers and git                       | A scanned project can make those run its code, through `.pnpmfile.cjs`, `yarnPath` or git's `fsmonitor` |
| 2   | Parse lockfiles and query OSV.dev directly                                            | Follows from 1. OSV is a public database that includes GitHub's npm advisories                          |
| 3   | Use Secretlint, but only its positions                                                | Its messages contain the secret. Its rule that lets a comment switch detection off is disabled          |
| 4   | Use real parsers for code, SQL and lockfiles                                          | Regular expressions misread nesting, comments and strings                                               |
| 5   | Never store a secret or its hash                                                      | A hash of a weak password can be guessed                                                                |
| 6   | Ignore settings are JSON, and each entry needs a reason                               | A JavaScript config would run code from the scanned project                                             |
| 7   | An unreachable vulnerability database makes the exit code 2                           | A security check in CI must not pass because it could not run                                           |
| 8   | TypeScript 6.0                                                                        | `typescript-eslint` 8.77 does not support 6.1 or later                                                  |
| 9   | Node `^22.18` or `>=24.11`                                                            | Needed by Secretlint and `@babel/parser`                                                                |
| 10  | Dashboard uses small components of its own instead of shadcn/ui, and no chart library | It needs a button, a panel and a tag. Native controls cover the rest                                    |
| 11  | Severity is shown as labelled rows, not one stacked bar                               | Red, orange and yellow next to each other are hard to tell apart for color-blind people                 |
| 12  | Fake credentials are built at run time                                                | Token-shaped text in the repository would set off secret scanners, including this one                   |
| 13  | The npm package is `patchly-cli`, and internal packages use `@patchly-cli/`           | The name `patchly` and the scope `@patchly` on npm belong to an unrelated project                       |
