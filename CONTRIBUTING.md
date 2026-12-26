# Contributing

Bug reports, false alarms and missed problems are all useful. For larger changes, open an issue first so that nobody works in vain.

## Setup

You need Node.js 22.18 or later (24.11 or later for Node 24) and pnpm.

```sh
pnpm install
pnpm check        # lint, types, build and tests
pnpm test:watch   # rerun tests while you work
pnpm test:live    # checks the real OSV.dev service
pnpm test:browser # checks the viewer and the HTML report in Chromium, after pnpm build
```

The browser test needs Chromium once: `pnpm exec playwright-core install --only-shell chromium`.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the parts fit together.

## Add or change a rule

1. Find the right file in `packages/scanner/src`: `rules/` for code, `secrets/`, `supabase/` or `dependencies/`.
2. Write the texts for someone who has never heard of the problem: what is wrong, why it matters, how to fix it. Use the status `potential` for anything that files alone cannot prove.
3. Add tests for code that must be reported **and** for similar code that must not. False alarms make people ignore real findings.
4. A new rule in its own file also goes into `packages/scanner/src/all-rules.ts`.
5. Run `pnpm vitest run rules-doc -u` to update `docs/RULES.md`.

A code rule also has a `trigger`: a pattern that matches every file the rule could report. Files that match no trigger are not parsed.

## Rules for the scanner

- Never run anything from a scanned project, and never start another program. Lint and tests enforce this.
- Never put a secret, part of one or its hash in a finding, error or log.
- Never guess vulnerability data. If a check could not run, its status must say so.
- Only add a dependency when it clearly saves more work than it brings.

## Test data

Never commit anything that looks like a real credential. Use `tests/support/fake-secrets.ts`, which builds made-up ones at run time.

By contributing, you agree that your work is published under the [MIT license](LICENSE).
