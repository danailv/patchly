# Patchly

Patchly scans a JavaScript or TypeScript web project on your computer for security problems you would want to fix before deploying. Each finding says what is wrong, why it matters and how to fix it.

> **Release candidate.** This is version 1.0.0-rc.1, and it is not on npm yet. The npm package named `patchly` is an unrelated project, so do not use `npx patchly` or `npm install patchly` to get this one.

![The report viewer showing a scan of a deliberately vulnerable sample project](docs/images/dashboard.png)

## What it checks

| Check                  | Examples                                                                                                                                 |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Exposed secrets        | API keys, private keys, database passwords, `.env` files that git does not ignore, secrets behind public prefixes such as `NEXT_PUBLIC_` |
| Dependencies           | Known vulnerabilities and malicious packages in npm, pnpm and Yarn lockfiles, from [OSV.dev](https://osv.dev)                            |
| Code and configuration | SQL and command injection, unsafe HTML, open CORS, weak cookies and tokens, disabled TLS checks                                          |
| Security headers       | Missing headers in Next.js, Express, Fastify, Koa, NestJS and Hono apps                                                                  |
| Supabase               | Secret keys in code, tables without Row Level Security, policies that let anyone write                                                   |

All rules are described in [docs/RULES.md](docs/RULES.md). See also a sample report as [text](docs/examples/terminal.txt), [JSON](docs/examples/report.json) or [HTML](docs/examples/report.html).

## Install

You need Node.js 22.18 or later (24.11 or later for Node 24) and [pnpm](https://pnpm.io/installation). In a copy of this repository:

```sh
pnpm install
pnpm build
npm install --global ./packages/cli
```

## Use

```sh
patchly scan                              # scan the current folder
patchly scan ../shop                      # scan another folder
patchly scan --output report.html         # a report to read or share
patchly scan --output report.json         # a report for the viewer or other tools
patchly scan --offline                    # no network; dependencies are not checked
```

| Option                         | Effect                                                                                   |
| ------------------------------ | ---------------------------------------------------------------------------------------- |
| `--format <format>`            | `terminal`, `json` or `html`. By default it follows the `--output` file name             |
| `--output <file>`              | Write the report to a file                                                               |
| `--fail-on <severity>`         | Exit with 1 for findings at or above this severity. Default: `high`. `none` turns it off |
| `--strict`                     | Exit with 2 if any check did not fully run                                               |
| `--offline`                    | Never use the network                                                                    |
| `--exclude-package <name>`     | Never look up this package online. Can be repeated, and accepts `*`                      |
| `--include-private-registries` | Also look up packages that come from another registry, such as a company mirror          |
| `--no-gitignore`               | Also check files that `.gitignore` excludes                                              |
| `--no-config`                  | Disregard the project's ignore settings                                                  |

| Exit code | Meaning                                                                                                                              |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| 0         | The scan ran and found nothing at or above the `--fail-on` severity                                                                  |
| 1         | It found something at or above that severity                                                                                         |
| 2         | Wrong usage, or a check failed. An unreachable vulnerability database counts as a failure, so a broken check never looks like a pass |

### View a report

```sh
pnpm --filter @patchly-cli/dashboard build
pnpm --filter @patchly-cli/dashboard preview
```

Open the address it prints and choose your `report.json`. The file stays in your browser. The built page in `apps/dashboard/dist` also works on any static web host.

### Ignore a finding

Create `patchly.json` in the project root. Every entry needs a reason, and reports always show how many findings are hidden.

```json
{
  "ignore": [
    { "rule": "config/cors-any-origin", "paths": ["src/public-api/"], "reason": "Public API" },
    { "rule": "deps/*", "advisory": "CVE-2021-23337", "reason": "We never call template()" }
  ]
}
```

## Privacy and safety

- The scanned project is only read. Patchly does not run its code, install its packages or start other programs.
- Secrets are never shown, not even in part. Reports name the file, line and variable.
- The only network use is looking up vulnerabilities. It sends the names and versions of public npm packages to OSV.dev, which is run by Google. Source code, file names and secrets are not sent.

[docs/SECURITY.md](docs/SECURITY.md) has the details, including one known gap with private registries.

## Limitations

- **No findings does not mean secure.** Patchly finds common, recognisable mistakes. It does not replace a review or a penetration test.
- It reads files, not the running application. Headers or database rules set in a hosting dashboard are invisible to it, so such findings are marked "potential".
- It does not follow data between files, or decide whether a vulnerability can be reached in your application.
- It does not read git history. A secret you deleted earlier can still be there.
- It does not check whether a detected secret still works.
- Dependencies are only checked with a lockfile: npm, pnpm (format 6 or 9) or Yarn. Bun is not supported. Development dependencies are not marked separately.
- Lookups do not use proxy settings by default. On Node.js 24 or later, set `NODE_USE_ENV_PROXY=1`.

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) explains the setup and how to add a rule. To report a security problem in Patchly itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Vulnerability data comes from OSV.dev and keeps its own licenses.
