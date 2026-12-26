# Security model

This describes how Patchly protects the people who run it. To report a problem, see [SECURITY.md](../SECURITY.md) in the project root.

## What we assume

The scanned project may be hostile: its file names, contents, settings and lockfiles are all untrusted. So is any report file opened in the dashboard. Your computer, Node.js, Patchly's own dependencies and the answers from OSV.dev are trusted, although those answers are still checked for the right format.

## Threats and controls

| Threat                                              | Control                                                                                                                                                                                                                    |
| --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The project runs code during a scan                 | No child processes, `eval`, or imports of project files. Lint rules block these. A test scans a booby-trapped project with Node's permission model on, which blocks processes, workers and file writes in dependencies too |
| Reading files outside the project                   | Symbolic links are not followed. The one exception is the `.gitignore` files of the git repository that contains the scanned folder                                                                                        |
| Exhausting memory or time                           | Limits on file size (1 MB, lockfiles 64 MB), pattern length and YAML expansion. Tests cover slow patterns and extreme nesting                                                                                              |
| A secret leaks through the output                   | Findings only contain names and positions. Known secrets are also removed from the finished report. Tests search the output for planted secrets and parts of them                                                          |
| Control characters in file names alter the terminal | They are shown as codes                                                                                                                                                                                                    |
| Script injection through a report                   | The HTML report escapes every value and has no scripts. The dashboard validates reports and renders text only. Both have a policy that blocks outside content                                                              |
| Writing the report damages another file             | The report replaces a symbolic link at its path instead of writing through it                                                                                                                                              |
| A project hides its own problems                    | Comments from other tools are ignored. Findings hidden by `patchly.json` are counted, and `--no-config` shows them                                                                                                         |

**When you scan a project you do not trust, use `--no-config --no-gitignore`.** Otherwise the project's own files decide what is left out.

Size limits do not make a scan of a hostile project fast. It can still take long enough that you want to stop it.

## Network use

A scan sends the **names and versions of npm packages** to `api.osv.dev`, run by Google, and downloads the matching advisories. Like any web request, this also reveals your IP address. Nothing else is sent: no source code, file paths, project name or secrets. A test compares the exact requests.

- `--offline` turns this off. The report then says that dependencies were not checked.
- Packages from workspaces, folders, git and other registries are not sent. Patchly recognises other registries by the addresses in the lockfile and by the project's `.npmrc`, `.yarnrc`, `.yarnrc.yml` and `pnpm-workspace.yaml`.
- **Known gap:** pnpm and Yarn lockfiles often do not record the registry. If a private registry is only configured outside the scanned folder, for example in your home folder or a parent folder, Patchly cannot see it, and the names of those packages are sent. Use `--exclude-package '@your-scope/*'` to prevent that.

## What a scan cannot tell you

- It reads files. It does not test a running application, so settings applied by a CDN, proxy or hosting dashboard are not visible.
- It does not check whether a detected secret is still valid, and it does not read git history.
- No findings means the listed checks found nothing. It does not mean the project is secure.
