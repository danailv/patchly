# Patchly

Start with `docs/PROGRESS.md` for the current state, then the matching phase in `docs/ROADMAP.md`. Design reasons are in `docs/ARCHITECTURE.md`.

- Run `pnpm check` before calling a phase finished, then update `docs/PROGRESS.md`.
- Scanner code must never execute anything from a scanned project or start a process.
- Never put a secret value, or a hash of one, in a finding, log or error.
- Never invent vulnerability data. If a check did not run, report it as skipped with the reason.
- Never push, publish or create a release without being asked.
