# Test fixtures

- `lockfiles/`: one small project, locked by npm (format 1 and 3), pnpm (format 6 and 9), Yarn 1 and Yarn 4. The files were written by those tools, not by hand. They contain old, vulnerable versions on purpose. Do not install them.
- `osv/`: two records from [OSV.dev](https://osv.dev), shortened. They come from the [GitHub Advisory Database](https://github.com/github/advisory-database), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

There are no files with fake credentials here. Tests create those at run time (`tests/support/fake-secrets.ts`).
