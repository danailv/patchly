# Patchly

Scans a local JavaScript or TypeScript web project for exposed secrets, vulnerable dependencies and unsafe configuration.

```sh
patchly scan
patchly scan --output report.html
patchly scan --help
```

The project is only read, and its code is never run. To check dependencies, the names and versions of public npm packages are sent to OSV.dev. Use `--offline` to prevent that.

An absence of findings does not mean that a project is secure.
