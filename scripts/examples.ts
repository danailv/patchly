/**
 * Writes docs/examples by scanning the sample project from the tests with the built CLI.
 * Needs `pnpm build` and access to OSV.dev. Results change as new advisories are published.
 */
import { spawnSync } from "node:child_process";
import { copyFile, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { vulnerable } from "../tests/support/sample-projects.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const project = await mkdtemp(join(tmpdir(), "patchly-example-"));
try {
  for (const [path, content] of Object.entries(vulnerable.files)) {
    await mkdir(dirname(join(project, path)), { recursive: true });
    await writeFile(join(project, path), content);
  }
  const lockfile = "tests/fixtures/lockfiles/npm3/package-lock.json";
  await copyFile(join(root, lockfile), join(project, "package-lock.json"));

  for (const file of ["report.json", "report.html", "terminal.txt"]) {
    const output = join(root, "docs/examples", file);
    const args = [join(root, "packages/cli/dist/main.js"), "scan", project, "--output", output];
    const { status, stderr } = spawnSync(process.execPath, args, { encoding: "utf8" });
    // The sample has serious findings, so 1 is the expected exit code.
    if (status !== 1) throw new Error(`Scan failed with exit code ${status ?? "none"}: ${stderr}`);
  }
} finally {
  await rm(project, { recursive: true });
}
