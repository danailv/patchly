import { readdir, readFile, symlink } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseReport } from "@patchly-cli/shared";
import { createProject } from "../../../tests/support/project.ts";
import manifest from "../package.json" with { type: "json" };
import { run } from "../src/cli.ts";
import { EXIT } from "../src/output.ts";

async function cli(...args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await run(args, {
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    color: false,
  });
  return { code, stdout, stderr };
}

const HIGH = "export const f = (x) => eval(x);\n";
const MEDIUM = "document.body.innerHTML = value;\n";

describe("cli", () => {
  it.each([["--help"], ["-h"], []])("shows help for %j", async (...args) => {
    const result = await cli(...args);
    expect(result).toMatchObject({ code: EXIT.ok, stderr: "" });
    expect(result.stdout).toContain("Usage: patchly");
    expect(result.stdout).toContain("never executed");
  });

  it("shows the package version", async () => {
    expect(await cli("--version")).toEqual({
      code: EXIT.ok,
      stdout: `${manifest.version}\n`,
      stderr: "",
    });
  });

  it.each([["--nope"], ["scan", "--nope"], ["scan", "--format", "xml"], ["unknown"]])(
    "rejects bad usage: %j",
    async (...args) => {
      const result = await cli(...args);
      expect(result).toMatchObject({ code: EXIT.error, stdout: "" });
      expect(result.stderr).toMatch(/^error: /);
    },
  );
});

describe("scan", () => {
  it("accepts the directory after a repeatable option", async () => {
    const root = await createProject({ "a.js": HIGH });
    const names = ["--exclude-package", "@acme/*", "--exclude-package", "internal"];
    expect((await cli("scan", "--offline", ...names, root)).code).toBe(EXIT.findings);
  });

  it("exits with 2 in strict mode when a check did not fully run", async () => {
    const files = { "a.js": "", "package.json": "{}" };
    expect((await cli("scan", await createProject(files))).code).toBe(EXIT.ok);
    expect((await cli("scan", await createProject(files), "--strict")).code).toBe(EXIT.error);
    // Checks that do not apply to the project are fine.
    expect((await cli("scan", await createProject({ "a.js": "" }), "--strict")).code).toBe(EXIT.ok);
  });

  it("explains a mistake in the settings file, and can disregard the file", async () => {
    const root = await createProject({ "patchly.json": '{ "ignore": [{ "rule": "x" }] }' });
    const result = await cli("scan", root);
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr).toContain('patchly.json has a mistake at "ignore.0.reason"');
    expect((await cli("scan", root, "--no-config")).code).toBe(EXIT.ok);
  });

  it("prints findings with their location and a fix", async () => {
    const { code, stdout } = await cli("scan", await createProject({ "src/a.js": HIGH }));
    expect(code).toBe(EXIT.findings);
    expect(stdout).toContain("src/a.js:1:25");
    expect(stdout).toContain("Fix: ");
    expect(stdout).toContain("1 finding: 1 high");
  });

  it("does not call a project secure when nothing is found", async () => {
    const { code, stdout } = await cli("scan", await createProject({ "a.js": "" }));
    expect(code).toBe(EXIT.ok);
    expect(stdout).toContain("does not mean the project is secure");
  });

  it("prints a valid JSON report and nothing else", async () => {
    const { stdout } = await cli("scan", await createProject({ "a.js": HIGH }), "-f", "json");
    expect(parseReport(JSON.parse(stdout))).toMatchObject({
      ok: true,
      report: { summary: { total: 1 } },
    });
  });

  it.each([
    [HIGH, [], EXIT.findings],
    [MEDIUM, [], EXIT.ok],
    [MEDIUM, ["--fail-on", "medium"], EXIT.findings],
    [HIGH, ["--fail-on", "critical"], EXIT.ok],
    [HIGH, ["--fail-on", "none"], EXIT.ok],
  ])("sets the exit code for %j with %j", async (code, flags, expected) => {
    expect((await cli("scan", await createProject({ "a.js": code }), ...flags)).code).toBe(
      expected,
    );
  });

  it("writes JSON to a .json file, replacing a link instead of writing through it", async () => {
    const outside = await createProject({ "important.txt": "keep me" });
    const root = await createProject({ "a.js": HIGH });
    const output = join(root, "report.json");
    if (process.platform !== "win32") await symlink(join(outside, "important.txt"), output);

    const result = await cli("scan", root, "-o", output);
    expect(result.stdout).toBe("");
    expect(parseReport(JSON.parse(await readFile(output, "utf8"))).ok).toBe(true);
    expect(await readFile(join(outside, "important.txt"), "utf8")).toBe("keep me");
    expect((await readdir(root)).sort()).toEqual(["a.js", "report.json"]);
  });

  it("explains a missing directory and an unwritable output", async () => {
    const root = await createProject({ "a.js": "" });
    const missing = await cli("scan", join(root, "nope"));
    expect(missing).toMatchObject({ code: EXIT.error, stdout: "" });
    expect(missing.stderr).toContain("not a directory");
    const unwritable = await cli("scan", root, "-o", join(root, "no/such/report.json"));
    expect(unwritable.code).toBe(EXIT.error);
    expect(unwritable.stderr).toContain("ENOENT");
  });

  it.skipIf(process.platform === "win32")(
    "shows control characters in file names as codes",
    async () => {
      const root = await createProject({ "\u001b[2J\u202ea.js": HIGH });
      const { stdout } = await cli("scan", root);
      expect(stdout).toContain("\\u001b[2J\\u202ea.js:1:25");
      expect(stdout).not.toContain("\u001b");
      expect(stdout).not.toContain("\u202e");
    },
  );
});
