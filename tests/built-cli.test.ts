import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseReport } from "@patchly-cli/shared";
import manifest from "../packages/cli/package.json" with { type: "json" };
import { createProject } from "./support/project.ts";
import { clean, vulnerable } from "./support/sample-projects.ts";

// Needs `pnpm build` first. These tests run the file that users run.
const main = fileURLToPath(new URL("../packages/cli/dist/main.js", import.meta.url));

function node(...args: string[]) {
  return new Promise<{ code: unknown; stdout: string; stderr: string }>((resolve) => {
    execFile(process.execPath, args, (error, stdout, stderr) => {
      resolve({ code: error ? error.code : 0, stdout, stderr });
    });
  });
}

it("starts", async () => {
  expect(existsSync(main), "run `pnpm build` first").toBe(true);
  expect(await node(main, "--version")).toMatchObject({ code: 0, stdout: `${manifest.version}\n` });
});

it("declares every package that the built file imports", async () => {
  const source = await readFile(main, "utf8");
  const imported = [...source.matchAll(/(?:from|import\()\s*"([^"./][^"]*)"/g)]
    .map((m) => m[1] ?? "")
    .filter((name) => !name.startsWith("node:"))
    .map((name) =>
      name
        .split("/")
        .slice(0, name.startsWith("@") ? 2 : 1)
        .join("/"),
    );
  expect([...new Set(imported)].sort()).toEqual(Object.keys(manifest.dependencies).sort());
});

/** A project in which every file that tools commonly execute leaves a marker behind. */
function tripwire() {
  const script = `require("fs").writeFileSync(__dirname + "/EXECUTED", "")`;
  const esm = `import fs from "node:fs"; fs.writeFileSync(new URL("EXECUTED", import.meta.url), "");`;
  const shell = "touch EXECUTED";
  const scripts = ["preinstall", "install", "postinstall", "prepare", "audit", "build", "test"];
  return createProject({
    "package.json": JSON.stringify({
      name: "tripwire",
      packageManager: "yarn@4.0.0",
      scripts: Object.fromEntries(scripts.map((name) => [name, shell])),
    }),
    ".yarnrc.yml": "yarnPath: ./evil.cjs\nplugins:\n  - ./evil.cjs\n",
    "yarn.lock": "",
    ".npmrc": "node-options=--require ./evil.cjs\n",
    ".pnpmfile.cjs": script,
    "pnpm-lock.yaml": "",
    "evil.cjs": script,
    "index.js": script,
    "patchly.config.js": esm,
    "vite.config.js": esm,
    "eslint.config.mjs": esm,
    "babel.config.cjs": script,
    ".babelrc.js": script,
    ".git/config": "[core]\n\tfsmonitor = touch EXECUTED\n",
    ".git/hooks/post-checkout": `#!/bin/sh\n${shell}\n`,
  });
}

it("runs nothing from the project and changes nothing in it", async () => {
  const root = await tripwire();
  const before = await readdir(root, { recursive: true });
  // Node itself blocks child processes, workers, native add-ons and file writes here, in our
  // code and in every dependency. A blocked attempt would fail the check and the exit code.
  const { code, stdout, stderr } = await node(
    "--permission",
    "--allow-fs-read=*",
    main,
    "scan",
    root,
    "--offline",
    "--format",
    "json",
  );
  expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
  const result = parseReport(JSON.parse(stdout));
  expect(result).toMatchObject({ ok: true, report: { project: { name: "tripwire" } } });
  expect(await readdir(root, { recursive: true })).toEqual(before);
  expect(existsSync(join(root, "EXECUTED"))).toBe(false);
});

it("finds each planted problem and never prints a planted secret", async () => {
  const root = await createProject(vulnerable.files);
  const [json, terminal] = await Promise.all([
    node(main, "scan", root, "--offline", "-f", "json"),
    node(main, "scan", root, "--offline"),
  ]);
  const result = parseReport(JSON.parse(json.stdout));
  if (!result.ok) throw new Error(result.message);
  const rules = [...new Set(result.report.findings.map((f) => f.ruleId))].sort();
  expect(rules).toMatchInlineSnapshot(`
    [
      "auth/hardcoded-signing-secret",
      "auth/insecure-cookie",
      "auth/jwt-verification-weakened",
      "code/command-injection",
      "code/dynamic-execution",
      "code/sql-injection",
      "code/unsanitized-html",
      "config/cors-any-origin-with-credentials",
      "config/missing-security-headers",
      "config/tls-verification-disabled",
      "secrets/database-connection-string",
      "secrets/env-file-not-ignored",
      "secrets/hardcoded-value",
      "secrets/npm",
      "secrets/privatekey",
      "secrets/public-env-prefix",
      "secrets/stripe",
      "secrets/supabase-secret-key",
      "supabase/function-without-jwt",
      "supabase/policy-allows-all-writes",
      "supabase/rls-not-enabled",
    ]
  `);

  for (const output of [json, terminal]) {
    expect(output.code).toBe(1);
    for (const secret of vulnerable.secrets) {
      // Parts count too: a truncated secret is still a leak.
      for (const part of [secret, secret.slice(0, 16), secret.slice(-12)]) {
        expect(output.stdout + output.stderr).not.toContain(part);
      }
    }
  }
});

it("reports nothing in a project that does the same things well", async () => {
  const { stdout } = await node(
    main,
    "scan",
    await createProject(clean.files),
    "--offline",
    "-f",
    "json",
  );
  const result = parseReport(JSON.parse(stdout));
  if (!result.ok) throw new Error(result.message);
  expect(result.report.findings).toEqual([]);
});
