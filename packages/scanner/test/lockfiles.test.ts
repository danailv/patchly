import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LockfileError, type LockedPackage } from "../src/dependencies/lockfile.ts";
import { parseNpmLockfile } from "../src/dependencies/npm-lockfile.ts";
import { parsePnpmLockfile } from "../src/dependencies/pnpm-lockfile.ts";
import { parseYarnLockfile } from "../src/dependencies/yarn-lockfile.ts";
import { detectProject } from "../src/project.ts";
import { walk } from "../src/walk.ts";

const fixtures = fileURLToPath(new URL("../../../tests/fixtures/lockfiles/", import.meta.url));
const PARSERS = { npm: parseNpmLockfile, pnpm: parsePnpmLockfile, yarn: parseYarnLockfile };

async function parseFixture(name: string, manager: keyof typeof PARSERS) {
  const directory = join(fixtures, name);
  const file = (await readdir(directory)).find((f) => /lock/.test(f) && f !== "packages") ?? "";
  const { manifests } = await detectProject((await walk(directory)).files);
  return PARSERS[manager](await readFile(join(directory, file), "utf8"), manifests);
}
const list = (packages: LockedPackage[]) =>
  [...new Set(packages.map((p) => `${p.name}@${p.version}${p.isDirect ? " direct" : ""}`))].sort();

describe("files written by real package managers", () => {
  it.each([
    ["npm1", "npm"],
    ["npm3", "npm"],
    ["pnpm6", "pnpm"],
    ["pnpm9", "pnpm"],
    ["yarn1", "yarn"],
    ["berry", "yarn"],
  ] as const)("%s", async (name, manager) => {
    const packages = list(await parseFixture(name, manager));
    expect(packages.filter((p) => p.endsWith("direct"))).toEqual([
      "@babel/helpers@7.20.0 direct",
      "express@4.16.0 direct",
      "lodash@4.17.15 direct",
      "lodash@4.17.20 direct",
      "minimist@1.2.5 direct",
    ]);
    // An alias is listed by its real name, and the workspace's own package is not listed.
    expect(packages.join()).not.toMatch(/old-lodash|\blib@|lock-sample/);
    expect(packages).toContain("qs@6.5.1");
    // Tools resolve a few open ranges differently, so the exact total can vary slightly.
    expect(packages.length).toBeGreaterThan(65);
  });
});

describe("npm", () => {
  it("tells apart versions of one package by where they are installed", () => {
    const lockfile = {
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { a: "1" } },
        "packages/web": { version: "0.0.0", dependencies: { b: "2" } },
        "node_modules/a": { version: "1.0.0" },
        "node_modules/a/node_modules/b": { version: "1.0.0" },
        "node_modules/b": { version: "3.0.0" },
        "packages/web/node_modules/b": { version: "2.0.0" },
      },
    };
    expect(list(parseNpmLockfile(JSON.stringify(lockfile), []))).toEqual([
      "a@1.0.0 direct",
      "b@1.0.0",
      "b@2.0.0 direct",
      "b@3.0.0",
    ]);
  });
});

describe("pnpm", () => {
  it("reads every document of a file and ignores peer suffixes", () => {
    const text = `---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm: { specifier: 12.0.0, version: 12.0.0 }
packages:
  pnpm@12.0.0: { resolution: { integrity: x } }
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@a/b': { specifier: ^1.0.0, version: 1.2.0(react@19.0.0(x@1.0.0)) }
packages:
  '@a/b@1.2.0': { resolution: { integrity: x } }
  c@https://codeload.github.com/o/c/tar.gz/abc: { resolution: { tarball: https://codeload.github.com/o/c/tar.gz/abc }, version: 1.0.0 }
`;
    const packages = parsePnpmLockfile(text, []);
    expect(list(packages)).toEqual(["@a/b@1.2.0 direct", "c@1.0.0", "pnpm@12.0.0 direct"]);
    expect(packages.find((p) => p.name === "c")?.url).toContain("codeload.github.com");
  });

  it("reads format 6 with a single project", () => {
    const text = `lockfileVersion: '6.0'
dependencies:
  a: { specifier: ^1.0.0, version: 1.0.0(b@2.0.0) }
packages:
  /a@1.0.0(b@2.0.0): { resolution: { integrity: x } }
  /b@2.0.0: { resolution: { integrity: x } }
`;
    expect(list(parsePnpmLockfile(text, []))).toEqual(["a@1.0.0 direct", "b@2.0.0"]);
  });
});

describe("yarn", () => {
  it("reads patched packages, custom archives and git sources", () => {
    const text = `__metadata:
  version: 8

"a@patch:a@npm%3A1.0.0#./fix.patch":
  version: 1.0.0
  resolution: "a@patch:a@npm%3A1.0.0#./fix.patch::version=1.0.0&hash=abc"

"b@npm:^2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0::__archiveUrl=https%3A%2F%2Fnpm.acme.dev%2Fb.tgz"

"c@github:o/c":
  version: 3.0.0
  resolution: "c@https://github.com/o/c.git#commit=abc"
`;
    expect(parseYarnLockfile(text, []).map((p) => [p.name, p.version, p.url])).toEqual([
      ["a", "1.0.0", null],
      ["b", "2.0.0", "https://npm.acme.dev/b.tgz"],
      ["c", expect.any(String), "local:"],
    ]);
  });
});

it.each([
  ["npm", "{ broken"],
  ["npm", "[]"],
  ["pnpm", "a: [1"],
  ["pnpm", "lockfileVersion: 5.4\npackages: {}\n"],
  ["pnpm", "just text"],
] as const)("rejects a %s file it does not understand: %j", (manager, text) => {
  expect(() => PARSERS[manager](text, [])).toThrow(LockfileError);
});

it("refuses a YAML file that expands without end", () => {
  const levels = Array.from(
    { length: 12 },
    (_, i) => `a${i + 1}: &a${i + 1} [${`*a${i},`.repeat(9)}]`,
  );
  const text = `lockfileVersion: '9.0'\na0: &a0 [x]\n${levels.join("\n")}\n`;
  expect(() => parsePnpmLockfile(text, [])).toThrow();
});
