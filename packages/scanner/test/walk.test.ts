import { chmod, mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createProject } from "../../../tests/support/project.ts";
import { SKIP_REASONS, walk, type WalkResult } from "../src/walk.ts";

const paths = (result: WalkResult) => result.files.map((f) => f.path);
const skipped = (result: WalkResult) =>
  Object.fromEntries(result.coverage().filesSkipped.map((s) => [s.reason, s.count]));
const readAll = (result: WalkResult) => Promise.all(result.files.map((f) => f.read()));

describe("walk", () => {
  it("lists files in a stable order and leaves out excluded directories at any depth", async () => {
    const root = await createProject({
      "src/b.ts": "",
      "src/a.ts": "",
      "node_modules/x/index.js": "",
      "packages/web/node_modules/y/index.js": "",
      "packages/web/dist/out.js": "",
      ".git/config": "",
      "distribution/keep.ts": "",
    });
    const result = await walk(root);
    expect(paths(result)).toEqual(["distribution/keep.ts", "src/a.ts", "src/b.ts"]);
    expect(skipped(result)).toEqual({ [SKIP_REASONS.excluded]: 4 });
  });

  it("applies nested .gitignore files as git does", async () => {
    const root = await createProject({
      ".gitignore": "*.log\n/private/\n!keep.log\n",
      "a.log": "",
      "keep.log": "",
      "private/x.ts": "",
      "src/private/x.ts": "",
      "src/.gitignore": "!a.log\ngenerated.ts\n",
      "src/a.log": "",
      "src/generated.ts": "",
      "generated.ts": "",
    });
    expect(paths(await walk(root))).toEqual([
      ".gitignore",
      "generated.ts",
      "keep.log",
      "src/.gitignore",
      "src/a.log",
      "src/private/x.ts",
    ]);
    expect(paths(await walk(root, { gitignore: false }))).toContain("private/x.ts");
  });

  it("applies .gitignore files above the root, up to the repository", async () => {
    const files = {
      "app/.env": "",
      "app/a.log": "",
      "app/keep.ts": "",
      ".gitignore": ".env\n*.log\n",
    };
    const repository = await createProject({ ...files, ".git/HEAD": "" });
    const inRepository = await walk(join(repository, "app"));
    expect(inRepository.files.map((f) => [f.path, f.gitignored])).toEqual([
      [".env", true],
      ["keep.ts", false],
    ]);
    // Without a repository, a .gitignore above the root has no meaning.
    expect(paths(await walk(join(await createProject(files), "app")))).toContain("a.log");
    // Scanning a folder that is itself ignored still looks inside it.
    const ignored = await createProject({ ".git/HEAD": "", ".gitignore": "app\n", "app/a.ts": "" });
    expect(paths(await walk(join(ignored, "app")))).toEqual(["a.ts"]);
  });

  it("still lists ignored env files and lockfiles, marked as ignored", async () => {
    const root = await createProject({
      ".gitignore": ".env*\nyarn.lock\n",
      ".env": "A=1",
      "yarn.lock": "",
      ".environment": "",
    });
    const files = (await walk(root)).files.map((f) => [f.path, f.gitignored]);
    expect(files).toEqual([
      [".env", true],
      [".gitignore", false],
      ["yarn.lock", true],
    ]);
  });

  it("ignores patterns that could make matching very slow, and says so", async () => {
    const name = `${"a".repeat(200)}.ts`;
    const root = await createProject({ ".gitignore": `${"*a".repeat(30)}b\n`, [name]: "" });
    const result = await walk(root);
    expect(paths(result)).toContain(name);
    expect(result.diagnostics).toMatchObject([{ path: ".gitignore" }]);
  });

  it.skipIf(process.platform === "win32")(
    "does not follow links out of the project or in loops",
    async () => {
      const outside = await createProject({ "secret.ts": "outside" });
      const root = await createProject({ "src/a.ts": "" });
      await symlink(outside, join(root, "linked-directory"));
      await symlink(join(outside, "secret.ts"), join(root, "linked.ts"));
      await symlink(root, join(root, "src/loop"));
      const result = await walk(root);
      expect(paths(result)).toEqual(["src/a.ts"]);
      expect(skipped(result)).toEqual({ [SKIP_REASONS.symlink]: 3 });
    },
  );

  it("skips binary and oversized content and counts only files it read", async () => {
    const root = await createProject({
      "a.ts": "ok",
      "data.txt": new Uint8Array([65, 0, 66]),
      "logo.png": "x",
      "big.ts": "x".repeat(1024 * 1024 + 1),
      "package-lock.json": " ".repeat(1024 * 1024 + 1),
    });
    const result = await walk(root);
    await readAll(result);
    await readAll(result);
    expect(result.coverage()).toEqual({
      filesScanned: 2,
      filesSkipped: [
        { reason: SKIP_REASONS.tooLarge, count: 1 },
        { reason: SKIP_REASONS.binary, count: 2 },
      ],
    });
  });

  it("decodes UTF-8 with a byte order mark and UTF-16, as Windows tools write", async () => {
    const root = await createProject({
      "a.txt": "\ufeffA=é",
      "b.txt": Buffer.from("\ufeffA=é", "utf16le"),
    });
    expect(await readAll(await walk(root))).toEqual(["A=é", "A=é"]);
  });

  // Root can read everything, and Windows has no such permission bits.
  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "reports unreadable files and directories instead of failing",
    async () => {
      const root = await createProject({ "a.ts": "a", "locked.ts": "x" });
      await mkdir(join(root, "locked"));
      await writeFile(join(root, "locked/b.ts"), "");
      await chmod(join(root, "locked.ts"), 0);
      await chmod(join(root, "locked"), 0);
      const result = await walk(root);
      await readAll(result);
      await chmod(join(root, "locked"), 0o700);
      expect(result.diagnostics.map((d) => d.path)).toEqual(["locked", "locked.ts"]);
      expect(result.coverage().filesScanned).toBe(1);
    },
  );

  it("rejects a target that is not a directory", async () => {
    const root = await createProject({ "a.ts": "" });
    await expect(walk(join(root, "a.ts"))).rejects.toThrow("not a directory");
    await expect(walk(join(root, "missing"))).rejects.toThrow();
  });
});
