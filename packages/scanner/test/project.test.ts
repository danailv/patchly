import { expect, it } from "vitest";
import { createProject } from "../../../tests/support/project.ts";
import { detectProject } from "../src/project.ts";
import { walk } from "../src/walk.ts";

async function detect(files: Record<string, string>) {
  return detectProject((await walk(await createProject(files))).files);
}

it("identifies frameworks and package managers across a monorepo", async () => {
  const { project, manifests } = await detect({
    "package.json": JSON.stringify({ name: "shop", packageManager: "pnpm@12.0.0" }),
    "pnpm-lock.yaml": "",
    "apps/web/package.json": JSON.stringify({ dependencies: { next: "16", react: "19" } }),
    "apps/api/package.json": JSON.stringify({
      dependencies: { express: "5" },
      devDependencies: { typescript: "6" },
    }),
    "legacy/yarn.lock": "",
  });
  expect(project).toEqual({
    name: "shop",
    types: ["Next.js", "React", "Express", "Node.js", "TypeScript"],
    packageManagers: ["pnpm", "yarn"],
  });
  expect(manifests).toHaveLength(3);
});

it("claims nothing about a directory it does not recognise", async () => {
  expect((await detect({ "main.py": "" })).project).toEqual({
    name: null,
    types: [],
    packageManagers: [],
  });
});

it("reports a broken package.json without quoting it", async () => {
  const { manifests, diagnostics } = await detect({ "package.json": '{"token": hunter2}' });
  expect(manifests).toEqual([]);
  expect(diagnostics).toMatchObject([{ path: "package.json" }]);
  expect(JSON.stringify(diagnostics)).not.toContain("hunter2");
});

it("survives fields with the wrong type", async () => {
  const text = JSON.stringify({ name: 4, dependencies: ["x"], devDependencies: { vite: "8" } });
  const { project } = await detect({ "package.json": text });
  expect(project).toMatchObject({ name: null, types: ["Vite", "Node.js"] });
});
