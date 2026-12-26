import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { scan } from "@patchly-cli/scanner";
import { createProject } from "./support/project.ts";

const DIRECTORIES = 100;
const FILES_PER_DIRECTORY = 100;

it("scans a project with 10,000 source files and misses nothing", async () => {
  const root = await createProject({});
  await Promise.all(
    Array.from({ length: DIRECTORIES }, async (_, d) => {
      const directory = join(root, `src/module${d}`);
      await mkdir(directory, { recursive: true });
      for (let f = 0; f < FILES_PER_DIRECTORY; f++) {
        const lines = Array.from(
          { length: 40 },
          (_, i) => `export const v${i} = compute(${i}, "item");`,
        );
        // One problem in each directory, at a known line.
        if (f === d) lines[20] = "export const run = (input) => eval(input);";
        await writeFile(join(directory, `file${f}.ts`), lines.join("\n"));
      }
    }),
  );
  const report = await scan(root, { toolVersion: "0.0.0", offline: true });
  expect(report.coverage.filesScanned).toBe(DIRECTORIES * FILES_PER_DIRECTORY);
  expect(report.findings).toHaveLength(DIRECTORIES);
  expect(report.findings.every((f) => f.location?.startLine === 21)).toBe(true);
}, 60_000);
