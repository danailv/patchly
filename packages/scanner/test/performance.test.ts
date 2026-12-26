import { expect, it } from "vitest";
import { scanFiles } from "./support.ts";

async function timeFor(calls: number): Promise<number> {
  const line = 'log(value, "eval innerHTML child_process query origin cors session cookie");\n';
  const start = performance.now();
  await scanFiles({ "a.js": line.repeat(calls) });
  return performance.now() - start;
}

// A rule that searches the whole file for every node makes this grow sixteenfold, not fourfold.
it("needs time in proportion to file size, not to its square", async () => {
  await timeFor(500);
  const small = await timeFor(2500);
  const large = await timeFor(10_000);
  expect(large / small).toBeLessThan(10);
});
