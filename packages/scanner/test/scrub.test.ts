import { expect, it } from "vitest";
import { scrub } from "../src/scrub.ts";
import { scanFiles } from "./support.ts";

it("removes secrets from every free text, also inside file names", () => {
  const secret = "hunter2-hunter2";
  const content = { evidence: `x ${secret}`, location: { path: `backup/${secret}.txt` } };
  expect(JSON.stringify(scrub(content, new Set([secret])))).not.toContain(secret);
});

it.each(["completed", "critical", "dependencies"])(
  "keeps the report valid when a password is the word %s",
  async (word) => {
    const report = await scanFiles({ ".env": `ADMIN_PASSWORD=${word}\n`, "a.js": "eval(x)" });
    expect(report.coverage.checks[0]).toMatchObject({ id: "secrets", status: "completed" });
    expect(report.findings.length).toBeGreaterThan(0);
  },
);
