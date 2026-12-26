import { expect, it } from "vitest";
import { createProject } from "../../../tests/support/project.ts";
import { scan } from "../src/index.ts";

const project = {
  "src/a.js": "eval(x)",
  "legacy/b.js": "eval(x)",
  "legacy/c.js": "document.body.innerHTML = x",
};
async function remaining(ignore: object[], config = true) {
  const root = await createProject({ ...project, "patchly.json": JSON.stringify({ ignore }) });
  const report = await scan(root, { toolVersion: "0.0.0", offline: true, config });
  return {
    left: report.findings.map((f) => f.location?.path).sort(),
    hidden: report.suppressedCount,
  };
}
const reason = "Accepted by the team";
const ALL = ["legacy/b.js", "legacy/c.js", "src/a.js"];

it.each([
  ["one rule everywhere", { rule: "code/dynamic-execution" }, ["legacy/c.js"]],
  [
    "one rule in one folder",
    { rule: "code/dynamic-execution", paths: ["legacy/"] },
    ["legacy/c.js", "src/a.js"],
  ],
  ["a group of rules", { rule: "code/*" }, []],
  ["all rules in one folder", { rule: "*", paths: ["legacy/**"] }, ["src/a.js"]],
  ["a rule that does not match", { rule: "code/dynamic" }, ALL],
  ["an advisory only affects dependencies", { rule: "*", advisory: "CVE-1" }, ALL],
])("ignores %s and counts what is hidden", async (_name, rule, left) => {
  expect(await remaining([{ ...rule, reason }])).toEqual({
    left,
    hidden: ALL.length - left.length,
  });
});

it("can be switched off, to see what a project hides", async () => {
  expect(await remaining([{ rule: "*", reason }], false)).toEqual({ left: ALL, hidden: 0 });
});

it.each([
  ["no reason", '{ "ignore": [{ "rule": "*" }] }', /reason/],
  ["an unknown setting", '{ "ignores": [] }', /ignores/],
  ["broken JSON", '{ "ignore": hunter2 }', /not valid JSON/],
])("rejects a file with %s", async (_name, text, message) => {
  const scanning = scan(await createProject({ "patchly.json": text }), { toolVersion: "0.0.0" });
  await expect(scanning).rejects.toThrow(message);
  await expect(scanning).rejects.not.toThrow("hunter2");
});

it("refuses patterns that would take very long to match", async () => {
  await expect(
    remaining([{ rule: "*", paths: ["**/a/**/a/**/a/**/a/**/b"], reason }]),
  ).rejects.toThrow("too many wildcards");
});
