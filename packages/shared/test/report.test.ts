import { describe, expect, it } from "vitest";
import {
  compareSeverity,
  DISCLAIMER,
  isAtLeast,
  parseReport,
  SEVERITIES,
  summarize,
  type Finding,
  type Report,
} from "../src/index.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "a1",
    ruleId: "config/example",
    title: "Example",
    category: "configuration",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description: "What is wrong.",
    impact: "Why it matters.",
    remediation: "How to fix it.",
    location: { path: "src/app.ts", startLine: 3, startColumn: 1 },
    references: [],
    ...overrides,
  };
}

const dependency: NonNullable<Finding["dependency"]> = {
  name: "example",
  installedVersion: "1.0.0",
  packageManager: "npm",
  relationship: "direct",
  vulnerableRange: "<1.0.1",
  fixedVersion: null,
  advisoryId: "GHSA-example",
  aliases: [],
  source: { title: "OSV", url: "https://osv.dev/vulnerability/GHSA-example" },
};

function report(findings: Finding[] = [finding()]): Report {
  return {
    schemaVersion: 1,
    tool: { name: "Patchly", version: "0.1.0" },
    scan: { startedAt: "2026-01-01T00:00:00.000Z", durationMs: 5, offline: true },
    project: { name: null, types: [], packageManagers: [] },
    summary: summarize(findings),
    findings,
    coverage: {
      filesScanned: 1,
      filesSkipped: [],
      checks: [{ id: "deps", name: "Dependencies", status: "skipped", reason: "Offline mode" }],
    },
    suppressedCount: 0,
    diagnostics: [],
    disclaimer: DISCLAIMER,
  };
}

/** Round-trips through JSON, as real reports do. */
const parse = (value: unknown) => parseReport(JSON.parse(JSON.stringify(value)));

describe("severity", () => {
  it("sorts the most serious first", () => {
    expect([...SEVERITIES].reverse().sort(compareSeverity)).toEqual(SEVERITIES);
  });

  it("compares against a threshold inclusively", () => {
    expect(isAtLeast("critical", "high")).toBe(true);
    expect(isAtLeast("high", "high")).toBe(true);
    expect(isAtLeast("medium", "high")).toBe(false);
  });
});

describe("parseReport", () => {
  it("accepts a valid report", () => {
    const value = report([
      finding(),
      finding({ id: "a2", category: "dependencies", severity: "low", dependency }),
    ]);
    expect(parse(value)).toEqual({ ok: true, report: value });
  });

  it("does not depend on key order in the summary", () => {
    const value = report();
    const { byCategory, bySeverity, total } = value.summary;
    const reversed = Object.fromEntries(Object.entries(bySeverity).reverse());
    expect(parse({ ...value, summary: { byCategory, bySeverity: reversed, total } }).ok).toBe(true);
  });

  it.each([null, [], "text", 4, {}, { schemaVersion: "1" }])(
    "rejects a non-report: %j",
    (value) => {
      expect(parse(value)).toMatchObject({ ok: false, reason: "not-a-report" });
    },
  );

  it("explains an unsupported version", () => {
    expect(parse({ ...report(), schemaVersion: 2 })).toMatchObject({
      ok: false,
      reason: "unsupported-version",
      message: expect.stringContaining("version 2") as string,
    });
  });

  const invalid: [string, unknown][] = [
    ["a summary that disagrees with the findings", { ...report(), summary: summarize([]) }],
    ["duplicate finding ids", report([finding(), finding()])],
    ["an unknown severity", report([finding({ severity: "severe" as "high" })])],
    ["an unknown field", { ...report(), extra: true }],
    ["an absolute path", report([finding({ location: { path: "/home/user/app.ts" } })])],
    ["a path outside the project", report([finding({ location: { path: "src/../../x" } })])],
    ["a column without a line", report([finding({ location: { path: "a", startColumn: 1 } })])],
    ["line zero", report([finding({ location: { path: "a", startLine: 0 } })])],
    [
      "a range that ends before it starts",
      report([finding({ location: { path: "a", startLine: 5, endLine: 4 } })]),
    ],
    [
      "a non-https reference",
      report([finding({ references: [{ title: "x", url: "javascript:alert(1)" }] })]),
    ],
    ["a dependency finding without details", report([finding({ category: "dependencies" })])],
    ["dependency details in another category", report([finding({ dependency })])],
    [
      "a skipped check without a reason",
      {
        ...report(),
        coverage: {
          filesScanned: 0,
          filesSkipped: [],
          checks: [{ id: "deps", name: "Dependencies", status: "skipped" }],
        },
      },
    ],
  ];
  it.each(invalid)("rejects %s", (_name, value) => {
    expect(parse(value)).toMatchObject({ ok: false, reason: "invalid" });
  });
});
