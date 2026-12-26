import { describe, expect, it } from "vitest";
import { buildReport, type FindingDraft, type ReportInput } from "../src/index.ts";

function draft(overrides: Partial<FindingDraft> = {}): FindingDraft {
  return {
    ruleId: "config/example",
    title: "Example",
    category: "configuration",
    severity: "medium",
    confidence: "high",
    status: "confirmed",
    description: "What is wrong.",
    impact: "Why it matters.",
    remediation: "How to fix it.",
    location: { path: "a.ts", startLine: 1 },
    references: [],
    ...overrides,
  };
}

function build(findings: FindingDraft[], overrides: Partial<ReportInput> = {}) {
  return buildReport({
    toolVersion: "0.1.0",
    scan: { startedAt: "2026-01-01T00:00:00.000Z", durationMs: 1, offline: true },
    project: { name: null, types: [], packageManagers: [] },
    findings,
    coverage: { filesScanned: 1, filesSkipped: [], checks: [] },
    suppressedCount: 0,
    diagnostics: [],
    ...overrides,
  });
}

describe("buildReport", () => {
  it("sorts by severity, then location, and counts what it contains", () => {
    const report = build([
      draft({ severity: "low", location: { path: "a.ts", startLine: 1 } }),
      draft({ severity: "critical", location: { path: "b.ts", startLine: 9 } }),
      draft({ severity: "critical", location: { path: "b.ts", startLine: 2 } }),
    ]);
    expect(report.findings.map((f) => [f.severity, f.location?.startLine])).toEqual([
      ["critical", 2],
      ["critical", 9],
      ["low", 1],
    ]);
    expect(report.summary).toMatchObject({ total: 3, bySeverity: { critical: 2, low: 1 } });
  });

  it("keeps ids stable when lines move, and unique within a file", () => {
    const at = (...lines: number[]) =>
      build(
        lines.map((startLine) => draft({ location: { path: "a.ts", startLine } })),
      ).findings.map((f) => f.id);
    expect(at(1, 5)).toEqual(at(11, 15));
    expect(new Set(at(1, 5)).size).toBe(2);
  });

  it("does not derive ids from evidence", () => {
    const id = (evidence: string) => build([draft({ evidence })]).findings[0]?.id;
    expect(id("one")).toBe(id("two"));
  });

  it("refuses to build an invalid report", () => {
    expect(() => build([draft({ location: { path: "/etc/passwd" } })])).toThrow();
  });
});
