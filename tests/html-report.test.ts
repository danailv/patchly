// @vitest-environment jsdom
/// <reference lib="dom" />
/// <reference lib="dom.iterable" />
import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { scan } from "@patchly-cli/scanner";
import { summarize, type Finding, type Report } from "@patchly-cli/shared";
import { createProject } from "./support/project.ts";
import { clean, vulnerable } from "./support/sample-projects.ts";
import { renderHtml } from "../packages/cli/src/html.ts";
import { renderTerminal } from "../packages/cli/src/terminal.ts";

const scanSample = async (files: Readonly<Record<string, string>>) =>
  scan(await createProject(files), { toolVersion: "1.2.3", offline: true });
const open = (report: Report) => new DOMParser().parseFromString(renderHtml(report), "text/html");

it("has the same totals as the JSON and terminal reports", async () => {
  const report = await scanSample(vulnerable.files);
  const page = open(report);
  const counts = [...page.querySelectorAll(".counts b")].map((b) => Number(b.textContent));
  expect(counts).toEqual([report.summary.total, ...Object.values(report.summary.bySeverity)]);
  // Every finding has its own place in the document.
  expect(page.querySelectorAll("article > ul > li")).toHaveLength(report.summary.total);
  const headings = [...page.querySelectorAll("section h2")].map((h) => h.textContent);
  expect(headings).toContain(`Supabase (${report.summary.byCategory.supabase})`);
  expect(renderTerminal(report, { color: false })).toContain(`${report.summary.total} findings:`);
});

it("does not call a project secure when nothing is found", async () => {
  const text = open(await scanSample(clean.files)).body.textContent;
  expect(text).toContain("The checks above reported no findings.");
  expect(text).toContain("does not mean the project is secure");
});

it("shows report text as text, whatever it contains", async () => {
  const markup = `"><script>alert(1)</script><img src=x onerror=alert(1)>'&amp;`;
  const base = await scanSample(clean.files);
  const plain: Finding = {
    id: "1",
    ruleId: markup,
    title: markup,
    category: "code",
    severity: "high",
    severityNote: markup,
    confidence: "high",
    status: "confirmed",
    description: markup,
    impact: markup,
    remediation: markup,
    location: { path: markup, startLine: 1 },
    evidence: markup,
    references: [{ title: markup, url: `https://example.com/${markup}` }],
  };
  const findings: Finding[] = [
    plain,
    {
      ...plain,
      id: "2",
      category: "dependencies",
      dependency: {
        name: markup,
        installedVersion: markup,
        packageManager: "npm",
        relationship: "direct",
        vulnerableRange: markup,
        fixedVersion: markup,
        advisoryId: markup,
        aliases: [markup],
        source: { title: markup, url: "javascript:alert(1)" },
      },
    },
  ];
  const page = open({
    ...base,
    findings,
    summary: summarize(findings),
    project: { ...base.project, name: markup, types: [markup] },
    diagnostics: [{ level: "warning", message: markup, path: markup }],
    coverage: {
      ...base.coverage,
      filesSkipped: [{ reason: markup, count: 1 }],
      checks: [{ id: "x", name: markup, status: "failed", reason: markup }],
    },
  });
  expect(page.querySelectorAll("script, img")).toHaveLength(0);
  expect([...page.querySelectorAll("*")].flatMap((e) => e.getAttributeNames())).not.toContain(
    "onerror",
  );
  expect([...page.querySelectorAll("a")].every((a) => a.protocol === "https:")).toBe(true);
  expect(page.querySelector("h1")?.textContent).toBe(markup);
});

it("needs nothing from outside the file", async () => {
  const page = open(await scanSample(vulnerable.files));
  expect(page.querySelectorAll("link, script, iframe, [src]")).toHaveLength(0);
  const policy = page.querySelector("meta[http-equiv]")?.getAttribute("content");
  // A browser ignores the styles when this hash differs from the text by a single character.
  const style = page.querySelector("style")?.textContent ?? "";
  const hash = createHash("sha256").update(style).digest("base64");
  expect(policy).toContain(`default-src 'none'; style-src 'sha256-${hash}';`);
});
