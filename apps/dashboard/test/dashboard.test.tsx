// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it } from "vitest";
import { scan } from "@patchly-cli/scanner";
import { groupByPackage, summarize, type Finding, type Report } from "@patchly-cli/shared";
import { createProject } from "../../../tests/support/project.ts";
import { clean, vulnerable } from "../../../tests/support/sample-projects.ts";
import { App } from "../src/app.tsx";
import { filterFindings, NO_FILTERS, toItems } from "../src/items.ts";

afterEach(cleanup);

/** Real scanner output. The dashboard is never tested with hand-written reports alone. */
const scanSample = async (files: Readonly<Record<string, string>>) =>
  scan(await createProject(files), { toolVersion: "1.2.3", offline: true });

const toFile = (content: unknown, name = "report.json") =>
  new File([typeof content === "string" ? content : JSON.stringify(content)], name, {
    type: "application/json",
  });

async function openReport(content: unknown) {
  const user = userEvent.setup();
  const view = render(<App />);
  await user.upload(screen.getByLabelText("Report file"), toFile(content));
  return { user, ...view };
}

async function violations(container: Element) {
  // Color contrast needs real layout, which jsdom does not have. It is checked in a browser.
  const { violations } = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  return violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" ")}`);
}

const withFindings = (report: Report, findings: Finding[]): Report => ({
  ...report,
  findings,
  summary: summarize(findings),
});

const dependencyFinding = (id: string, name: string, severity: Finding["severity"]): Finding => ({
  id,
  ruleId: "deps/known-vulnerability",
  title: `${name} 1.0.0: Problem ${id}`,
  category: "dependencies",
  severity,
  confidence: "high",
  status: "confirmed",
  description: "d",
  impact: "i",
  remediation: "r",
  location: { path: "yarn.lock", startLine: 3 },
  references: [],
  dependency: {
    name,
    installedVersion: "1.0.0",
    packageManager: "yarn",
    relationship: "transitive",
    vulnerableRange: "<2.0.0",
    fixedVersion: "2.0.0",
    advisoryId: `GHSA-${id}`,
    aliases: [`CVE-${id}`],
    source: { title: "OSV", url: `https://osv.dev/vulnerability/GHSA-${id}` },
  },
});

describe("opening a report", () => {
  it("starts with instructions and no numbers", async () => {
    const { container } = render(<App />);
    expect(screen.getByRole("heading", { name: "Open a scan report" })).toBeTruthy();
    expect(container.textContent).toContain("patchly scan . --output report.json");
    expect(container.textContent).not.toMatch(/\d/);
    expect(await violations(container)).toEqual([]);
  });

  it("shows real scanner output with matching totals", async () => {
    const report = await scanSample(vulnerable.files);
    const { container } = await openReport(report);
    expect(await screen.findByRole("heading", { name: "vulnerable-shop" })).toBeTruthy();
    expect(screen.getByText(`Severity of ${report.summary.total} findings`)).toBeTruthy();
    const critical = screen.getByRole("button", { name: /^Critical\s*\d/ });
    expect(critical.textContent).toContain(String(report.summary.bySeverity.critical));
    expect(
      within(screen.getByRole("list", { name: "Findings" })).getAllByRole("listitem"),
    ).toHaveLength(report.findings.length);
    expect(container.textContent).toContain("Did not run. No lockfile found");
    expect(await violations(container)).toEqual([]);
  });

  it("does not call a project secure when there are no findings", async () => {
    const { container } = await openReport(await scanSample(clean.files));
    expect(await screen.findByText("No findings in the checks that ran")).toBeTruthy();
    expect(container.textContent).toContain("does not mean the project is secure");
    expect(await violations(container)).toEqual([]);
  });

  it.each([
    ["text that is not JSON", "hello", /not valid JSON/],
    ["other JSON", { name: "x" }, /not a scan report/],
    ["a newer format", { schemaVersion: 99 }, /version 99/],
    ["a damaged report", { schemaVersion: 1, findings: [] }, /damaged or incomplete/],
  ])("explains a problem with %s", async (_name, content, message) => {
    await openReport(content);
    expect((await screen.findByRole("alert")).textContent).toMatch(message);
  });

  it("keeps the open report when the next file is invalid", async () => {
    const { user } = await openReport(await scanSample(vulnerable.files));
    await screen.findByRole("heading", { name: "vulnerable-shop" });
    await user.upload(screen.getByLabelText("Report file"), toFile("oops"));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "previous report is still shown",
    );
    expect(screen.getByRole("heading", { name: "vulnerable-shop" })).toBeTruthy();
  });

  it("shows markup in a report as text", async () => {
    const report = await scanSample(vulnerable.files);
    const [first, ...rest] = report.findings;
    if (!first) throw new Error("no findings");
    const markup = '<img src=x onerror="window.hacked = true">';
    const changed = { ...first, title: markup, description: markup, evidence: markup };
    const { container } = await openReport({
      ...withFindings(report, [changed, ...rest]),
      project: { ...report.project, name: markup },
    });
    await screen.findByRole("heading", { level: 1, name: markup });
    expect(container.querySelector("img")).toBeNull();
    expect("hacked" in window).toBe(false);
  });
});

describe("working with findings", () => {
  it("filters by severity, category and text together, and clears them", async () => {
    const report = await scanSample(vulnerable.files);
    const { user } = await openReport(report);
    const rows = () =>
      within(screen.getByRole("list", { name: "Findings" })).getAllByRole("listitem").length;
    const count = (test: (f: Finding) => boolean) => report.findings.filter(test).length;

    await user.click(await screen.findByRole("button", { name: /^High\s*\d/ }));
    expect(rows()).toBe(count((f) => f.severity === "high"));
    await user.selectOptions(screen.getByLabelText("Category"), "supabase");
    expect(rows()).toBe(count((f) => f.severity === "high" && f.category === "supabase"));
    await user.type(screen.getByRole("searchbox"), "orders");
    expect(rows()).toBe(1);
    await user.type(screen.getByRole("searchbox"), "zzz");
    expect(screen.getByText("No findings match these filters")).toBeTruthy();
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0] as HTMLElement);
    expect(rows()).toBe(report.findings.length);
  });

  it("shows what, why and how to fix for the chosen finding", async () => {
    const report = await scanSample(vulnerable.files);
    const { user } = await openReport(report);
    const finding = report.findings.find((f) => f.ruleId === "code/sql-injection");
    if (!finding) throw new Error("missing finding");
    await user.click(await screen.findByRole("button", { name: new RegExp(finding.title) }));
    const detail = within(screen.getByRole("article"));
    for (const text of [finding.title, finding.description, finding.impact, finding.remediation]) {
      expect(detail.getByText(text)).toBeTruthy();
    }
    expect(detail.getByText(/^src\/server\.ts:5:/)).toBeTruthy();
    expect(detail.getByRole("link").getAttribute("href")).toMatch(/^https:/);
  });

  it("groups advisories by package", async () => {
    const report = await scanSample(clean.files);
    const { user, container } = await openReport(
      withFindings(report, [
        dependencyFinding("1", "qs", "high"),
        dependencyFinding("2", "qs", "low"),
      ]),
    );
    await user.click(await screen.findByRole("button", { name: /qs 1\.0\.0/ }));
    const detail = within(screen.getByRole("article"));
    expect(detail.getByText("2 known vulnerabilities")).toBeTruthy();
    expect(detail.getByRole("link", { name: /GHSA-1, CVE-1/ })).toBeTruthy();
    expect(await violations(container)).toEqual([]);
  });

  it("shows long lists in steps", async () => {
    const report = await scanSample(clean.files);
    const many = Array.from({ length: 250 }, (_, i) =>
      dependencyFinding(String(i), `p${i}`, "low"),
    );
    const { user } = await openReport(withFindings(report, many));
    const rows = () =>
      within(screen.getByRole("list", { name: "Findings" })).getAllByRole("listitem").length;
    const more = await screen.findByRole("button", { name: "Show more (150 left)" });
    expect(rows()).toBe(100);
    await user.click(more);
    expect(rows()).toBe(200);
  });
});

describe("items", () => {
  it("searches advisory ids and requires every word", () => {
    const findings = [dependencyFinding("1", "qs", "low"), dependencyFinding("2", "ms", "high")];
    const search = (text: string) =>
      filterFindings(findings, { ...NO_FILTERS, text }).map((f) => f.id);
    expect(search("cve-2")).toEqual(["2"]);
    expect(search("QS problem")).toEqual(["1"]);
    expect(search("qs cve-2")).toEqual([]);
    expect(toItems(findings).map((i) => i.severity)).toEqual(["high", "low"]);
    expect(groupByPackage(findings)).toHaveLength(2);
  });
});
