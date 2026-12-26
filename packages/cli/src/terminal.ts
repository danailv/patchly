import { styleText } from "node:util";
import {
  groupByPackage,
  PRODUCT,
  SEVERITIES,
  type Finding,
  type Report,
  type Severity,
} from "@patchly-cli/shared";
import { groupFindings } from "./group-findings.ts";

type Style = Parameters<typeof styleText>[0];
type Paint = (style: Style, text: string) => string;

const SEVERITY_STYLE: Record<Severity, Style> = {
  critical: ["bold", "red"],
  high: "red",
  medium: "yellow",
  low: "cyan",
  info: "gray",
};

const CHECK_LABEL = {
  completed: "done",
  partial: "partial",
  "not-applicable": "not applicable",
  skipped: "SKIPPED",
  failed: "FAILED",
};

/** Locations listed per problem. The JSON report always has all of them. */
const MAX_LOCATIONS = 10;
const MAX_PACKAGES = 20;

/**
 * File names and report text can come from a hostile project. This shows control and
 * text-direction characters as codes, so they cannot rewrite what is on the screen.
 */
export function printable(text: string): string {
  return text.replace(
    // eslint-disable-next-line no-control-regex -- matching control characters is the point
    /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

function wrap(text: string, indent: string, width: number): string {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(" ")) {
    if (line && indent.length + line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  return [...lines, line].map((l) => indent + l).join("\n");
}

function formatLocation({ location }: Finding): string | null {
  if (!location) return null;
  const { path, startLine, startColumn } = location;
  return [printable(path), startLine, startColumn].filter((part) => part !== undefined).join(":");
}

export function renderTerminal(
  report: Report,
  options: { color: boolean; width?: number },
): string {
  const paint: Paint = (style, text) =>
    options.color ? styleText(style, text, { validateStream: false }) : text;
  const width = Math.min(Math.max(options.width ?? 80, 40), 100);
  const out: string[] = [];
  const paragraph = (text: string, indent = "  ") => out.push(wrap(printable(text), indent, width));

  const { project, summary, coverage } = report;
  out.push(
    paint("bold", `${PRODUCT.name} ${printable(report.tool.version)}`) +
      (project.name ? `  ${printable(project.name)}` : ""),
  );
  if (project.types.length > 0) out.push(paint("gray", printable(project.types.join(", "))));
  out.push("");

  for (const group of groupFindings(report.findings.filter((f) => !f.dependency))) {
    const [first] = group;
    if (!first) continue;
    const label = paint(SEVERITY_STYLE[first.severity], first.severity.toUpperCase());
    out.push(`${label}  ${paint("bold", printable(first.title))}`);
    out.push(
      paint(
        "gray",
        `  ${printable(first.ruleId)} | ${first.status}, ${first.confidence} confidence`,
      ),
    );
    for (const finding of group.slice(0, MAX_LOCATIONS)) {
      const location = formatLocation(finding);
      if (location) out.push(`  ${paint("cyan", location)}`);
      if (finding.evidence) out.push(paint("gray", `    ${printable(finding.evidence)}`));
    }
    if (group.length > MAX_LOCATIONS) {
      out.push(paint("gray", `  and ${group.length - MAX_LOCATIONS} more places`));
    }
    out.push("");
    paragraph(first.description);
    paragraph(first.impact);
    if (first.severityNote) paragraph(first.severityNote);
    paragraph(`Fix: ${first.remediation}`);
    out.push("");
  }

  const packages = groupByPackage(report.findings);
  const hasSeveralLockfiles = new Set(packages.map((item) => item.path)).size > 1;
  if (packages.length > 0) {
    out.push(paint("bold", "Vulnerable packages"));
    for (const item of packages.slice(0, MAX_PACKAGES)) {
      const count = item.findings.length;
      const severity = paint(SEVERITY_STYLE[item.severity], item.severity.toUpperCase());
      out.push(
        `  ${severity}  ${paint("bold", printable(`${item.name} ${item.version}`))}  ${count} ${count === 1 ? "advisory" : "advisories"}, ${item.relationship}${hasSeveralLockfiles ? `, ${printable(item.path ?? "")}` : ""}`,
      );
      const fixes = [
        item.updateTo !== null && `update to ${item.updateTo} or later`,
        item.unfixed > 0 && `${item.unfixed} without a known fix`,
      ].filter((fix) => fix !== false);
      paragraph(`Fix: ${fixes.join("; ")}`, "    ");
      const advisories = item.findings.slice(0, 3).flatMap((f) => f.dependency?.advisoryId ?? []);
      const more = count - advisories.length;
      const text = `    ${advisories.join(", ")}${more > 0 ? ` and ${more} more` : ""}`;
      out.push(paint("gray", printable(text)));
    }
    if (packages.length > MAX_PACKAGES) {
      out.push(paint("gray", `  and ${packages.length - MAX_PACKAGES} more packages`));
    }
    paragraph(
      "Look up an advisory at https://osv.dev/vulnerability/<id>. The JSON report has all details.",
    );
    out.push("");
  }

  out.push(paint("bold", "Summary"));
  if (summary.total === 0) {
    out.push("  The checks below reported no findings.");
  } else {
    const counts = SEVERITIES.filter((s) => summary.bySeverity[s] > 0).map((s) =>
      paint(SEVERITY_STYLE[s], `${summary.bySeverity[s]} ${s}`),
    );
    out.push(
      `  ${summary.total} ${summary.total === 1 ? "finding" : "findings"}: ${counts.join(", ")}`,
    );
  }
  if (report.suppressedCount > 0) {
    out.push(`  ${report.suppressedCount} more hidden by ignore settings`);
  }
  out.push("");

  out.push(paint("bold", "Coverage"));
  for (const check of coverage.checks) {
    const style: Style =
      check.status === "completed"
        ? "green"
        : check.status === "not-applicable"
          ? "gray"
          : "yellow";
    out.push(`  ${printable(check.name)}: ${paint(style, CHECK_LABEL[check.status])}`);
    if (check.reason) paragraph(check.reason, "    ");
  }
  out.push(`  ${coverage.filesScanned} files read`);
  for (const { reason, count } of coverage.filesSkipped) {
    out.push(paint("gray", `  ${count} skipped: ${printable(reason)}`));
  }
  if (report.diagnostics.length > 0) {
    out.push("", paint("bold", "Problems during the scan"));
    for (const { message, path } of report.diagnostics.slice(0, MAX_LOCATIONS)) {
      paragraph(path === undefined ? message : `${path}: ${message}`);
    }
    if (report.diagnostics.length > MAX_LOCATIONS) {
      out.push(`  and ${report.diagnostics.length - MAX_LOCATIONS} more in the JSON report`);
    }
  }
  out.push("");
  paragraph(report.disclaimer, "");
  return `${out.join("\n")}\n`;
}
