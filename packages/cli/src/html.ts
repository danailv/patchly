import { createHash } from "node:crypto";
import {
  CATEGORIES,
  groupByPackage,
  PRODUCT,
  SEVERITIES,
  type Category,
  type Finding,
  type Report,
  type VulnerablePackage,
} from "@patchly-cli/shared";
import { groupFindings } from "./group-findings.ts";

/** Text that is safe to place in the page. Only `html` creates it. */
class Html {
  readonly text: string;
  constructor(text: string) {
    this.text = text;
  }
}
type Part = Html | string | number | null | false | readonly Part[];

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

function render(part: Part): string {
  if (part instanceof Html) return part.text;
  if (part === null || part === false) return "";
  if (typeof part === "object") return part.map(render).join("");
  return String(part).replace(/[&<>"']/g, (char) => ESCAPES[char] ?? char);
}

/** Escapes every inserted value, so report text can never become markup. */
function html(strings: TemplateStringsArray, ...parts: Part[]): Html {
  return new Html(strings.map((s, i) => (i === 0 ? s : render(parts[i - 1] ?? null) + s)).join(""));
}

const CATEGORY_LABEL: Record<Category, string> = {
  secrets: "Secrets",
  dependencies: "Dependencies",
  configuration: "Configuration",
  authentication: "Authentication",
  supabase: "Supabase",
  code: "Code",
};

const CHECK_LABEL = {
  completed: "Completed",
  partial: "Partly completed",
  "not-applicable": "Not applicable",
  skipped: "Did not run",
  failed: "Failed",
} as const;

const STYLE = `
:root{color-scheme:dark;--bg:#121315;--surface:#191a1d;--line:#2e3035;--ink:#ececee;--soft:#b3b7bf;--link:#8ab4f0;--critical:#dc3c3d;--high:#f18a59;--medium:#fbb315;--low:#6d9fd8;--info:#8a8f99}
@media print{:root{color-scheme:light;--bg:#fff;--surface:#fff;--line:#ccc;--ink:#111;--soft:#444;--link:#114a9c}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:1.6rem;line-height:1.25;margin:0}
h2{font-size:1.15rem;margin:44px 0 12px}
h3{font-size:1rem;line-height:1.4;margin:0}
p{margin:8px 0}
h1,h2,h3,p,li,td{overflow-wrap:anywhere}
a{color:var(--link)}
code{font:.87em ui-monospace,"SF Mono",Menlo,Consolas,monospace}
ul{margin:8px 0;padding-left:20px}
.soft{color:var(--soft)}
.small{font-size:.87rem}
.counts{display:flex;flex-wrap:wrap;gap:8px 28px;margin:24px 0;padding:0;list-style:none}
.counts b{font-size:1.35rem;margin-right:6px;font-variant-numeric:tabular-nums}
.mark{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:8px}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}.low{background:var(--low)}.info{background:var(--info)}
article{border:1px solid var(--line);border-radius:8px;background:var(--surface);padding:16px 18px;margin:12px 0;break-inside:avoid}
table{border-collapse:collapse;width:100%}
th,td{border-top:1px solid var(--line);padding:8px 12px 8px 0;text-align:left;vertical-align:top}
th{font-weight:500}
summary{cursor:pointer}
`;

// Not part of the template: reformatting the code there would change the text and break its hash.
const STYLE_ELEMENT = new Html(`<style>${STYLE}</style>`);

const label = (severity: string) => severity.charAt(0).toUpperCase() + severity.slice(1);
const mark = (severity: string) => html`<span class="mark ${severity}" aria-hidden="true"></span>`;
const link = (url: string, text: string) =>
  // Reports only contain https addresses. This also holds if that check ever changes.
  /^https:\/\//.test(url) ? html`<a href="${url}" rel="noreferrer">${text}</a>` : html`${text}`;

function place({ location, evidence }: Finding): Html {
  const where = location
    ? [location.path, location.startLine, location.startColumn]
        .filter((p) => p !== undefined)
        .join(":")
    : "Whole project";
  return html`<li>
    <code>${where}</code
    >${evidence !== undefined && html`<br /><span class="soft small">${evidence}</span>`}
  </li>`;
}

function problem(group: readonly Finding[]): Html {
  const [first] = group;
  if (!first) return html``;
  return html`<article>
    <h3>${mark(first.severity)}${first.title}</h3>
    <p class="soft small">
      ${label(first.severity)}, ${first.status}, ${first.confidence} confidence. Rule
      <code>${first.ruleId}</code>
    </p>
    <ul>
      ${group.map(place)}
    </ul>
    <p>${first.description}</p>
    <p>${first.impact}</p>
    ${first.severityNote !== undefined && html`<p class="soft">${first.severityNote}</p>`}
    <p><b>Fix:</b> ${first.remediation}</p>
    <p class="small">${first.references.map((r) => html`${link(r.url, r.title)} `)}</p>
  </article>`;
}

function vulnerablePackage(item: VulnerablePackage): Html {
  const count = item.findings.length;
  return html`<article>
    <h3>${mark(item.severity)}${item.name} ${item.version}</h3>
    <p class="soft small">${label(item.severity)}, ${item.relationship} dependency, <code>${item.path}</code></p>
    <p><b>Fix:</b> ${item.updateTo === null ? "No fixed version is listed." : `Update to ${item.updateTo} or later.`}${item.updateTo !== null && item.unfixed > 0 && ` ${item.unfixed} of ${count} have no known fix.`}</p>
    <details${count <= 3 && html` open`}><summary>${count} known ${count === 1 ? "vulnerability" : "vulnerabilities"}</summary>
    <ul>${item.findings.map(advisory)}</ul></details>
  </article>`;
}

function advisory({ dependency: d, title, severity, severityNote }: Finding): Html {
  if (!d) return html``;
  const prefix = `${d.name} ${d.installedVersion}: `;
  return html`<li>
    ${title.startsWith(prefix) ? title.slice(prefix.length) : title}<br />
    <span class="soft small"
      >${label(severity)}. Affected: ${d.vulnerableRange ?? "not stated"}. Fixed in:
      ${d.fixedVersion ?? "no known fix"}. ${severityNote ?? ""}
      ${link(d.source.url, [d.advisoryId, ...d.aliases].join(", "))}</span
    >
  </li>`;
}

/** One file without scripts or outside resources, so it can be archived or sent. */
export function renderHtml(report: Report): string {
  const { project, scan, summary, coverage } = report;
  const styleHash = createHash("sha256").update(STYLE).digest("base64");
  const name = project.name ?? "Unnamed project";

  const sections = CATEGORIES.map((category) => {
    const findings = report.findings.filter((f) => f.category === category);
    if (findings.length === 0) return null;
    return html`<section>
      <h2>${CATEGORY_LABEL[category]} (${findings.length})</h2>
      ${
        category === "dependencies"
          ? groupByPackage(findings).map(vulnerablePackage)
          : groupFindings(findings).map(problem)
      }
    </section>`;
  });

  return html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta
          http-equiv="Content-Security-Policy"
          content="default-src 'none'; style-src 'sha256-${styleHash}'; base-uri 'none'; form-action 'none'"
        />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="referrer" content="no-referrer" />
        <title>${name}: ${PRODUCT.name} report</title>
        ${STYLE_ELEMENT}
      </head>
      <body>
        <main>
          <h1>${name}</h1>
          <p class="soft">
            ${project.types.join(", ")}<br />Scanned
            <time datetime="${scan.startedAt}"
              >${scan.startedAt.slice(0, 16).replace("T", " ")} UTC</time
            >
            with ${report.tool.name} ${report.tool.version}${scan.offline && ", offline"}
          </p>
          <ul class="counts">
            <li><b>${summary.total}</b> ${summary.total === 1 ? "finding" : "findings"}</li>
            ${SEVERITIES.map((s) => html`<li>${mark(s)}<b>${summary.bySeverity[s]}</b> ${s}</li>`)}
          </ul>
          <p>${report.disclaimer}</p>

          <h2>What was checked</h2>
          <table>
            <tbody>
              ${coverage.checks.map(
                (c) =>
                  html`<tr>
                    <th scope="row">${c.name}</th>
                    <td>
                      ${CHECK_LABEL[c.status]}${c.reason !== undefined && html`<br /><span class="soft small">${c.reason}</span>`}
                    </td>
                  </tr>`,
              )}
            </tbody>
          </table>
          <details class="soft small">
            <summary>${coverage.filesScanned} files read</summary>
            <ul>
              ${coverage.filesSkipped.map((s) => html`<li>${s.count} skipped: ${s.reason}</li>`)}
              ${report.diagnostics.map((d) => html`<li>${d.path !== undefined && html`<code>${d.path}</code>: `}${d.message}</li>`)}
            </ul>
          </details>
          ${report.suppressedCount > 0 && html`<p class="soft">${report.suppressedCount} more findings are hidden by the project's ignore settings.</p>`}
          ${
            summary.total === 0
              ? html`<h2>Findings</h2>
                  <p>The checks above reported no findings.</p>`
              : sections
          }
        </main>
      </body>
    </html> `.text;
}
