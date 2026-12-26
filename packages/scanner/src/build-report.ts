import { createHash } from "node:crypto";
import {
  compareSeverity,
  DISCLAIMER,
  PRODUCT,
  reportSchema,
  SCHEMA_VERSION,
  summarize,
  type Finding,
  type Report,
} from "@patchly-cli/shared";
import type { FindingDraft } from "./detector.ts";

export interface ReportInput extends Pick<
  Report,
  "scan" | "project" | "coverage" | "suppressedCount" | "diagnostics"
> {
  readonly toolVersion: string;
  readonly findings: readonly FindingDraft[];
}

const compareText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function compareFindings(a: FindingDraft, b: FindingDraft): number {
  return (
    compareSeverity(a.severity, b.severity) ||
    compareText(a.location?.path ?? "", b.location?.path ?? "") ||
    (a.location?.startLine ?? 0) - (b.location?.startLine ?? 0) ||
    (a.location?.startColumn ?? 0) - (b.location?.startColumn ?? 0) ||
    compareText(a.ruleId, b.ruleId) ||
    compareText(dependencyKey(a), dependencyKey(b))
  );
}

function dependencyKey({ dependency: d }: FindingDraft): string {
  return d ? `${d.advisoryId}|${d.name}|${d.installedVersion}` : "";
}

/**
 * Ids survive unrelated edits: they use the occurrence number within a file, not the
 * line. They never include evidence, because a hash of a weak secret can be guessed.
 */
function assignIds(sorted: readonly FindingDraft[]): Finding[] {
  const occurrences = new Map<string, number>();
  return sorted.map((draft) => {
    const key = JSON.stringify([draft.ruleId, draft.location?.path ?? "", dependencyKey(draft)]);
    const occurrence = occurrences.get(key) ?? 0;
    occurrences.set(key, occurrence + 1);
    const id = createHash("sha256").update(`${key}#${occurrence}`).digest("hex").slice(0, 16);
    return { id, ...draft };
  });
}

/** Builds a report and validates it, so an invalid report is never written. */
export function buildReport(input: ReportInput): Report {
  const findings = assignIds([...input.findings].sort(compareFindings));
  return reportSchema.parse({
    schemaVersion: SCHEMA_VERSION,
    tool: { name: PRODUCT.name, version: input.toolVersion },
    scan: input.scan,
    project: input.project,
    summary: summarize(findings),
    findings,
    coverage: input.coverage,
    suppressedCount: input.suppressedCount,
    diagnostics: input.diagnostics,
    disclaimer: DISCLAIMER,
  } satisfies Report);
}
