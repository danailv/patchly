import {
  compareSeverity,
  groupByPackage,
  type Category,
  type Confidence,
  type Finding,
  type Severity,
  type VulnerablePackage,
} from "@patchly-cli/shared";

export interface Filters {
  /** Empty means all. */
  readonly severities: ReadonlySet<Severity>;
  readonly category: Category | "all";
  readonly confidence: Confidence | "all";
  readonly text: string;
}

export const NO_FILTERS: Filters = {
  severities: new Set(),
  category: "all",
  confidence: "all",
  text: "",
};

export const hasFilters = (f: Filters) =>
  f.severities.size > 0 || f.category !== "all" || f.confidence !== "all" || f.text.trim() !== "";

/** One row in the list. All advisories for a package share a row, because one update fixes them. */
export type Item = { readonly key: string; readonly severity: Severity } & (
  | { readonly kind: "finding"; readonly finding: Finding }
  | { readonly kind: "package"; readonly package: VulnerablePackage }
);

function searchableText(f: Finding): string {
  const d = f.dependency;
  return [
    f.title,
    f.ruleId,
    f.location?.path,
    f.evidence,
    d?.name,
    d?.advisoryId,
    ...(d?.aliases ?? []),
  ]
    .join("\n")
    .toLowerCase();
}

export function filterFindings(findings: readonly Finding[], filters: Filters): Finding[] {
  const words = filters.text.toLowerCase().split(/\s+/).filter(Boolean);
  return findings.filter((f) => {
    if (filters.severities.size > 0 && !filters.severities.has(f.severity)) return false;
    if (filters.category !== "all" && f.category !== filters.category) return false;
    if (filters.confidence !== "all" && f.confidence !== filters.confidence) return false;
    if (words.length === 0) return true;
    const text = searchableText(f);
    return words.every((word) => text.includes(word));
  });
}

export function toItems(findings: readonly Finding[]): Item[] {
  const single = findings
    .filter((f) => !f.dependency)
    .map((finding): Item => ({
      key: finding.id,
      severity: finding.severity,
      kind: "finding",
      finding,
    }));
  const packages = groupByPackage(findings).map((item): Item => ({
    key: `${item.path ?? ""}|${item.name}|${item.version}`,
    severity: item.severity,
    kind: "package",
    package: item,
  }));
  return [...single, ...packages].sort((a, b) => compareSeverity(a.severity, b.severity));
}
