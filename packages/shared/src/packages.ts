import { compare, valid } from "semver";
import type { DependencyDetails, Finding } from "./report.ts";
import { compareSeverity, type Severity } from "./severity.ts";

/** All advisories for one installed package version in one lockfile. */
export interface VulnerablePackage {
  readonly name: string;
  readonly version: string;
  readonly path: string | null;
  readonly relationship: DependencyDetails["relationship"];
  readonly severity: Severity;
  readonly findings: readonly Finding[];
  /** The lowest version that fixes every advisory with a known fix, or null if none has one. */
  readonly updateTo: string | null;
  /** Advisories without a known fixed version. */
  readonly unfixed: number;
}

/** One update usually resolves several advisories, so people work per package. */
export function groupByPackage(findings: readonly Finding[]): VulnerablePackage[] {
  const groups = new Map<string, (Finding & { dependency: DependencyDetails })[]>();
  for (const finding of findings) {
    const { dependency, location } = finding;
    if (!dependency) continue;
    const key = JSON.stringify([location?.path, dependency.name, dependency.installedVersion]);
    groups.set(key, [...(groups.get(key) ?? []), { ...finding, dependency }]);
  }
  return [...groups.values()]
    .flatMap((group) => {
      const sorted = [...group].sort((a, b) => compareSeverity(a.severity, b.severity));
      const [first] = sorted;
      if (!first) return [];
      const fixes = sorted.flatMap((f) => f.dependency.fixedVersion ?? []);
      const versions = fixes.filter((v) => valid(v) !== null).sort(compare);
      return [
        {
          name: first.dependency.name,
          version: first.dependency.installedVersion,
          path: first.location?.path ?? null,
          relationship: first.dependency.relationship,
          severity: first.severity,
          findings: sorted,
          updateTo: versions.at(-1) ?? null,
          unfixed: sorted.length - fixes.length,
        },
      ];
    })
    .sort(
      (a, b) =>
        compareSeverity(a.severity, b.severity) ||
        Number(b.relationship === "direct") - Number(a.relationship === "direct") ||
        b.findings.length - a.findings.length ||
        (a.name < b.name ? -1 : 1),
    );
}
