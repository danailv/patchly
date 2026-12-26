import type { DependencyDetails, Severity } from "@patchly-cli/shared";
import { compare, gte, lt, lte, major, valid } from "semver";
import type { RuleInfo } from "../rules/rule.ts";
import type { FindingDraft } from "../detector.ts";
import type { LockedPackage, Lockfile } from "./lockfile.ts";
import type { Advisory } from "./osv.ts";

export const knownVulnerability: RuleInfo = {
  ruleId: "deps/known-vulnerability",
  title: "Installed package has a known vulnerability",
  category: "dependencies",
  severity: "medium",
  confidence: "high",
  status: "confirmed",
  description:
    "The installed version is listed as affected in the OSV database. Its severity comes from the advisory.",
  impact:
    "Whether this affects your application depends on how it uses the package. The advisory describes what an attacker can do.",
  remediation: "Update the package to a fixed version.",
  references: [{ title: "OSV: Open source vulnerability database", url: "https://osv.dev" }],
};

export const maliciousPackage: RuleInfo = {
  ruleId: "deps/malicious-package",
  title: "Installed package is reported as malicious",
  category: "dependencies",
  severity: "critical",
  confidence: "high",
  status: "confirmed",
  description: "The OSV database lists this exact package version as malicious software.",
  impact:
    "Malicious packages usually run when they are installed. They can steal credentials from the computers and build servers that installed them.",
  remediation:
    "Remove the package now. Then replace every credential that was available on computers where it was installed.",
  references: [{ title: "OSV: Open source vulnerability database", url: "https://osv.dev" }],
};

const SEVERITIES: Readonly<Record<string, Severity>> = {
  CRITICAL: "critical",
  HIGH: "high",
  MODERATE: "medium",
  MEDIUM: "medium",
  LOW: "low",
};

/** The affected range that contains the version, as written in the advisory. */
export function findRange(
  advisory: Advisory,
  name: string,
  version: string,
): { range: string; fixed: string | null } | null {
  for (const affected of advisory.affected) {
    if (affected.package?.ecosystem !== "npm" || affected.package.name !== name) continue;
    for (const { type, events } of affected.ranges) {
      if (type !== "SEMVER") continue;
      const steps = events
        .map((e) => ({
          ...e,
          at: e.introduced === "0" ? "0.0.0-0" : (e.introduced ?? e.fixed ?? e.last_affected),
        }))
        .filter((e): e is typeof e & { at: string } => e.at !== undefined && valid(e.at) !== null)
        .sort((a, b) => compare(a.at, b.at));
      let introduced: string | null = null;
      for (const step of steps) {
        if (step.introduced !== undefined) {
          introduced ??= step.at;
          continue;
        }
        if (introduced === null) continue;
        const isBelowEnd = step.fixed === undefined ? lte(version, step.at) : lt(version, step.at);
        if (gte(version, introduced) && isBelowEnd) {
          const end = step.fixed === undefined ? `<=${step.at}` : `<${step.at}`;
          return { range: describe(introduced, end), fixed: step.fixed ?? null };
        }
        introduced = null;
      }
      if (introduced !== null && gte(version, introduced)) {
        return { range: describe(introduced, ""), fixed: null };
      }
    }
  }
  return null;
}

function describe(introduced: string, end: string): string {
  const start = introduced === "0.0.0-0" ? "" : `>=${introduced}`;
  return [start, end].filter(Boolean).join(" ") || "all versions";
}

/** Drops withdrawn advisories and keeps one of several that describe the same problem. */
export function selectAdvisories(advisories: readonly Advisory[]): Advisory[] {
  const rank = (a: Advisory) => (a.id.startsWith("MAL-") ? 0 : a.id.startsWith("GHSA-") ? 1 : 2);
  const kept: Advisory[] = [];
  const known = new Set<string>();
  for (const advisory of [...advisories].sort(
    (a, b) => rank(a) - rank(b) || (a.id < b.id ? -1 : 1),
  )) {
    const names = [advisory.id, ...advisory.aliases];
    if (advisory.withdrawn !== undefined || names.some((n) => known.has(n))) continue;
    for (const name of names) known.add(name);
    kept.push(advisory);
  }
  return kept;
}

export function createDependencyFinding(
  advisory: Advisory,
  item: LockedPackage,
  { path, manager }: Pick<Lockfile, "path" | "manager">,
  startLine: number | null,
): FindingDraft {
  const { name, version, isDirect } = item;
  const isMalicious = advisory.id.startsWith("MAL-");
  const rule = isMalicious ? maliciousPackage : knownVulnerability;
  const found = findRange(advisory, name, version);
  const rated = SEVERITIES[advisory.database_specific?.severity?.toUpperCase() ?? ""];
  const source = {
    title: `OSV: ${advisory.id}`,
    url: `https://osv.dev/vulnerability/${advisory.id}`,
  };
  const dependency: DependencyDetails = {
    name,
    installedVersion: version,
    packageManager: manager,
    relationship: isDirect ? "direct" : "transitive",
    vulnerableRange: found?.range ?? null,
    fixedVersion: found?.fixed ?? null,
    advisoryId: advisory.id,
    aliases: advisory.aliases,
    source,
  };
  const summary = advisory.summary?.trim().slice(0, 300);
  return {
    ...rule,
    title: `${name} ${version}: ${summary || (isMalicious ? "reported as malicious" : advisory.id)}`,
    severity: isMalicious ? "critical" : (rated ?? "medium"),
    ...(rated || isMalicious
      ? {}
      : { severityNote: "The advisory gives no severity, so medium is used as a default." }),
    remediation: isMalicious ? rule.remediation : remediation(dependency),
    location: { path, ...(startLine === null ? {} : { startLine }) },
    references: [source],
    dependency,
  };
}

const COMMANDS = {
  npm: {
    install: "npm install",
    why: "npm why",
    update: "npm update",
    pin: "`overrides` in package.json",
  },
  pnpm: {
    install: "pnpm install",
    why: "pnpm why",
    update: "pnpm update",
    pin: "`overrides` in pnpm-workspace.yaml",
  },
  yarn: {
    install: "yarn install",
    why: "yarn why",
    update: "yarn up",
    pin: "`resolutions` in package.json",
  },
} as const;

function remediation(d: DependencyDetails): string {
  const command = COMMANDS[d.packageManager];
  if (d.fixedVersion === null) {
    return `The advisory lists no fixed version. Check it for a workaround, or replace ${d.name} with another package.`;
  }
  const isMajor = major(d.fixedVersion) !== major(d.installedVersion);
  const warning = isMajor ? " This is a new major version, so read its release notes first." : "";
  if (d.relationship === "direct") {
    return `Set ${d.name} to ${d.fixedVersion} or later in package.json, then run \`${command.install}\`.${warning}`;
  }
  return `Another package installs ${d.name}; \`${command.why} ${d.name}\` shows which one. Update that package first. If it still installs an affected version, require ${d.name} ${d.fixedVersion} with ${command.pin}.${warning}`;
}
