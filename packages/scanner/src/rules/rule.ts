import type { Location } from "@patchly-cli/shared";
import type { FindingDraft } from "../detector.ts";

/** Everything about a rule that does not depend on where it matched. */
export type RuleInfo = Pick<
  FindingDraft,
  | "ruleId"
  | "title"
  | "category"
  | "severity"
  | "confidence"
  | "status"
  | "description"
  | "impact"
  | "remediation"
  | "references"
>;

const TEST_PATH =
  /(?:^|\/)(?:__tests__|__mocks__|__fixtures__|tests?|e2e|cypress|fixtures)\/|^integration\/|\.(?:test|spec|stories)\.[cm]?[jt]sx?$/;
const EXAMPLE_PATH = /(?:^|\/)(?:examples?|samples?|demos?|benchmarks?)\//;
const SCRIPT_PATH = /(?:^|\/)(?:scripts|tools)\//;

export const isTestPath = (path: string) => TEST_PATH.test(path);
export const isExamplePath = (path: string) => EXAMPLE_PATH.test(path);

export function createFinding(
  rule: RuleInfo,
  location: Location,
  overrides: Partial<FindingDraft> = {},
): FindingDraft {
  return { ...rule, location, ...overrides };
}

/** Code that does not serve users is still reported, but ranked low. */
export function rankByPath(finding: FindingDraft): FindingDraft {
  const { location, severity, category } = finding;
  if (!location || severity === "low" || severity === "info") return finding;
  const kind = TEST_PATH.test(location.path)
    ? "test code"
    : EXAMPLE_PATH.test(location.path)
      ? "example code"
      : // A script gets its input from developers, not from users of the application.
        category === "code" && SCRIPT_PATH.test(location.path)
        ? "a development script"
        : null;
  if (!kind) return finding;
  const severityNote = `Lowered from ${severity} because the file looks like ${kind}.`;
  return { ...finding, severity: "low", severityNote };
}
