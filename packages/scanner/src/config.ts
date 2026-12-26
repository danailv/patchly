import { PRODUCT } from "@patchly-cli/shared";
import ignore from "ignore";
import { z } from "zod";
import type { FindingDraft, ScannedFile } from "./detector.ts";
import { isUsablePattern } from "./walk.ts";

export const CONFIG_FILE = `${PRODUCT.command}.json`;

const ruleSchema = z.strictObject({
  /** A rule id, a group such as "deps/*", or "*". */
  rule: z.string().min(1),
  /** Patterns in .gitignore syntax. */
  paths: z
    .array(z.string().min(1).refine(isUsablePattern, "This pattern has too many wildcards"))
    .min(1)
    .optional(),
  /** An advisory id or alias, such as a CVE number. */
  advisory: z.string().min(1).optional(),
  /** Required, so that the next person can judge whether it still applies. */
  reason: z.string().trim().min(1),
});
const configSchema = z.strictObject({
  $schema: z.string().optional(),
  ignore: z.array(ruleSchema).max(1000).default([]),
});
export type Config = z.infer<typeof configSchema>;

/** The settings file is wrong. The message is safe to show. */
export class ConfigError extends Error {}

/** Reads the settings file at the project root. It is data only and is never executed. */
export async function readConfig(files: readonly ScannedFile[]): Promise<Config> {
  const file = files.find((f) => f.path === CONFIG_FILE);
  if (!file) return { ignore: [] };
  const text = await file.read();
  if (text === null) throw new ConfigError(`${CONFIG_FILE} could not be read.`);
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new ConfigError(`${CONFIG_FILE} is not valid JSON.`);
  }
  const result = configSchema.safeParse(data);
  if (result.success) return result.data;
  const issue = result.error.issues[0];
  const where = issue?.path.length ? ` at "${issue.path.join(".")}"` : "";
  throw new ConfigError(
    `${CONFIG_FILE} has a mistake${where}: ${(issue?.message ?? "unknown problem").replace(/\.$/, "")}.`,
  );
}

/** Splits findings into those to show and the number hidden by the settings. */
export function applyIgnores(
  findings: readonly FindingDraft[],
  config: Config,
): { shown: FindingDraft[]; suppressedCount: number } {
  const tests = config.ignore.map(({ rule, paths, advisory }) => {
    const matcher = paths ? ignore().add(paths) : null;
    const group = rule === "*" ? "" : rule.endsWith("/*") ? rule.slice(0, -1) : null;
    return (finding: FindingDraft) => {
      if (group === null ? finding.ruleId !== rule : !finding.ruleId.startsWith(group))
        return false;
      const path = finding.location?.path;
      if (matcher && (path === undefined || !matcher.ignores(path))) return false;
      const { dependency } = finding;
      return (
        !advisory || dependency?.advisoryId === advisory || !!dependency?.aliases.includes(advisory)
      );
    };
  });
  const shown = findings.filter((finding) => !tests.some((test) => test(finding)));
  return { shown, suppressedCount: findings.length - shown.length };
}
