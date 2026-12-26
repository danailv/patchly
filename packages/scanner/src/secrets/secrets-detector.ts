import type { Detector, FindingDraft } from "../detector.ts";
import { LineIndex } from "../line-index.ts";
import { isCodeFile } from "../rules/ast.ts";
import { createFinding, isTestPath, rankByPath } from "../rules/rule.ts";
import { isEnvFile } from "../walk.ts";
import {
  envFileNotIgnored,
  findPublicSecretReads,
  isExampleEnv,
  isPublicName,
  isPublicSecretName,
  parseEnv,
  publicPrefixSecret,
  secretEntries,
} from "./env-files.ts";
import { findKnownFormats } from "./known-formats.ts";
import type { SecretMatch } from "./match.ts";
import { findNamedValues } from "./named-values.ts";
import { findSupabaseKeysAndTokens } from "./supabase-keys.ts";

/** Lockfiles hold thousands of checksums that look random. The dependency check reads them. */
const LOCKFILE =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|[^/]+\.lock)$/;

const MAX_NAMES = 8;

export const secretsDetector: Detector = {
  id: "secrets",
  name: "Exposed secrets",
  async run({ files }) {
    const findings: FindingDraft[] = [];
    const sensitiveValues = new Set<string>();

    for (const file of files) {
      if (LOCKFILE.test(file.path)) continue;
      const text = await file.read();
      if (text === null) continue;
      const lines = new LineIndex(text);
      const at = (start: number, end: number) => ({ path: file.path, ...lines.range(start, end) });

      const matches = await findSecrets(file.path, text);
      for (const { value } of matches) sensitiveValues.add(value);

      if (isEnvFile(file.name)) {
        const entries = parseEnv(text);
        const secret = secretEntries(entries);
        for (const { value } of secret) sensitiveValues.add(value);

        for (const entry of entries) {
          // Worse than a suspicious name: the value itself is a recognised credential.
          const isCredential =
            isPublicName(entry.name) &&
            matches.some(
              (m) => m.rule.severity === "critical" && m.start < entry.end && entry.start < m.end,
            );
          if (!isCredential && !isPublicSecretName(entry.name)) continue;
          findings.push(
            createFinding(publicPrefixSecret, at(entry.start, entry.end), {
              evidence: `Variable: ${entry.name}`,
              ...(isCredential ? { severity: "critical", confidence: "high" } : {}),
            }),
          );
        }
        if (secret.length > 0 && !file.gitignored && !isExampleEnv(file.name)) {
          const names = secret.map((entry) => entry.name);
          const more = names.length - MAX_NAMES;
          const evidence = `Variables: ${names.slice(0, MAX_NAMES).join(", ")}${more > 0 ? ` and ${more} more` : ""}`;
          const finding = createFinding(envFileNotIgnored, { path: file.path }, { evidence });
          findings.push(
            /^\.env\.test\b/.test(file.name)
              ? {
                  ...finding,
                  severity: "low",
                  severityNote: "Lowered from high because this is a test environment file.",
                }
              : finding,
          );
        }
      } else if (isCodeFile(file.path)) {
        for (const { name, start, end } of findPublicSecretReads(text)) {
          const evidence = `Variable: ${name}`;
          findings.push(
            rankByPath(createFinding(publicPrefixSecret, at(start, end), { evidence })),
          );
        }
      }

      // A file that git ignores is a normal place for a local secret.
      if (file.gitignored) continue;
      for (const { rule, start, end, overrides } of matches) {
        const finding = createFinding(rule, at(start, end), overrides);
        const isGuess = finding.confidence !== "high";
        // Tests are full of made-up values, so guesses there would only be noise.
        if (isGuess && isTestPath(file.path)) continue;
        // A recognised credential works wherever it is stored, so its rank stays. Private keys
        // are the exception: tests and examples often ship throwaway ones.
        const isRanked = isGuess || rule.ruleId === "secrets/privatekey";
        findings.push(isRanked ? rankByPath(finding) : finding);
      }
    }
    return { findings, sensitiveValues: [...sensitiveValues], status: "completed" };
  },
};

/** The most specific rule wins when several match the same text. */
async function findSecrets(path: string, text: string): Promise<SecretMatch[]> {
  const candidates = [
    ...findSupabaseKeysAndTokens(text),
    ...(await findKnownFormats(path, text)),
    ...findNamedValues(path, text),
  ];
  const isTaken = new Uint8Array(text.length);
  return candidates.filter(({ start, end }) => {
    if (isTaken.subarray(start, end).includes(1)) return false;
    isTaken.fill(1, start, end);
    return true;
  });
}
