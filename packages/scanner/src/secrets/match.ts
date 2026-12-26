import type { FindingDraft } from "../detector.ts";
import type { RuleInfo } from "../rules/rule.ts";

/**
 * A secret found in a text. `value` stays in memory to scrub other output.
 * It must never be put into a finding, message or log.
 */
export interface SecretMatch {
  readonly rule: RuleInfo;
  readonly start: number;
  readonly end: number;
  readonly value: string;
  readonly overrides?: Partial<FindingDraft>;
}

export const SECRET_IMPACT =
  "Anyone who can read this file can use the credential. If the file was ever committed, it stays in the git history even after you delete it.";

export const SECRET_FIX =
  "Revoke the credential and create a new one, because removing it from the file is not enough. Then load the new one from an environment variable or a secret manager.";

export const SECRET_REFERENCES = [
  {
    title: "OWASP: Secrets management",
    url: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
  },
];
