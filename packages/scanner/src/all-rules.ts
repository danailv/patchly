import { knownVulnerability, maliciousPackage } from "./dependencies/advisory.ts";
import type { RuleInfo } from "./rules/rule.ts";
import { CODE_RULES } from "./rules/code-rules.ts";
import { missingHeaders } from "./rules/headers-detector.ts";
import { envFileNotIgnored, publicPrefixSecret } from "./secrets/env-files.ts";
import { KNOWN_FORMAT_RULES } from "./secrets/known-formats.ts";
import { namedSecret } from "./secrets/named-values.ts";
import { hardcodedJwt, supabaseSecretKey } from "./secrets/supabase-keys.ts";
import * as supabase from "./supabase/rules.ts";

/** Every rule that can appear in a report. Used for docs/RULES.md. */
export const ALL_RULES: readonly RuleInfo[] = [
  supabaseSecretKey,
  ...KNOWN_FORMAT_RULES,
  hardcodedJwt,
  namedSecret,
  envFileNotIgnored,
  publicPrefixSecret,
  maliciousPackage,
  knownVulnerability,
  ...CODE_RULES.map((rule) => rule.info),
  missingHeaders,
  ...Object.values(supabase),
];
