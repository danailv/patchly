import { z } from "zod";
import type { RuleInfo } from "../rules/rule.ts";
import { SECRET_FIX, SECRET_IMPACT, SECRET_REFERENCES, type SecretMatch } from "./match.ts";
import { isKnownPlaceholder } from "./values.ts";

export const supabaseSecretKey: RuleInfo = {
  ruleId: "secrets/supabase-secret-key",
  title: "Supabase secret key in a project file",
  category: "secrets",
  severity: "critical",
  confidence: "high",
  status: "potential",
  description:
    "This file contains a Supabase secret or service_role key. These keys bypass Row Level Security. Whether it is still valid was not checked.",
  impact: `Anyone with this key can read, change and delete all data in the Supabase project. ${SECRET_IMPACT}`,
  remediation: `${SECRET_FIX} Use this key only on a server. Browser code needs the publishable or anon key.`,
  references: [
    {
      title: "Supabase: Understanding API keys",
      url: "https://supabase.com/docs/guides/api/api-keys",
    },
  ],
};

export const hardcodedJwt: RuleInfo = {
  ruleId: "secrets/jwt",
  title: "JSON Web Token in a project file",
  category: "secrets",
  severity: "medium",
  confidence: "low",
  status: "potential",
  description:
    "This file contains a signed token (JWT). It may be a sample, or it may have expired; its signature was not checked.",
  impact: "If the token is still valid, anyone who can read this file can act as its owner.",
  remediation:
    "If it is real, revoke it and load tokens at run time. If it is a sample, you can ignore this.",
  references: SECRET_REFERENCES,
};

const JWT = /\beyJ[\w-]{10,1000}\.(eyJ[\w-]{10,4000})\.[\w-]{20,1000}/g;
const NEW_KEY = /\bsb_secret_[\w-]{20,200}/g;
const payloadSchema = z.object({
  iss: z.string().optional().catch(undefined),
  role: z.string().optional().catch(undefined),
});

export function findSupabaseKeysAndTokens(text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  for (const { 0: value, index: start } of text.matchAll(NEW_KEY)) {
    if (!isKnownPlaceholder(value)) {
      matches.push({ rule: supabaseSecretKey, start, end: start + value.length, value });
    }
  }
  for (const { 0: value, 1: payload = "", index: start } of text.matchAll(JWT)) {
    const rule = classify(payload);
    if (rule) matches.push({ rule, start, end: start + value.length, value });
  }
  return matches;
}

function classify(payload: string): RuleInfo | null {
  let json: unknown;
  try {
    json = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  const { iss, role } = payloadSchema.safeParse(json).data ?? {};
  // The same demo keys ship with every local Supabase installation.
  if (iss === "supabase-demo") return null;
  if (iss === "supabase") {
    // The anon key is meant to be public.
    return role === "service_role" ? supabaseSecretKey : null;
  }
  return hardcodedJwt;
}
