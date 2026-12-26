import type { RuleInfo } from "../rules/rule.ts";

const RLS = {
  title: "Supabase: Row Level Security",
  url: "https://supabase.com/docs/guides/database/postgres/row-level-security",
};

export const rlsMissing: RuleInfo = {
  ruleId: "supabase/rls-not-enabled",
  title: "Table has no Row Level Security",
  category: "supabase",
  severity: "high",
  confidence: "medium",
  status: "potential",
  description:
    "The SQL files create this table in a schema that the Supabase API exposes, and never turn on Row Level Security (RLS). It may have been turned on in the Supabase dashboard.",
  impact:
    "Without RLS, anyone who has the public anon key can read and change every row in the table. That key is visible in your website's code.",
  remediation:
    "Run `alter table <name> enable row level security;` in a new migration, then add a policy for each kind of access you want to allow.",
  references: [RLS],
};

export const rlsDisabled: RuleInfo = {
  ...rlsMissing,
  ruleId: "supabase/rls-disabled",
  title: "Row Level Security is turned off for a table",
  confidence: "high",
  status: "confirmed",
  description:
    "The last statement about Row Level Security (RLS) for this table turns it off, and the Supabase API exposes the table's schema.",
};

export const openWritePolicy: RuleInfo = {
  ruleId: "supabase/policy-allows-all-writes",
  title: "Policy lets anyone change data",
  category: "supabase",
  severity: "high",
  confidence: "high",
  status: "confirmed",
  description:
    "This policy allows writing to the table with the condition `true`, so it applies to every row for these roles.",
  impact:
    "Everyone covered by the policy can add, change or delete rows, including those of other users.",
  remediation:
    "Compare the row with the current user, for example `using ((select auth.uid()) = user_id)`. Use `with check` in the same way for new rows.",
  references: [RLS],
};

export const openReadPolicy: RuleInfo = {
  ruleId: "supabase/policy-public-read",
  title: "Policy makes every row public",
  category: "supabase",
  severity: "info",
  confidence: "high",
  status: "confirmed",
  description:
    "This policy lets everyone, including visitors who are not logged in, read every row of the table.",
  impact:
    "That is fine for public content. It is a data leak if the table has personal or private columns.",
  remediation:
    "Check that every column in the table is meant to be public. If not, limit the policy to the row's owner.",
  references: [RLS],
};

export const userMetadataPolicy: RuleInfo = {
  ruleId: "supabase/policy-trusts-user-metadata",
  title: "Policy trusts data that users can edit",
  category: "supabase",
  severity: "high",
  confidence: "high",
  status: "potential",
  description:
    "This policy reads user_metadata, which every logged-in user can change for their own account.",
  impact: "A user can give themselves the role or value that the policy checks for.",
  remediation:
    "Store roles in app_metadata, which only the server can change, or in a table protected by RLS.",
  references: [RLS],
};

export const functionWithoutJwt: RuleInfo = {
  ruleId: "supabase/function-without-jwt",
  title: "Edge Function can be called without logging in",
  category: "supabase",
  severity: "low",
  confidence: "medium",
  status: "potential",
  description:
    "config.toml turns off token checking (verify_jwt = false) for an Edge Function. This is normal for webhooks, if the function checks the caller itself.",
  impact: "Anyone on the internet can call the function.",
  remediation:
    "Remove the setting, or check a webhook signature or token at the start of the function.",
  references: [
    {
      title: "Supabase: Function configuration",
      url: "https://supabase.com/docs/guides/functions/function-configuration",
    },
  ],
};
