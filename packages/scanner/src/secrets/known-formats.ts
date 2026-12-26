import { lintSource } from "@secretlint/core";
import { creator, rules } from "@secretlint/secretlint-rule-preset-recommend";
import type { RuleInfo } from "../rules/rule.ts";
import { SECRET_FIX, SECRET_IMPACT, SECRET_REFERENCES, type SecretMatch } from "./match.ts";
import { isKnownPlaceholder, urlCredentials } from "./values.ts";

const PRESET = "@secretlint/secretlint-rule-preset-recommend";
const RULE_PREFIX = "@secretlint/secretlint-rule-";

const PROVIDERS: Readonly<Record<string, string>> = {
  aws: "AWS credential",
  gcp: "Google Cloud credential",
  privatekey: "Private key",
  npm: "npm access token",
  basicauth: "URL with a password",
  slack: "Slack credential",
  sendgrid: "SendGrid API key",
  shopify: "Shopify credential",
  stripe: "Stripe secret key",
  github: "GitHub token",
  gitlab: "GitLab token",
  grafana: "Grafana token",
  openai: "OpenAI API key",
  anthropic: "Anthropic API key",
  groq: "Groq API key",
  huggingface: "Hugging Face token",
  linear: "Linear API key",
  notion: "Notion token",
  "1password": "1Password token",
  "database-connection-string": "Database URL with a password",
  "hashicorp-vault": "HashiCorp Vault token",
  vercel: "Vercel token",
  databricks: "Databricks token",
  docker: "Docker token",
  figma: "Figma token",
  cloudflare: "Cloudflare token",
  tailscale: "Tailscale key",
};

const config = {
  rules: [
    {
      id: PRESET,
      rule: creator,
      // This rule lets a comment in the scanned file switch detection off.
      rules: [{ id: `${RULE_PREFIX}filter-comments`, disabled: true }],
    },
  ],
};

export const KNOWN_FORMAT_RULES: readonly RuleInfo[] = rules
  .map((r) => r.meta.id.slice(RULE_PREFIX.length))
  .filter((id) => id !== "filter-comments")
  .map(createRule);
const ruleById = new Map(KNOWN_FORMAT_RULES.map((rule) => [rule.ruleId, rule]));

function createRule(id: string): RuleInfo {
  const provider = PROVIDERS[id] ?? "Service credential";
  return {
    ruleId: `secrets/${id}`,
    title: `${provider} in a project file`,
    category: "secrets",
    severity: "critical",
    confidence: "high",
    status: "potential",
    description:
      "This file contains text in the exact format of a real credential. Whether it is still valid was not checked.",
    impact: SECRET_IMPACT,
    remediation: SECRET_FIX,
    references: SECRET_REFERENCES,
  };
}

/**
 * Secretlint only accepts complete keys with real line breaks. This also finds keys in
 * string literals, where line breaks are written as \\n. Encrypted keys are left out.
 */
const PRIVATE_KEY =
  /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----(?:\\r|\\n|\r|\n){1,4}[A-Za-z\d+/=]{40}[A-Za-z\d+/=\\\s-]{0,8000}/g;

function findPrivateKeys(text: string): SecretMatch[] {
  const rule = ruleById.get("secrets/privatekey");
  if (!rule) return [];
  return [...text.matchAll(PRIVATE_KEY)].map(({ 0: value, index: start }) => ({
    rule,
    start,
    end: start + value.length,
    value,
  }));
}

/** Finds credentials with a recognisable format. Most detection rules come from Secretlint. */
export async function findKnownFormats(path: string, text: string): Promise<SecretMatch[]> {
  const { messages } = await lintSource({
    source: {
      content: text,
      filePath: path,
      ext: /\.[^./]+$/.exec(path)?.[0] ?? "",
      contentType: "text",
    },
    options: { config, noPhysicFilePath: true },
  });

  const matches = messages.flatMap((message): SecretMatch[] => {
    // message.message and message.data can contain the secret, so only the position is used.
    const [start, end] = message.range;
    const value = text.slice(start, end);
    const id = message.ruleId.slice(RULE_PREFIX.length);
    const rule = ruleById.get(`secrets/${id}`);
    // An account ID identifies an account but gives no access.
    if (!rule || message.messageId === "AWSAccountID" || isKnownPlaceholder(value)) return [];

    if (id === "basicauth" || id === "database-connection-string") {
      const credentials = urlCredentials(value);
      if (credentials && (credentials.local || isKnownPlaceholder(credentials.password))) return [];
      return [{ rule, start, end, value, overrides: { severity: "high", confidence: "medium" } }];
    }
    if (message.messageId === "AWSAccessKeyID") {
      const overrides = {
        severity: "medium",
        description:
          "This file contains an AWS access key ID. It only gives access together with its secret key, which was not found here.",
      } as const;
      return [{ rule, start, end, value, overrides }];
    }
    if (/_TEST$/.test(message.messageId)) {
      const overrides = {
        severity: "low",
        description:
          "This file contains a test-mode key. It cannot reach live data or move real money.",
      } as const;
      return [{ rule, start, end, value, overrides }];
    }
    return [{ rule, start, end, value }];
  });
  return [...matches, ...findPrivateKeys(text)];
}
