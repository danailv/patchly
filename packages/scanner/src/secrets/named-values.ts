import type { RuleInfo } from "../rules/rule.ts";
import { SECRET_FIX, SECRET_IMPACT, SECRET_REFERENCES, type SecretMatch } from "./match.ts";
import { isPlaceholder, looksGenerated, looksLikePassword } from "./values.ts";

export const namedSecret: RuleInfo = {
  ruleId: "secrets/hardcoded-value",
  title: "Possible secret written in a file",
  category: "secrets",
  severity: "high",
  confidence: "medium",
  status: "potential",
  description:
    "A setting whose name suggests a secret has a fixed, random-looking value. This is judged by name and shape, so it can be a false alarm.",
  impact: SECRET_IMPACT,
  remediation: SECRET_FIX,
  references: SECRET_REFERENCES,
};

const KEYWORD =
  "passw(?:or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|encryption[_-]?key|signing[_-]?key";
// Every repeat has an upper limit, which keeps matching time proportional to file size.
const QUOTED = new RegExp(
  `(?<![\\w$-])([\\w$.-]{0,40}?(?:${KEYWORD})[\\w-]{0,30})["'\`]?\\]?\\s{0,5}(?::=|=>|[:=])\\s{0,5}(["'\`])([^"'\`\\r\\n]{8,300})\\2`,
  "gi",
);
const UNQUOTED = new RegExp(
  `^[ \\t-]{0,40}(?:export\\s|ENV\\s|ARG\\s)?([\\w.-]{0,40}?(?:${KEYWORD})[\\w-]{0,30})[ \\t]{0,5}[:=][ \\t]{0,5}([^\\s"'\`#]{8,300})[ \\t]*\\r?$`,
  "gim",
);

/** Names that describe a secret instead of holding one, or hold a public value. */
const NOT_A_SECRET_NAME =
  /(?:id|name|url|uri|path|file|type|field|label|header|prefix|suffix|placeholder|length|regex|pattern|expiry|expires|expiration|expiresin|ttl|hash|digest|algorithm|count|limit|error|message|text|title|description|hint|param|route|endpoint|selector|version|format|schema|status|policy)$|public|publishable|csrf|xsrf|anon|(?:max|min|num|total|input|output)[_-]?tokens?|tokens$|token[_-]?(?:address|symbol|contract)/i;

const CODE_OR_CONFIG = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|json|jsonc|json5)$/i;
const LINE_CONFIG =
  /\.(?:ya?ml|toml|ini|conf|cfg|properties|sh|bash|zsh|tf|tfvars)$|(?:^|\/)Dockerfile[^/]*$/i;

export function findNamedValues(path: string, text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  const add = (name: string, value: string, start: number) => {
    if (NOT_A_SECRET_NAME.test(name) || isPlaceholder(value)) return;
    // Google browser keys, as in every Firebase web config, are public by design.
    if (value.startsWith("AIza")) return;
    const isPassword = /passw|passphrase/i.test(name);
    if (!looksGenerated(value) && !(isPassword && looksLikePassword(value))) return;
    matches.push({
      rule: namedSecret,
      start,
      end: start + value.length,
      value,
      overrides: {
        evidence: `Setting: ${name}`,
        ...(looksGenerated(value) ? {} : { severity: "medium", confidence: "low" }),
        ...(/api[_-]?key/i.test(name)
          ? {
              severity: "medium",
              description:
                "A setting named like an API key has a fixed, random-looking value. Some API keys are meant to be public, such as search keys for browsers, so check what this one allows.",
            }
          : {}),
      },
    });
  };

  if (CODE_OR_CONFIG.test(path) || LINE_CONFIG.test(path)) {
    for (const { 0: whole, 1: name = "", 3: value = "", index } of text.matchAll(QUOTED)) {
      add(name, value, index + whole.length - 1 - value.length);
    }
  }
  if (LINE_CONFIG.test(path)) {
    for (const { 0: whole, 1: name = "", 2: value = "", index } of text.matchAll(UNQUOTED)) {
      add(name, value, index + whole.lastIndexOf(value));
    }
  }
  return matches;
}
