import type { RuleInfo } from "../rules/rule.ts";
import { SECRET_REFERENCES } from "./match.ts";
import { isPlaceholder, urlCredentials } from "./values.ts";

export const envFileNotIgnored: RuleInfo = {
  ruleId: "secrets/env-file-not-ignored",
  title: "Environment file with secrets is not ignored by git",
  category: "secrets",
  severity: "high",
  confidence: "medium",
  status: "potential",
  description:
    "This file holds values that look like secrets, and no .gitignore rule covers it. Whether it was already committed was not checked.",
  impact:
    "The next `git add .` can commit the file. Everyone with access to the repository, now or later, can then read the secrets.",
  remediation:
    "Add the file to .gitignore. If `git log -- <file>` shows it was committed, also replace every secret in it. Keep a .env.example without values for your team.",
  references: SECRET_REFERENCES,
};

export const publicPrefixSecret: RuleInfo = {
  ruleId: "secrets/public-env-prefix",
  title: "Secret has a name that makes it public",
  category: "secrets",
  severity: "high",
  confidence: "medium",
  status: "potential",
  description:
    "The variable name says it is a secret, but its prefix tells the build tool to include the value in browser code.",
  impact: "Once the variable is used in browser code, every visitor to the site can read it.",
  remediation:
    "Rename the variable without the public prefix and read it only on the server. If a site was already built with it, replace the secret.",
  references: [
    {
      title: "Next.js: Environment variables for the browser",
      url: "https://nextjs.org/docs/app/guides/environment-variables",
    },
    { title: "Vite: Env variables and modes", url: "https://vite.dev/guide/env-and-mode" },
  ],
};

const PUBLIC_PREFIX =
  "(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP|PUBLIC)_";
const PRIVATE_WORD = "(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|DATABASE_URL)";
const PUBLIC_SECRET_NAME = new RegExp(`^${PUBLIC_PREFIX}(?:\\w*_)?${PRIVATE_WORD}(?:_\\w*)?$`);
/** Reads such as process.env.NAME, process.env["NAME"] and import.meta.env.NAME. */
const PUBLIC_SECRET_READ = new RegExp(
  `\\benv(?:\\.|\\[["'\`])(${PUBLIC_PREFIX}\\w{0,60}${PRIVATE_WORD}\\w{0,60})`,
  "g",
);

const SECRET_NAME =
  /SECRET|PASSW(?:OR)?D|PRIVATE|TOKEN|API_?KEY|ACCESS_?KEY|CREDENTIAL|SERVICE_ROLE|DATABASE_URL|(?:DB|MONGO\w*|POSTGRES|REDIS)_UR[IL]|CONNECTION_STRING/i;
const HARMLESS_NAME = /PUBLISHABLE|ANON|(?:_ID|_NAME|_URL_PREFIX|_EXPIRES\w*|_TTL|_PATH|_FILE)$/i;

export interface EnvEntry {
  readonly name: string;
  readonly value: string;
  readonly start: number;
  readonly end: number;
}

export function parseEnv(text: string): EnvEntry[] {
  const entries: EnvEntry[] = [];
  for (const match of text.matchAll(/^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.]*)[ \t]*=(.*)$/gm)) {
    const [whole, name = "", raw = ""] = match;
    const trimmed = raw.trim();
    const quoted = /^(["'`])(.*)\1/.exec(trimmed);
    const value = quoted ? (quoted[2] ?? "") : trimmed.replace(/(?:^|\s)#.*$/, "").trim();
    const start = match.index + whole.indexOf(name);
    entries.push({ name, value, start, end: match.index + whole.trimEnd().length });
  }
  return entries;
}

export const isExampleEnv = (name: string) =>
  /\.(?:example|sample|template|tmpl|dist|defaults?|schema)(?:\.|$)/i.test(name);

/** Entries holding something worth protecting, judged by name and value. */
export const secretEntries = (entries: readonly EnvEntry[]) =>
  entries.filter(({ name, value }) => {
    if (!SECRET_NAME.test(name) || HARMLESS_NAME.test(name) || isPublicName(name)) return false;
    if (value.length < 8 || isPlaceholder(value)) return false;
    const credentials = urlCredentials(value);
    if (credentials) return !credentials.local && !isPlaceholder(credentials.password);
    return !/^[a-z][a-z\d+.-]*:\/\//i.test(value);
  });

const PUBLIC_NAME = new RegExp(`^${PUBLIC_PREFIX}`);
export const isPublicName = (name: string) => PUBLIC_NAME.test(name);
export const isPublicSecretName = (name: string) =>
  PUBLIC_SECRET_NAME.test(name) && !HARMLESS_NAME.test(name);

export function findPublicSecretReads(text: string) {
  return [...text.matchAll(PUBLIC_SECRET_READ)].flatMap(({ 0: whole, 1: name = "", index }) =>
    isPublicSecretName(name) ? [{ name, start: index, end: index + whole.length }] : [],
  );
}
