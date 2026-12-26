/**
 * Made-up credentials in realistic formats. They are assembled at run time, so this
 * repository contains no text that secret scanners (or ours) would report.
 */
const random = (length: number, seed: number) => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let state = seed;
  return Array.from({ length }, () => {
    state = (state * 48271) % 2147483647;
    return alphabet[state % alphabet.length];
  }).join("");
};
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const jwt = (payload: object, seed: number) =>
  `${encode({ alg: "HS256", typ: "JWT" })}.${encode(payload)}.${random(43, seed)}`;

export const FAKE = {
  github: ["ghp", random(36, 11)].join("_"),
  stripeLive: ["sk", "live", random(24, 12)].join("_"),
  stripeTest: ["sk", "test", random(24, 13)].join("_"),
  supabaseSecret: ["sb", "secret", random(31, 14)].join("_"),
  supabasePublishable: ["sb", "publishable", random(31, 15)].join("_"),
  serviceRole: jwt({ iss: "supabase", ref: "abcd", role: "service_role", exp: 2e9 }, 16),
  anon: jwt({ iss: "supabase", ref: "abcd", role: "anon", exp: 2e9 }, 17),
  localServiceRole: jwt({ iss: "supabase-demo", role: "service_role", exp: 2e9 }, 18),
  otherJwt: jwt({ sub: "42", iss: "https://login.acme.dev" }, 19),
  databaseUrl: `postgres://app:${random(18, 20)}@db.acme-prod.net:5432/app`,
  generated: random(32, 21),
  otherGenerated: random(40, 22),
  password: ["Tr0ub4dor", "&3x"].join(""),
  privateKey:
    ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ") +
    `\n${random(64, 23)}\n${random(64, 24)}\n-----END RSA PRIVATE KEY-----`,
} as const;
