import { describe, expect, it } from "vitest";
import { FAKE } from "../../../tests/support/fake-secrets.ts";
import { scanFiles, rulesFor } from "./support.ts";
import { scrub } from "../src/scrub.ts";

describe("credentials with a known format", () => {
  it.each([
    ["secrets/github", `const t = "${FAKE.github}";`],
    ["secrets/stripe", `const t = "${FAKE.stripeLive}";`],
    ["secrets/privatekey", FAKE.privateKey],
    ["secrets/privatekey", `const k = '${FAKE.privateKey.replaceAll("\n", "\\r\\n")}';`],
    ["secrets/supabase-secret-key", `const t = "${FAKE.supabaseSecret}";`],
    ["secrets/supabase-secret-key", `const t = "${FAKE.serviceRole}";`],
    ["secrets/jwt", `const t = "${FAKE.otherJwt}";`],
  ])("reports %s once", async (rule, code) => {
    expect(await rulesFor("src/a.ts", code)).toEqual([rule]);
  });

  it("reports a database URL with a password", async () => {
    const [rule, ...rest] = await rulesFor("docker.yaml", `url: ${FAKE.databaseUrl}\n`);
    expect(rule).toMatch(/^secrets\/(?:database-connection-string|basicauth)$/);
    expect(rest).toEqual([]);
  });

  it.each([
    ["the public Supabase anon key", FAKE.anon],
    ["the public Supabase publishable key", FAKE.supabasePublishable],
    ["the demo key of local Supabase", FAKE.localServiceRole],
    ["a local database", "postgres://app:Xk29fmQp@localhost:5432/app"],
    ["a placeholder password", "postgres://user:your-password@db.acme.net/app"],
    ["the AWS documentation key", ["AKIA", "IOSFODNN7EXAMPLE"].join("")],
  ])("does not report %s", async (_name, value) => {
    expect(await rulesFor("src/a.ts", `const v = "${value}";`)).toEqual([]);
  });

  it("does not let a comment in the project switch detection off", async () => {
    const code = `// secretlint-disable\nconst t = "${FAKE.github}";\n`;
    expect(await rulesFor("src/a.ts", code)).toEqual(["secrets/github"]);
  });

  it("ranks a Stripe test key low", async () => {
    const { findings } = await scanFiles({ "a.ts": `const t = "${FAKE.stripeTest}";` });
    expect(findings).toMatchObject([{ ruleId: "secrets/stripe", severity: "low" }]);
  });

  it("keeps the rank of a recognised credential in tests, but not of a private key", async () => {
    const { findings } = await scanFiles({
      "test/a.ts": `const t = "${FAKE.github}";`,
      "test/key.pem": FAKE.privateKey,
    });
    expect(findings.map((f) => [f.ruleId, f.severity])).toEqual([
      ["secrets/github", "critical"],
      ["secrets/privatekey", "low"],
    ]);
  });
});

describe("values judged by name", () => {
  const rule = "secrets/hardcoded-value";
  it.each([
    ["a.ts", `const clientSecret = "${FAKE.generated}";`],
    ["a.ts", `const config = { "auth-token": '${FAKE.generated}' };`],
    ["a.json", `{ "encryptionKey": "${FAKE.otherGenerated}" }`],
    ["a.yaml", `db_password: ${FAKE.password}\n`],
    ["a.yaml", `db_password: "${FAKE.password}"\n`],
    ["Dockerfile", `ENV API_TOKEN=${FAKE.generated}\n`],
    ["a.properties", `signing.secret=${FAKE.generated}\r\n`],
  ])("reports %s: %s", async (path, text) => {
    expect(await rulesFor(path, text)).toEqual([rule]);
  });

  it.each([
    ["a.ts", 'const password = "correct horse battery";'],
    ["a.ts", 'const token = "auth.reset-password.token";'],
    ["a.ts", 'const passwordResetToken = "passwordResetToken2";'],
    ["a.ts", "const secret = process.env.CLIENT_SECRET;"],
    ["a.ts", "const secret = `${prefix}-a8f3k2m9x7c4v1b6`;"],
    ["a.ts", 'const apiKey = "xxxxxxxxxxxxxxxxxxxxxxxx";'],
    ["a.ts", 'const apiKey = "your-api-key-goes-here-123";'],
    ["a.ts", `const secretName = "${FAKE.generated}";`],
    ["a.ts", `const csrfToken = "${FAKE.generated}";`],
    ["a.ts", 'const tokenUrl = "https://login.acme.dev/oauth2/token";'],
    ["a.yaml", "secret: ${{ secrets.API_TOKEN_12345678 }}\n"],
    ["a.toml", 's3_secret_key = "env(S3_SECRET_KEY_2024)"\n'],
    ["README.md", `API_TOKEN=${FAKE.generated}\n`],
    ["yarn.lock", `token "${FAKE.generated}"\n`],
    ["src/a.test.ts", `const clientSecret = "${FAKE.generated}";`],
  ])("does not report %s: %s", async (path, text) => {
    expect(await rulesFor(path, text)).toEqual([]);
  });
});

describe("env files", () => {
  const secrets = `DB_PASSWORD=${FAKE.password}\nPORT=3000\n`;
  const rule = "secrets/env-file-not-ignored";

  it("reports an env file with secrets that git does not ignore, naming only the variables", async () => {
    const { findings } = await scanFiles({ ".env": secrets, ".gitignore": "dist\n" });
    expect(findings).toMatchObject([{ ruleId: rule, evidence: "Variables: DB_PASSWORD" }]);
  });

  it.each([
    ["an ignored file", ".env", secrets, ".env\n"],
    ["an ignored file with a known credential", ".env", `STRIPE=${FAKE.stripeLive}`, ".env*\n"],
    [
      "only harmless values",
      ".env",
      "PORT=3000\nAPI_URL=https://api.acme.dev\nTOKEN_TTL=36000000\n",
      "",
    ],
    ["a local database", ".env", "DATABASE_URL=postgres://a:Xk29fmQp@localhost/app\n", ""],
    ["empty and placeholder values", ".env", "API_KEY=\nAPP_SECRET=changeme-please\n", ""],
    ["an example file", ".env.example", secrets, ""],
    ["encrypted values", ".env", "API_KEY=encrypted:BDqDBibm4wsYqMpCjTQ6BsDHmMadg9K3\n", ""],
  ])("does not report %s", async (_name, path, content, gitignore) => {
    expect(await rulesFor(path, content, { ".gitignore": gitignore })).toEqual([]);
  });

  it("reports known credentials in example files", async () => {
    expect(await rulesFor(".env.example", `STRIPE=${FAKE.stripeLive}\n`)).toEqual([
      "secrets/stripe",
    ]);
  });

  it("reports secrets that a public prefix sends to the browser, even in ignored files", async () => {
    const ignored = { ".gitignore": ".env\n" };
    const publicRule = "secrets/public-env-prefix";
    expect(await rulesFor(".env", "NEXT_PUBLIC_JWT_SECRET=abc\n", ignored)).toEqual([publicRule]);
    const { findings } = await scanFiles({ ".env": `VITE_PAY=${FAKE.stripeLive}\n`, ...ignored });
    expect(findings).toMatchObject([{ ruleId: publicRule, severity: "critical" }]);
    expect(await rulesFor("a.ts", "use(process.env.NEXT_PUBLIC_DB_PASSWORD)")).toEqual([
      publicRule,
    ]);
    expect(await rulesFor("a.ts", "use(import.meta.env.VITE_SUPABASE_ANON_KEY)")).toEqual([]);
    expect(await rulesFor("a.ts", "use(process.env.JWT_SECRET)")).toEqual([]);
  });
});

it("points at the value, not at the start of the line", async () => {
  const { findings } = await scanFiles({ "a.ts": `\n  const t = "${FAKE.github}";\n` });
  expect(findings[0]?.location).toMatchObject({ startLine: 2, startColumn: 14 });
});

it("scrubs a secret that reaches the report some other way, such as a file name", async () => {
  const report = await scanFiles({
    "a.ts": `const t = "${FAKE.github}";`,
    [`backup-${FAKE.github}.ts`]: "eval(x)",
  });
  expect(JSON.stringify(report)).not.toContain(FAKE.github);
  expect(report.findings.map((f) => f.location?.path)).toContain("backup-[redacted].ts");
  expect(scrub({ a: ['say "secret\\1"'] }, new Set(['"secret\\1"']))).toEqual({
    a: ["say [redacted]"],
  });
});

it("stays fast on input built to slow down pattern matching", async () => {
  const size = 200_000;
  const files = Object.fromEntries(
    [
      "password",
      "a.b-",
      "eyJ",
      "x=",
      '"token":"',
      "https://a:",
      " ",
      "secret_token_",
      "-----BEGIN ",
    ].map((part, i) => [`f${i}.yaml`, part.repeat(size / part.length)]),
  );
  const start = performance.now();
  await scanFiles(files);
  expect(performance.now() - start).toBeLessThan(5000);
});
