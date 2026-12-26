import { describe, expect, it } from "vitest";
import { createProject } from "../../../tests/support/project.ts";
import { scan } from "../src/index.ts";
import { scanFiles } from "./support.ts";

const check = (code: string, path = "src/app.tsx") => scanFiles({ [path]: code });
const rules = async (code: string, path?: string) =>
  (await check(code, path)).findings.map((f) => f.ruleId);

const cases: Record<string, { bad: string[]; good: string[] }> = {
  "code/dynamic-execution": {
    bad: [
      "eval(input)",
      "window.eval(`run(${input})`)",
      "new Function('a', body)",
      "Function(body)()",
      "globalThis['eval'](input)",
    ],
    good: [
      "eval('1 + 1')",
      "new Function('return 1')",
      "model.eval(input)",
      "// eval(input)",
      "const text = 'eval(input)'",
      "evaluate(input)",
    ],
  },
  "code/unsanitized-html": {
    bad: [
      "const a = <div dangerouslySetInnerHTML={{ __html: post.body }} />",
      "const a = <div dangerouslySetInnerHTML={html} />",
      "element.innerHTML = value",
      "element.innerHTML = `<b>${name}</b>`",
      "element['outerHTML'] = value",
    ],
    good: [
      "const a = <div dangerouslySetInnerHTML={{ __html: '<b>fixed</b>' }} />",
      "const a = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />",
      "element.innerHTML = ''",
      "element.innerHTML = open ? '<b>a</b>' : '<i>b</i>'",
      "element.textContent = value",
      "const html = element.innerHTML",
    ],
  },
  "config/tls-verification-disabled": {
    bad: [
      "new Agent({ rejectUnauthorized: false })",
      "tls.connect({ 'rejectUnauthorized': false })",
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'",
      "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0",
    ],
    good: [
      "new Agent({ rejectUnauthorized: true })",
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1'",
      "const off = process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0'",
    ],
  },
  "code/command-injection": {
    bad: [
      "import { exec } from 'child_process'; exec(`ls ${dir}`)",
      "const cp = require('node:child_process'); cp.execSync('ls ' + dir)",
    ],
    good: [
      "import { exec } from 'child_process'; exec('ls -la')",
      "import { execFile } from 'child_process'; execFile('ls', [dir])",
      "import cp from 'child_process'; pattern.exec(`a ${b}`)",
      "exec(`ls ${dir}`)",
    ],
  },
  "code/sql-injection": {
    bad: [
      "db.query(`SELECT * FROM users WHERE id = ${id}`)",
      "db.query('DELETE FROM users WHERE id = ' + id)",
      "prisma.$queryRawUnsafe(`UPDATE users SET name = '${name}'`)",
    ],
    good: [
      "db.query('SELECT * FROM users WHERE id = $1', [id])",
      "db.query(sql`SELECT * FROM users WHERE id = ${id}`)",
      "prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`",
      "router.query(`/select/${id}/from`)",
      "log.info(`SELECT * FROM users WHERE id = ${id}`)",
    ],
  },
  "config/cors-any-origin-with-credentials": {
    bad: [
      "cors({ origin: true, credentials: true })",
      "app.enableCors({ origin: (o, cb) => cb(null, true), credentials: true })",
      "cors({ origin: function (o, cb) { cb(null, true); }, credentials: true })",
      "res.setHeader('Access-Control-Allow-Origin', req.headers.origin); res.setHeader('Access-Control-Allow-Credentials', 'true')",
    ],
    good: [
      "cors({ origin: ['https://a.dev'], credentials: true })",
      "cors({ origin: true })",
      "cors({ origin: (o, cb) => cb(null, allowed.has(o)), credentials: true })",
      "cors({ origin: (o, cb) => { if (!allowed.has(o)) return cb(new Error()); cb(null, true); }, credentials: true })",
    ],
  },
  "config/cors-any-origin": {
    bad: [
      "app.use(cors())",
      "app.use(cors({ origin: '*' }))",
      "res.setHeader('Access-Control-Allow-Origin', '*')",
      "const h = { 'Access-Control-Allow-Origin': '*' }",
      "const h = [{ key: 'Access-Control-Allow-Origin', value: '*' }]",
    ],
    good: ["app.use(cors({ origin: 'https://a.dev' }))", "app.use(cors(options))"],
  },
  "auth/hardcoded-signing-secret": {
    bad: [
      "jwt.sign(user, 'shhhh')",
      "jwt.verify(token, `shhhh`)",
      "app.use(session({ secret: 'keyboard cat' }))",
      "const secret = process.env.JWT_SECRET || 'dev'",
      "const secret = process.env.JWT_SECRET ?? 'dev'",
    ],
    good: [
      "jwt.sign(user, process.env.JWT_SECRET)",
      "app.use(session({ secret: config.secret }))",
      "const port = process.env.PORT || '3000'",
      "const secret = process.env.JWT_SECRET || ''",
    ],
  },
  "auth/jwt-verification-weakened": {
    bad: [
      "jwt.verify(token, key, { algorithms: ['HS256', 'none'] })",
      "jwt.verify(token, key, { ignoreExpiration: true })",
    ],
    good: ["jwt.verify(token, key, { algorithms: ['HS256'] })", "jwt.verify(token, key)"],
  },
  "auth/insecure-cookie": {
    bad: [
      "res.cookie('theme', v, { httpOnly: false })",
      "const o = { cookie: { httpOnly: true, secure: false } }",
      "res.cookie('session', id)",
      "res.cookie('access_token', t, { maxAge: 1000 })",
    ],
    good: [
      "res.cookie('session', id, { httpOnly: true, secure: true })",
      "res.cookie('theme', v)",
      "res.cookie('csrfToken', v)",
      "res.cookie('session', id, options)",
      "res.cookie('session', id, { ...defaults, maxAge: 1 })",
      "mailer({ port: 587, secure: false })",
    ],
  },
};

describe.each(Object.entries(cases))("%s", (rule, { bad, good }) => {
  it.each(bad)("reports: %s", async (code) => {
    expect(await rules(code)).toEqual([rule]);
  });
  it.each(good)("does not report: %s", async (code) => {
    expect(await rules(code)).toEqual([]);
  });
});

describe("code detector", () => {
  it("gives the exact position, with CRLF line ends and wide characters", async () => {
    const report = await check("// 😀\r\n\r\nconst x = 1; eval(input);\r\n");
    expect(report.findings[0]?.location).toEqual({
      path: "src/app.tsx",
      startLine: 3,
      startColumn: 14,
      endLine: 3,
      endColumn: 25,
    });
  });

  it.each(["a.js", "a.mjs", "a.cjs", "a.jsx", "a.ts", "a.mts", "a.cts", "a.tsx"])(
    "parses %s",
    async (path) => {
      const report = await check("export const run = (x) => eval(x);", path);
      expect(report.findings).toHaveLength(1);
    },
  );

  it("parses TypeScript syntax and Flow annotations", async () => {
    expect(await rules("const a = <T,>(x: T) => eval(x as string);", "a.ts")).toHaveLength(1);
    expect(await rules("// @flow\nconst a = (x: string) => eval(x);", "a.js")).toHaveLength(1);
  });

  it("ranks findings in test code low and says why", async () => {
    const report = await check("eval(input)", "src/app.test.ts");
    expect(report.findings).toMatchObject([
      { severity: "low", severityNote: expect.stringContaining("test code") as string },
    ]);
  });

  it("says which files it could not analyse", async () => {
    const root = await createProject({
      "broken.ts": "const = = {{{ eval(x)",
      "lib.min.js": "eval(x)",
      "ok.ts": "",
    });
    const report = await scan(root, { toolVersion: "0.0.0" });
    expect(report.coverage.checks.find((c) => c.id === "code")).toMatchObject({
      status: "partial",
      reason: expect.stringContaining("1 looked minified") as string,
    });
    expect(report.diagnostics).toMatchObject([{ path: "broken.ts" }]);
  });

  it.each([
    ["brackets", `${"[".repeat(50_000)}${"]".repeat(50_000)}`],
    ["a long sum", `db.query("a"${"+x".repeat(50_000)})`],
    ["a long chain", `x${".a()".repeat(50_000)}`],
  ])("survives extreme nesting: %s", async (_name, code) => {
    const report = await scanFiles({ "deep.js": code, "normal.js": "eval(x)" });
    expect(report.coverage.checks.map((c) => c.status)).not.toContain("failed");
    expect(report.findings.map((f) => f.location?.path)).toEqual(["normal.js"]);
  });
});

it("keeps other results when a check crashes, without repeating the error message", async () => {
  const root = await createProject({ "a.ts": "" });
  const report = await scan(root, {
    toolVersion: "0.0.0",
    detectors: [
      { id: "bad", name: "Bad", run: () => Promise.reject(new TypeError("password is hunter2")) },
      {
        id: "good",
        name: "Good",
        run: () => Promise.resolve({ findings: [], status: "completed" }),
      },
    ],
  });
  expect(report.coverage.checks.map((c) => c.status)).toEqual(["failed", "completed"]);
  expect(JSON.stringify(report)).toContain("TypeError");
  expect(JSON.stringify(report)).not.toContain("hunter2");
});

it("only treats a top-level integration folder as tests", async () => {
  const code = "eval(input)";
  const { findings } = await scanFiles({ "integration/a.js": code, "src/integration/b.js": code });
  expect(findings.map((f) => [f.location?.path, f.severity])).toEqual([
    ["src/integration/b.js", "high"],
    ["integration/a.js", "low"],
  ]);
});
