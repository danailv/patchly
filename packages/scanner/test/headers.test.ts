import { expect, it } from "vitest";
import { scanFiles } from "./support.ts";

const app = (dependencies: Record<string, string>) => JSON.stringify({ dependencies });
const missing = async (files: Record<string, string>) =>
  (await scanFiles(files)).findings.map((f) => `${f.location?.path ?? ""} ${f.evidence ?? ""}`);

it("lists the headers that no file sets, per app", async () => {
  expect(
    await missing({
      "package.json": app({}),
      "apps/api/package.json": app({ express: "5" }),
      "apps/api/a.js": "res.setHeader('x-content-type-options', 'nosniff')",
      "apps/web/package.json": app({ next: "16" }),
      "apps/web/next.config.js": "key: 'Content-Security-Policy', value: `frame-ancestors 'none'`",
      "vercel.json": '{ "key": "Strict-Transport-Security" }',
    }),
  ).toEqual([
    "apps/api/package.json Not found: Content-Security-Policy, X-Frame-Options",
    "apps/web/package.json Not found: X-Content-Type-Options",
  ]);
});

it("leaves out apps that are only tests or examples", async () => {
  const files = {
    "examples/a/package.json": app({ next: "16" }),
    "test/b/package.json": app({ koa: "3" }),
  };
  expect(await missing(files)).toEqual([]);
});

it("accepts packages that set the headers", async () => {
  expect(await missing({ "package.json": app({ express: "5", helmet: "8" }) })).toEqual([]);
});

it("says that it did not run without a web framework", async () => {
  const { coverage } = await scanFiles({ "package.json": app({ lodash: "4" }) });
  expect(coverage.checks.find((c) => c.id === "headers")).toMatchObject({
    status: "not-applicable",
  });
});
