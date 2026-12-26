import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { createProject } from "../../../tests/support/project.ts";
import { findRange, selectAdvisories } from "../src/dependencies/advisory.ts";
import type { DependencyOptions } from "../src/dependencies/dependencies-detector.ts";
import type { Advisory } from "../src/dependencies/osv.ts";
import { scan } from "../src/index.ts";

const record = async (id: string) =>
  JSON.parse(
    await readFile(new URL(`../../../tests/fixtures/osv/${id}.json`, import.meta.url), "utf8"),
  ) as Record<string, unknown>;
const LODASH = "GHSA-35jh-r3h4-6jhm";

interface Query {
  package: { ecosystem: string; name: string };
  version: string;
  page_token?: string;
}

/** Plays the part of OSV.dev and records everything that is sent to it. */
function fakeOsv(vulnerable: Record<string, string[]>, records: Record<string, unknown> = {}) {
  const requests: { url: string; init: RequestInit }[] = [];
  const queries: Query[] = [];
  const fetch: DependencyOptions["fetch"] = async (url, init) => {
    requests.push({ url, init });
    if (url === "https://api.osv.dev/v1/querybatch") {
      const body = JSON.parse(init.body as string) as { queries: Query[] };
      queries.push(...body.queries);
      const results = body.queries.map((q) => {
        const ids = vulnerable[`${q.package.name}@${q.version}`];
        return ids ? { vulns: ids.map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) } : {};
      });
      return Response.json({ results });
    }
    const id = url.replace("https://api.osv.dev/v1/vulns/", "");
    return Response.json(records[id] ?? (await record(id)));
  };
  return { fetch, requests, queries };
}

const npmProject = (packages: Record<string, object>, extra: Record<string, string> = {}) => {
  const dependencies = Object.fromEntries(Object.keys(packages).map((name) => [name, "*"]));
  return {
    "package.json": JSON.stringify({ name: "secret-project-name", dependencies }),
    "package-lock.json": JSON.stringify(
      {
        lockfileVersion: 3,
        packages: {
          "": { dependencies },
          ...Object.fromEntries(Object.entries(packages).map(([k, v]) => [`node_modules/${k}`, v])),
        },
      },
      null,
      2,
    ),
    ...extra,
  };
};

async function check(
  files: Record<string, string>,
  dependencies: Partial<DependencyOptions>,
  options: { offline?: boolean } = {},
) {
  const root = await createProject(files);
  const report = await scan(root, {
    toolVersion: "0.0.0",
    dependencies: { retryDelaysMs: [0, 0], ...dependencies },
    ...options,
  });
  return {
    findings: report.findings.filter((f) => f.category === "dependencies"),
    check: report.coverage.checks.find((c) => c.id === "dependencies"),
    report,
  };
}

const lodash = { lodash: { version: "4.17.20" } };

describe("results", () => {
  it("reports exactly what the advisory says", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    const { findings, check: status } = await check(npmProject(lodash), osv);
    expect(status).toMatchObject({ status: "completed" });
    expect(findings).toMatchObject([
      {
        ruleId: "deps/known-vulnerability",
        title: "lodash 4.17.20: Command Injection in lodash",
        severity: "high",
        status: "confirmed",
        location: { path: "package-lock.json", startLine: 9 },
        dependency: {
          name: "lodash",
          installedVersion: "4.17.20",
          relationship: "direct",
          vulnerableRange: "<4.17.21",
          fixedVersion: "4.17.21",
          advisoryId: LODASH,
          aliases: ["CVE-2021-23337"],
          source: { url: `https://osv.dev/vulnerability/${LODASH}` },
        },
      },
    ]);
  });

  it("reports nothing that the database did not report", async () => {
    const { findings, check: status } = await check(npmProject(lodash), fakeOsv({}));
    expect(findings).toEqual([]);
    expect(status?.status).toBe("completed");
  });

  it("does not guess a missing severity, range or fix", async () => {
    const records = { "GHSA-x": { id: "GHSA-x", affected: [] } };
    const { findings } = await check(
      npmProject(lodash),
      fakeOsv({ "lodash@4.17.20": ["GHSA-x"] }, records),
    );
    expect(findings).toMatchObject([
      {
        severity: "medium",
        severityNote: expect.stringContaining("gives no severity") as string,
        dependency: { vulnerableRange: null, fixedVersion: null },
        remediation: expect.stringContaining("no fixed version") as string,
      },
    ]);
  });

  it("ranks malicious packages as critical and advises replacing credentials", async () => {
    const records = { "MAL-2026-1": { id: "MAL-2026-1", summary: "Malicious code in evil (npm)" } };
    const osv = fakeOsv({ "evil@1.0.0": ["MAL-2026-1"] }, records);
    const { findings } = await check(npmProject({ evil: { version: "1.0.0" } }), osv);
    expect(findings).toMatchObject([{ ruleId: "deps/malicious-package", severity: "critical" }]);
    expect(findings[0]?.remediation).toContain("credential");
  });

  it("follows pages and splits large projects into several requests", async () => {
    const many = Object.fromEntries(
      Array.from({ length: 1200 }, (_, i) => [`p${i}`, { version: "1.0.0" }]),
    );
    const osv = fakeOsv({});
    const paged: DependencyOptions["fetch"] = async (url, init) => {
      const { queries } = JSON.parse(init.body as string) as { queries: Query[] };
      if (queries[0]?.page_token) {
        return Response.json({ results: queries.map(() => ({ vulns: [{ id: LODASH }] })) });
      }
      const results = queries.map((q) => (q.package.name === "p7" ? { next_page_token: "t" } : {}));
      await osv.fetch(url, init);
      return Response.json({ results });
    };
    const { findings } = await check(npmProject(many), {
      fetch: (url, init) => (url.endsWith("querybatch") ? paged(url, init) : osv.fetch(url, init)),
    });
    expect(osv.queries).toHaveLength(1200);
    expect(osv.requests.filter((r) => r.url.endsWith("querybatch"))).toHaveLength(3);
    expect(findings.map((f) => f.dependency?.name)).toEqual(["p7"]);
  });
});

describe("privacy", () => {
  it("sends names and versions of public packages and nothing else", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    await check(npmProject(lodash, { "src/private.ts": "const internal = 1;" }), osv);
    expect(osv.requests.map((r) => [r.url, r.init.method, r.init.headers, r.init.body])).toEqual([
      [
        "https://api.osv.dev/v1/querybatch",
        "POST",
        { "content-type": "application/json" },
        '{"queries":[{"package":{"ecosystem":"npm","name":"lodash"},"version":"4.17.20"}]}',
      ],
      [`https://api.osv.dev/v1/vulns/${LODASH}`, undefined, undefined, undefined],
    ]);
  });

  const mixed = {
    ...lodash,
    "@acme/ui": { version: "1.0.0" },
    internal: { version: "1.0.0", resolved: "https://npm.acme.dev/internal.tgz" },
    fork: { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/fork.git#abc" },
    folder: { version: "1.0.0", resolved: "file:../folder.tgz" },
    linked: { resolved: "packages/linked", link: true },
  };
  const names = async (files: Record<string, string>, options: Partial<DependencyOptions> = {}) => {
    const osv = fakeOsv({});
    const result = await check(files, { ...options, fetch: osv.fetch });
    return { sent: osv.queries.map((q) => q.package.name).sort(), check: result.check };
  };

  it("does not send packages from other registries, git or folders, and says so", async () => {
    const result = await names(
      npmProject(mixed, { ".npmrc": "@acme:registry=https://npm.acme.dev\n" }),
    );
    expect(result.sent).toEqual(["lodash"]);
    expect(result.check).toMatchObject({
      status: "partial",
      reason: expect.stringMatching(/^3 packages were not looked up/) as string,
    });
  });

  it("reads registry settings of Yarn, and of ignored files", async () => {
    const yarn = "npmScopes:\n  acme:\n    npmRegistryServer: https://npm.acme.dev\n";
    expect((await names(npmProject(mixed, { ".yarnrc.yml": yarn }))).sent).toEqual(["lodash"]);
    const ignored = {
      ".gitignore": ".npmrc\n",
      ".npmrc": "@acme:registry = https://npm.acme.dev\n",
    };
    expect((await names(npmProject(mixed, ignored))).sent).toEqual(["lodash"]);
  });

  it("sends nothing when all packages come from a company registry, unless asked to", async () => {
    const files = npmProject(lodash, { ".npmrc": "registry=https://npm.acme.dev/\n" });
    expect((await names(files)).sent).toEqual([]);
    expect((await names(files, { includePrivateRegistries: true })).sent).toEqual(["lodash"]);
  });

  it("does not send excluded packages", async () => {
    const files = npmProject({
      ...lodash,
      "@acme/ui": { version: "1.0.0" },
      "acme-x": { version: "1.0.0" },
    });
    expect((await names(files, { excludePackages: ["@acme/*", "acme-x"] })).sent).toEqual([
      "lodash",
    ]);
  });

  it("uses no network in offline mode", async () => {
    const osv = fakeOsv({});
    const { check: status } = await check(npmProject(lodash), osv, { offline: true });
    expect(osv.requests).toEqual([]);
    expect(status).toMatchObject({
      status: "skipped",
      reason: expect.stringContaining("Offline") as string,
    });
  });
});

describe("when something is missing", () => {
  it("never guesses versions without a lockfile", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    const files = { "package.json": JSON.stringify({ dependencies: { lodash: "4.17.20" } }) };
    const { findings, check: status } = await check(files, osv);
    expect(findings).toEqual([]);
    expect(osv.requests).toEqual([]);
    expect(status).toMatchObject({
      status: "skipped",
      reason: expect.stringContaining("No lockfile") as string,
    });
  });

  it("checks the readable lockfiles and names the others", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    const files = npmProject(lodash, { "old/pnpm-lock.yaml": "lockfileVersion: 5.4\n" });
    const { findings, check: status, report } = await check(files, osv);
    expect(findings).toHaveLength(1);
    expect(status).toMatchObject({ status: "partial" });
    expect(report.diagnostics).toMatchObject([{ path: "old/pnpm-lock.yaml" }]);
  });

  const failures: [string, () => Promise<Response>, string, number][] = [
    ["no connection", () => Promise.reject(new TypeError("fetch failed")), "connection failed", 3],
    ["a server error", () => Promise.resolve(new Response("", { status: 503 })), "status 503", 3],
    [
      "a rejected request",
      () => Promise.resolve(new Response("", { status: 400 })),
      "status 400",
      1,
    ],
    [
      "an unexpected answer",
      () => Promise.resolve(Response.json({ x: 1 })),
      "unexpected format",
      1,
    ],
    ["too few answers", () => Promise.resolve(Response.json({ results: [] })), "incomplete", 1],
    [
      "a timeout",
      () => Promise.reject(new DOMException("timed out", "TimeoutError")),
      "did not answer in time",
      3,
    ],
  ];
  it.each(failures)(
    "reports %s and keeps the other results",
    async (_name, fetch, reason, attempts) => {
      let calls = 0;
      const {
        findings,
        check: status,
        report,
      } = await check(npmProject(lodash, { "a.js": "eval(x)" }), {
        fetch: () => {
          calls++;
          return fetch();
        },
      });
      expect(calls).toBe(attempts);
      expect(findings).toEqual([]);
      expect(status).toMatchObject({
        status: "failed",
        reason: expect.stringContaining(reason) as string,
      });
      expect(report.findings.map((f) => f.ruleId)).toEqual(["code/dynamic-execution"]);
    },
  );

  it("recovers from a temporary error", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    let isFirst = true;
    const { findings } = await check(npmProject(lodash), {
      fetch: (url, init) => {
        if (!isFirst) return osv.fetch(url, init);
        isFirst = false;
        return Promise.resolve(new Response("", { status: 429 }));
      },
    });
    expect(findings).toHaveLength(1);
  });
});

describe("version ranges", () => {
  const advisory = (events: object[], id = "GHSA-1", rest: object = {}): Advisory => ({
    id,
    aliases: [],
    affected: [
      {
        package: { ecosystem: "npm", name: "a" },
        ranges: [{ type: "SEMVER", events }],
        versions: [],
      },
    ],
    ...rest,
  });
  const twoLines = advisory([
    { introduced: "0" },
    { fixed: "1.2.3" },
    { introduced: "2.0.0" },
    { fixed: "2.0.5" },
  ]);

  it.each([
    [twoLines, "1.0.0", { range: "<1.2.3", fixed: "1.2.3" }],
    [twoLines, "1.2.3", null],
    [twoLines, "2.0.4", { range: ">=2.0.0 <2.0.5", fixed: "2.0.5" }],
    [
      advisory([{ introduced: "1.0.0" }, { last_affected: "1.5.0" }]),
      "1.5.0",
      { range: ">=1.0.0 <=1.5.0", fixed: null },
    ],
    [advisory([{ introduced: "0" }]), "9.0.0", { range: "all versions", fixed: null }],
    [
      advisory([{ fixed: "3.0.0" }, { introduced: "3.0.0-beta.1" }]),
      "3.0.0-beta.2",
      { range: ">=3.0.0-beta.1 <3.0.0", fixed: "3.0.0" },
    ],
  ])("case %#", (value, version, expected) => {
    expect(findRange(value, "a", version)).toEqual(expected);
  });

  it("ignores ranges of other packages in the same advisory", () => {
    expect(findRange(twoLines, "b", "1.0.0")).toBeNull();
  });

  it("drops withdrawn advisories and duplicates of the same problem", () => {
    const selected = selectAdvisories([
      advisory([], "CVE-1", { aliases: ["GHSA-1"] }),
      advisory([], "GHSA-1", { aliases: ["CVE-1"] }),
      advisory([], "GHSA-2", { withdrawn: "2026-01-01T00:00:00Z" }),
      advisory([], "GHSA-3"),
    ]);
    expect(selected.map((a) => a.id)).toEqual(["GHSA-1", "GHSA-3"]);
  });
});

describe("unusual projects", () => {
  it("does not confuse a file name with a built-in property", async () => {
    const osv = fakeOsv({ "lodash@4.17.20": [LODASH] });
    const files = npmProject(lodash, { constructor: "x", "src/toString": "x" });
    const { findings, check: status } = await check(files, osv);
    expect(status?.status).toBe("completed");
    expect(findings).toHaveLength(1);
  });

  it.each([
    ["an old format", "lockfileVersion: 5.4\n"],
    ["too much alias expansion", aliasBomb()],
  ])("fails when the only lockfile has %s", async (_name, lockfile) => {
    const osv = fakeOsv({});
    const files = { "package.json": "{}", "pnpm-lock.yaml": lockfile };
    const { check: status, report } = await check(files, osv);
    expect(status).toMatchObject({
      status: "failed",
      reason: "No lockfile could be read, so dependencies were not checked.",
    });
    expect(report.diagnostics).toMatchObject([{ path: "pnpm-lock.yaml" }]);
    expect(osv.requests).toEqual([]);
  });

  it.each([
    ["scope: address", 'registries:\n  "@acme": https://npm.acme.example/\n'],
    ["address: scopes", 'registries:\n  "https://npm.acme.example/":\n    scopes: ["@acme"]\n'],
  ])("reads private scopes from pnpm-workspace.yaml (%s)", async (_name, workspace) => {
    const osv = fakeOsv({});
    const packages = { ...lodash, "@acme/billing": { version: "1.0.0" } };
    await check(npmProject(packages, { "pnpm-workspace.yaml": workspace }), osv);
    expect(osv.queries.map((q) => q.package.name)).toEqual(["lodash"]);
  });

  it.each(["registry: https://mirror.example/", "registries:\n  default: https://mirror.example/"])(
    "reads a private default registry from pnpm-workspace.yaml: %s",
    async (workspace) => {
      const osv = fakeOsv({});
      await check(npmProject(lodash, { "pnpm-workspace.yaml": workspace }), osv);
      expect(osv.queries).toEqual([]);
    },
  );
});

function aliasBomb(): string {
  const level = (i: number) =>
    `a${i}: &a${i} [${Array(9)
      .fill(`*a${i - 1}`)
      .join(",")}]`;
  const levels = Array.from({ length: 8 }, (_, i) => level(i + 1));
  return ["lockfileVersion: '9.0'", "a0: &a0 [x,x,x,x,x,x,x,x,x]", ...levels].join("\n");
}
