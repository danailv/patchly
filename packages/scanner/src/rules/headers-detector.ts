import type { Detector, FindingDraft } from "../detector.ts";
import { createFinding, isExamplePath, isTestPath, type RuleInfo } from "./rule.ts";

export const missingHeaders: RuleInfo = {
  ruleId: "config/missing-security-headers",
  title: "Security headers are not set in the project",
  category: "configuration",
  severity: "low",
  confidence: "medium",
  status: "potential",
  description:
    "No file in this app sets the headers listed here. They may still be added elsewhere, such as by a CDN, proxy or hosting provider.",
  impact:
    "These headers tell browsers to block common attacks, such as injected scripts and clickjacking. Without them, another mistake does more damage.",
  remediation:
    "In Express, add the helmet package. In Next.js, set headers in next.config. Then check the live site's response headers.",
  references: [
    {
      title: "OWASP: HTTP security headers",
      url: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    },
  ],
};

const FRAMEWORKS = ["next", "express", "fastify", "koa", "@nestjs/core", "hono"];
/** Packages that set all of the headers below by default. */
const HEADER_PACKAGES = [
  "helmet",
  "@fastify/helmet",
  "koa-helmet",
  "next-secure-headers",
  "@nosecone/next",
];
const HEADERS = [
  "Content-Security-Policy",
  "Strict-Transport-Security",
  "X-Content-Type-Options",
  "X-Frame-Options",
];
const MAY_SET_HEADERS =
  /\.(?:[cm]?[jt]sx?|json|toml|ya?ml|conf)$|(?:^|\/)(?:_headers|Caddyfile|\.htaccess|nginx[^/]*)$/;

/** Works out whether each web app in the project sets the common security headers. */
export const headersDetector: Detector = {
  id: "headers",
  name: "Security headers",
  async run({ files, manifests }) {
    const apps = manifests.filter(
      (m) =>
        FRAMEWORKS.some((f) => f in m.dependencies) &&
        // Nobody deploys these, and a repository can have dozens.
        !isTestPath(m.path) &&
        !isExamplePath(m.path),
    );
    if (apps.length === 0) {
      return {
        findings: [],
        status: "not-applicable",
        reason:
          "No app with a supported web framework found (Next.js, Express, Fastify, Koa, NestJS or Hono). Tests and examples do not count.",
      };
    }

    const setBy = new Map<string, string[]>(HEADERS.map((h) => [h, []]));
    for (const file of files) {
      if (!MAY_SET_HEADERS.test(file.path) || isTestPath(file.path)) continue;
      if (/lock\.(?:json|yaml)$/.test(file.name)) continue;
      const text = (await file.read())?.toLowerCase();
      if (!text) continue;
      for (const [header, paths] of setBy) {
        if (text.includes(header.toLowerCase())) paths.push(file.path);
      }
      if (text.includes("frame-ancestors")) setBy.get("X-Frame-Options")?.push(file.path);
    }

    const directories = manifests.map((m) => m.path.slice(0, -"package.json".length));
    const findings: FindingDraft[] = [];
    for (const app of apps) {
      const all = { ...app.dependencies, ...app.devDependencies };
      if (HEADER_PACKAGES.some((p) => p in all)) continue;
      const directory = app.path.slice(0, -"package.json".length);
      // Files of other packages in a monorepo do not count, unless they are in the root package.
      const nested = directories.filter((d) => d !== directory && d.startsWith(directory));
      const appliesTo = (path: string) =>
        (path.startsWith(directory) && !nested.some((d) => path.startsWith(d))) ||
        !directories.some((d) => d !== "" && path.startsWith(d));
      const missing = HEADERS.filter((h) => !setBy.get(h)?.some(appliesTo));
      if (missing.length === 0) continue;
      const evidence = `Not found: ${missing.join(", ")}`;
      findings.push(createFinding(missingHeaders, { path: app.path }, { evidence }));
    }
    return { findings, status: "completed" };
  },
};
