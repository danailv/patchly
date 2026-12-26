import { z } from "zod";
import { SEVERITIES } from "./severity.ts";

/**
 * The report format. Reports are exchanged as files, so anything reading one
 * must treat it as untrusted input and parse it with `parseReport`.
 *
 * Bump SCHEMA_VERSION on any change that would make an older reader misread a report.
 */
export const SCHEMA_VERSION = 1;

export const CATEGORIES = [
  "secrets",
  "dependencies",
  "configuration",
  "authentication",
  "supabase",
  "code",
] as const;
export type Category = (typeof CATEGORIES)[number];

export const CONFIDENCES = ["high", "medium", "low"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

/**
 * confirmed: the reported fact is directly visible in the scanned files.
 * potential: it depends on something static analysis cannot see.
 * Neither says that a problem is exploitable.
 */
export const FINDING_STATUSES = ["confirmed", "potential"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

/**
 * not-applicable: the project has nothing for this check to look at.
 * skipped: there was something to check, but the check did not run.
 */
export const CHECK_STATUSES = [
  "completed",
  "partial",
  "not-applicable",
  "skipped",
  "failed",
] as const;
export type CheckStatus = (typeof CHECK_STATUSES)[number];

const text = z.string().min(1);
const count = z.int().nonnegative();
const position = z.int().positive();

/** Relative to the project root, with forward slashes, never leaving the root. */
const relativePath = text.refine(
  (path) => !path.startsWith("/") && !path.split("/").includes(".."),
  "must be a path inside the project",
);

const httpsUrl = z.url({ protocol: /^https$/ });

export const locationSchema = z
  .strictObject({
    path: relativePath,
    startLine: position.optional(),
    startColumn: position.optional(),
    endLine: position.optional(),
    endColumn: position.optional(),
  })
  .refine((l) => l.startLine !== undefined || l.startColumn === undefined, {
    error: "a column needs a line",
  })
  .refine((l) => l.endLine === undefined || (l.startLine ?? Infinity) <= l.endLine, {
    error: "endLine must not come before startLine",
  });
export type Location = z.infer<typeof locationSchema>;

export const referenceSchema = z.strictObject({ title: text, url: httpsUrl });
export type Reference = z.infer<typeof referenceSchema>;

export const dependencySchema = z.strictObject({
  name: text,
  installedVersion: text,
  packageManager: z.enum(["npm", "pnpm", "yarn"]),
  relationship: z.enum(["direct", "transitive", "unknown"]),
  /** null when the source does not state it. Never guessed. */
  vulnerableRange: text.nullable(),
  /** null when the source lists no fixed version. */
  fixedVersion: text.nullable(),
  advisoryId: text,
  aliases: z.array(text),
  source: referenceSchema,
});
export type DependencyDetails = z.infer<typeof dependencySchema>;

export const findingSchema = z
  .strictObject({
    /** Stable between scans. Derived from rule and location, never from a secret's value. */
    id: text,
    ruleId: text,
    title: text,
    category: z.enum(CATEGORIES),
    severity: z.enum(SEVERITIES),
    /** Set when severity did not come from the rule itself. */
    severityNote: text.optional(),
    confidence: z.enum(CONFIDENCES),
    status: z.enum(FINDING_STATUSES),
    description: text,
    impact: text,
    remediation: text,
    location: locationSchema.optional(),
    /** Already redacted. */
    evidence: text.optional(),
    references: z.array(referenceSchema),
    dependency: dependencySchema.optional(),
  })
  .refine((f) => (f.category === "dependencies") === (f.dependency !== undefined), {
    error: "dependency details must be present exactly when the category is dependencies",
    path: ["dependency"],
  });
export type Finding = z.infer<typeof findingSchema>;

export const checkSchema = z
  .strictObject({
    id: text,
    name: text,
    status: z.enum(CHECK_STATUSES),
    /** Why the check did not fully run. */
    reason: text.optional(),
  })
  .refine((c) => c.status === "completed" || c.reason !== undefined, {
    error: "a check that did not complete must say why",
    path: ["reason"],
  });
export type Check = z.infer<typeof checkSchema>;

export const diagnosticSchema = z.strictObject({
  level: z.enum(["warning", "error"]),
  message: text,
  path: relativePath.optional(),
});
export type Diagnostic = z.infer<typeof diagnosticSchema>;

export const summarySchema = z.strictObject({
  total: count,
  bySeverity: z.strictObject({
    critical: count,
    high: count,
    medium: count,
    low: count,
    info: count,
  }),
  byCategory: z.strictObject({
    secrets: count,
    dependencies: count,
    configuration: count,
    authentication: count,
    supabase: count,
    code: count,
  }),
});
export type Summary = z.infer<typeof summarySchema>;

export const projectSchema = z.strictObject({
  name: text.nullable(),
  types: z.array(text),
  packageManagers: z.array(z.enum(["npm", "pnpm", "yarn"])),
});
export type Project = z.infer<typeof projectSchema>;

export const reportSchema = z
  .strictObject({
    schemaVersion: z.literal(SCHEMA_VERSION),
    tool: z.strictObject({ name: text, version: text }),
    scan: z.strictObject({
      startedAt: z.iso.datetime(),
      durationMs: count,
      offline: z.boolean(),
    }),
    project: projectSchema,
    summary: summarySchema,
    findings: z.array(findingSchema),
    coverage: z.strictObject({
      filesScanned: count,
      filesSkipped: z.array(z.strictObject({ reason: text, count: position })),
      checks: z.array(checkSchema),
    }),
    /** Findings hidden by the project's ignore settings. */
    suppressedCount: count,
    diagnostics: z.array(diagnosticSchema),
    disclaimer: text,
  })
  .superRefine((report, ctx) => {
    // Zod has already put the keys in schema order, which summarize() also uses.
    if (JSON.stringify(summarize(report.findings)) !== JSON.stringify(report.summary)) {
      ctx.addIssue({
        code: "custom",
        message: "summary does not match the findings",
        path: ["summary"],
      });
    }
    if (new Set(report.findings.map((f) => f.id)).size !== report.findings.length) {
      ctx.addIssue({ code: "custom", message: "finding ids must be unique", path: ["findings"] });
    }
  });
export type Report = z.infer<typeof reportSchema>;

export function summarize(findings: readonly Pick<Finding, "severity" | "category">[]): Summary {
  const summary: Summary = {
    total: findings.length,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    byCategory: {
      secrets: 0,
      dependencies: 0,
      configuration: 0,
      authentication: 0,
      supabase: 0,
      code: 0,
    },
  };
  for (const finding of findings) {
    summary.bySeverity[finding.severity]++;
    summary.byCategory[finding.category]++;
  }
  return summary;
}

export type ParseReportResult =
  | { ok: true; report: Report }
  | { ok: false; reason: "not-a-report" | "unsupported-version" | "invalid"; message: string };

/** Validates untrusted data, with messages suitable for showing to a user. */
export function parseReport(data: unknown): ParseReportResult {
  const header = z.looseObject({ schemaVersion: z.int() }).safeParse(data);
  if (!header.success) {
    return { ok: false, reason: "not-a-report", message: "This is not a scan report." };
  }
  if (header.data.schemaVersion !== SCHEMA_VERSION) {
    return {
      ok: false,
      reason: "unsupported-version",
      message: `This report uses format version ${header.data.schemaVersion}, but only version ${SCHEMA_VERSION} is supported.`,
    };
  }
  const result = reportSchema.safeParse(data);
  if (result.success) return { ok: true, report: result.data };
  const issue = result.error.issues[0];
  const where = issue?.path.length ? ` at ${issue.path.join(".")}` : "";
  return {
    ok: false,
    reason: "invalid",
    message: `The report is damaged or incomplete${where}: ${issue?.message ?? "unknown problem"}.`,
  };
}
