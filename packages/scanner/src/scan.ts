import { basename } from "node:path";
import type { Check, Report } from "@patchly-cli/shared";
import { buildReport } from "./build-report.ts";
import { applyIgnores, readConfig } from "./config.ts";
import type { Detector, DetectorResult, FindingDraft, ScanContext } from "./detector.ts";
import {
  createDependenciesDetector,
  type DependencyOptions,
} from "./dependencies/dependencies-detector.ts";
import { detectProject } from "./project.ts";
import { codeDetector } from "./rules/code-detector.ts";
import { headersDetector } from "./rules/headers-detector.ts";
import { namedSecret } from "./secrets/named-values.ts";
import { scrub } from "./scrub.ts";
import { secretsDetector } from "./secrets/secrets-detector.ts";
import { supabaseDetector } from "./supabase/supabase-detector.ts";
import { walk } from "./walk.ts";

export interface ScanOptions {
  readonly toolVersion: string;
  /** Never use the network. */
  readonly offline?: boolean;
  /** Set to false to also check files that .gitignore excludes. */
  readonly gitignore?: boolean;
  /** Set to false to disregard the settings file in the project. */
  readonly config?: boolean;
  readonly dependencies?: Partial<DependencyOptions>;
  /** Replaces the built-in checks. */
  readonly detectors?: readonly Detector[];
}

const createDetectors = (options: ScanOptions): readonly Detector[] => [
  secretsDetector,
  createDependenciesDetector({
    fetch: globalThis.fetch,
    excludePackages: [],
    includePrivateRegistries: false,
    ...options.dependencies,
  }),
  codeDetector,
  headersDetector,
  supabaseDetector,
];

/** Scans a directory. Rejects when the directory cannot be read or its settings file is wrong. */
export async function scan(root: string, options: ScanOptions): Promise<Report> {
  const startedAt = new Date();
  const offline = options.offline ?? false;
  const tree = await walk(root, { gitignore: options.gitignore ?? true });
  const config = options.config === false ? { ignore: [] } : await readConfig(tree.files);
  const { project, manifests, diagnostics } = await detectProject(tree.files);
  const context: ScanContext = { project, manifests, files: tree.files, offline };

  const checks: Check[] = [];
  const findings: FindingDraft[] = [];
  const sensitiveValues = new Set<string>();
  // Together, so the local checks use the time that the dependency check waits for the network.
  const results = await Promise.all(
    (options.detectors ?? createDetectors(options)).map((d) => runDetector(d, context)),
  );
  for (const { check, ...result } of results) {
    checks.push(check);
    findings.push(...result.findings);
    diagnostics.push(...result.diagnostics);
    for (const value of result.sensitiveValues) sensitiveValues.add(value);
  }

  const { shown, suppressedCount } = applyIgnores(dropRepeats(findings), config);
  const content = {
    project,
    findings: shown,
    coverage: { ...tree.coverage(), checks },
    diagnostics: [...tree.diagnostics, ...diagnostics],
  };
  return buildReport({
    ...scrub(content, sensitiveValues),
    toolVersion: options.toolVersion,
    scan: {
      startedAt: startedAt.toISOString(),
      durationMs: Date.now() - startedAt.getTime(),
      offline,
    },
    suppressedCount,
  });
}

/** A value flagged by its name alone adds nothing where a more exact rule already matched. */
function dropRepeats(findings: readonly FindingDraft[]): FindingDraft[] {
  const line = (f: FindingDraft) => `${f.location?.path ?? ""}:${f.location?.startLine ?? 0}`;
  const isGuess = (f: FindingDraft) => f.ruleId === namedSecret.ruleId;
  const explained = new Set(
    findings.filter((f) => f.ruleId === "auth/hardcoded-signing-secret").map(line),
  );
  return findings.filter((f) => !(isGuess(f) && explained.has(line(f))));
}

/** A crash in one check must not lose the results of the others, or go unnoticed. */
async function runDetector(
  detector: Detector,
  context: ScanContext,
): Promise<
  { check: Check } & Required<Pick<DetectorResult, "findings" | "diagnostics" | "sensitiveValues">>
> {
  const { id, name } = detector;
  try {
    const {
      status,
      reason,
      findings,
      diagnostics = [],
      sensitiveValues = [],
    } = await detector.run(context);
    return {
      check: { id, name, status, ...(reason === undefined ? {} : { reason }) },
      findings,
      diagnostics,
      sensitiveValues,
    };
  } catch (error) {
    const reason = `The check stopped because of an internal error (${describeCrash(error)}).`;
    return {
      check: { id, name, status: "failed", reason },
      findings: [],
      diagnostics: [{ level: "error", message: `${name}: ${reason}` }],
      sensitiveValues: [],
    };
  }
}

/** The error type and where it happened. Never its message, which can quote file content. */
function describeCrash(error: unknown): string {
  if (!(error instanceof Error)) return "unknown error";
  // The stack starts with the message, which could itself contain a line that looks like a frame.
  const stack = (error.stack ?? "").replace(error.message, "");
  const frame = /^\s+at (?:(.+?) \()?(.+?):(\d+):(\d+)\)?$/m.exec(stack);
  if (!frame) return error.constructor.name;
  const [, fn = "anonymous", file = "", line = "", column = ""] = frame;
  return `${error.constructor.name} in ${fn}, ${basename(file)}:${line}:${column}`;
}
