import type { CheckStatus, Diagnostic, Finding, Project } from "@patchly-cli/shared";
import type { Manifest } from "./project.ts";

/** A file the walker found and considered safe to read. */
export interface ScannedFile {
  /** Relative to the project root, with forward slashes. */
  readonly path: string;
  readonly name: string;
  /** Only env files, manifests and lockfiles are listed when git ignores them. */
  readonly gitignored: boolean;
  /** Reads the text. Never rejects: a file that cannot be read gives null and is recorded once. */
  read(): Promise<string | null>;
}

export interface ScanContext {
  readonly project: Project;
  readonly manifests: readonly Manifest[];
  readonly files: readonly ScannedFile[];
  /** When true, a detector must not use the network at all. */
  readonly offline: boolean;
}

/** A finding before the engine assigns its stable id. */
export type FindingDraft = Omit<Finding, "id">;

export interface DetectorResult {
  readonly findings: readonly FindingDraft[];
  readonly status: CheckStatus;
  /** Required unless status is "completed". */
  readonly reason?: string;
  readonly diagnostics?: readonly Diagnostic[];
  /**
   * Secrets this check saw. The engine removes them from everything in the report, as a
   * second line of defence. They are never written anywhere.
   */
  readonly sensitiveValues?: readonly string[];
}

/**
 * One independent check. Detectors read files only through the context. They must
 * not execute project code, start processes, or put secret values in a result.
 */
export interface Detector {
  readonly id: string;
  /** Shown to users in the coverage section. */
  readonly name: string;
  run(context: ScanContext): Promise<DetectorResult>;
}
