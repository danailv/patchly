import type * as t from "@babel/types";
import type { FindingDraft } from "../detector.ts";
import type { RuleInfo } from "./rule.ts";

export type ReportNode = (node: t.Node, overrides?: Partial<FindingDraft>) => void;

export interface CodeRule {
  readonly info: RuleInfo;
  /**
   * Matches every file the rule could report. Files that no rule needs are not parsed,
   * which is where most of the time would go.
   */
  readonly trigger: RegExp;
  /** Called for every node in a parsed file. `text` is the whole file. */
  check(node: t.Node, report: ReportNode, text: string): void;
}
