import type { Diagnostic } from "@patchly-cli/shared";
import type { Detector, FindingDraft } from "../detector.ts";
import { LineIndex } from "../line-index.ts";
import { isCodeFile, parseCode, visit } from "./ast.ts";
import { CODE_RULES } from "./code-rules.ts";
import { createFinding, rankByPath } from "./rule.ts";

/** Generated code gives findings nobody can act on. The original source is what matters. */
function isMinified(path: string, text: string): boolean {
  if (/[.-]min\.[cm]?js$/.test(path)) return true;
  if (text.length < 5000) return false;
  let lines = 1;
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) lines++;
  return text.length / lines > 500;
}

export const codeDetector: Detector = {
  id: "code",
  name: "Unsafe code and configuration patterns",
  async run({ files }) {
    const findings: FindingDraft[] = [];
    const diagnostics: Diagnostic[] = [];
    let minified = 0;

    for (const file of files) {
      if (!isCodeFile(file.path)) continue;
      const text = await file.read();
      if (text === null) continue;
      if (isMinified(file.path, text)) {
        minified++;
        continue;
      }
      const rules = CODE_RULES.filter((rule) => rule.trigger.test(text));
      if (rules.length === 0) continue;
      const ast = parseCode(file.path, text);
      if (!ast) {
        diagnostics.push({
          level: "warning",
          message: "This file could not be parsed, so code checks did not run on it.",
          path: file.path,
        });
        continue;
      }
      const lines = new LineIndex(text);
      try {
        visit(ast.program, (node) => {
          for (const rule of rules) {
            rule.check(
              node,
              (at, overrides) => {
                const location = { path: file.path, ...lines.range(at.start ?? 0, at.end ?? 0) };
                findings.push(rankByPath(createFinding(rule.info, location, overrides)));
              },
              text,
            );
          }
        });
      } catch (error) {
        // A stack overflow from extreme nesting, such as a sum of 100,000 parts. Anything else is a bug.
        if (!(error instanceof RangeError)) throw error;
        diagnostics.push({
          level: "warning",
          message: "This file is nested too deeply, so code checks are incomplete for it.",
          path: file.path,
        });
      }
    }

    const gaps = [
      diagnostics.length > 0 && `${diagnostics.length} could not be fully parsed`,
      minified > 0 && `${minified} looked minified`,
    ].filter((gap) => gap !== false);
    return gaps.length === 0
      ? { findings, status: "completed" }
      : {
          findings,
          diagnostics,
          status: "partial",
          reason: `Files not analysed: ${gaps.join(", ")}.`,
        };
  },
};
