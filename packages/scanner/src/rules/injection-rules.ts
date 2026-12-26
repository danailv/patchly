import type * as t from "@babel/types";
import { dottedName, isStatic, keyName } from "./ast.ts";
import type { CodeRule } from "./code-rule.ts";

/** Text joined with a value, such as `ls ${name}` or "ls " + name. */
function isBuiltText(node: t.Node): boolean {
  if (node.type === "TemplateLiteral") return !isStatic(node);
  return (
    node.type === "BinaryExpression" && node.operator === "+" && !isStatic(node) && hasText(node)
  );
}

function hasText(node: t.Node): boolean {
  if (node.type === "StringLiteral" || node.type === "TemplateLiteral") return true;
  return node.type === "BinaryExpression" && (hasText(node.left) || hasText(node.right));
}

/** The fixed parts of a built text, joined with spaces. */
function fixedText(node: t.Node): string {
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral") return node.quasis.map((q) => q.value.raw).join(" ");
  if (node.type === "BinaryExpression") return `${fixedText(node.left)} ${fixedText(node.right)}`;
  return "";
}

const commandInjection: CodeRule = {
  info: {
    ruleId: "code/command-injection",
    title: "Shell command is built from a dynamic value",
    category: "code",
    severity: "high",
    confidence: "medium",
    status: "potential",
    description:
      "exec() runs its text in a shell, and this text includes a value that is not fixed in the source.",
    impact:
      "If the value can come from a user, they can add their own commands and run them on your server.",
    remediation:
      "Use execFile() or spawn() with the arguments in an array, which does not start a shell. Also check the value against a list of allowed inputs.",
    references: [
      {
        title: "CWE-78: OS command injection",
        url: "https://cwe.mitre.org/data/definitions/78.html",
      },
    ],
  },
  trigger: /child_process/,
  check(node, report) {
    if (node.type !== "CallExpression") return;
    const name = dottedName(node.callee);
    const [command] = node.arguments;
    // `pattern.exec(text)` is a regular expression, so other objects do not count.
    if (!name || !/^(?:(?:child_process|childProcess|cp)\.)?exec(?:Sync|Async)?$/.test(name))
      return;
    if (command && isBuiltText(command)) report(node);
  },
};

const SQL = /\b(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b/is;
const QUERY_METHOD = /^(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)$/;

const sqlInjection: CodeRule = {
  info: {
    ruleId: "code/sql-injection",
    title: "SQL query is built from a dynamic value",
    category: "code",
    severity: "high",
    confidence: "medium",
    status: "potential",
    description:
      "This query joins SQL text with a value, instead of sending the value to the database separately.",
    impact:
      "If the value can come from a user, they can change the query and read or modify other data.",
    remediation:
      "Use query parameters, for example query('SELECT * FROM users WHERE id = $1', [id]). For table or column names, check against a fixed list.",
    references: [
      {
        title: "OWASP: SQL injection prevention",
        url: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
      },
    ],
  },
  trigger: /\b(?:query|execute|raw|unsafe)\b|RawUnsafe\b/,
  check(node, report) {
    if (node.type !== "CallExpression" || node.callee.type !== "MemberExpression") return;
    const method = keyName(node.callee.property, node.callee.computed);
    const [query] = node.arguments;
    if (!method || !query || !QUERY_METHOD.test(method)) return;
    if (isBuiltText(query) && SQL.test(fixedText(query))) report(node);
  },
};

export const INJECTION_RULES: readonly CodeRule[] = [commandInjection, sqlInjection];
