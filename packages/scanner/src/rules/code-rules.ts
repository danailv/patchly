import type * as t from "@babel/types";
import { AUTH_RULES } from "./auth-rules.ts";
import { CORS_RULES } from "./cors-rules.ts";
import { INJECTION_RULES } from "./injection-rules.ts";
import { dottedName, isStatic, keyName, property } from "./ast.ts";
import type { CodeRule } from "./code-rule.ts";

const dynamicCode: CodeRule = {
  info: {
    ruleId: "code/dynamic-execution",
    title: "Code is built and run from a dynamic value",
    category: "code",
    severity: "high",
    confidence: "medium",
    status: "potential",
    description:
      "eval() or the Function constructor is called with a value that is not fixed in the source.",
    impact:
      "If any part of that value can come from a user, they can run their own code in your application.",
    remediation:
      "Replace it with ordinary code. Use JSON.parse() for data, or an object that maps allowed names to functions.",
    references: [
      { title: "CWE-95: Eval injection", url: "https://cwe.mitre.org/data/definitions/95.html" },
    ],
  },
  trigger: /\b(?:eval|Function)\b/,
  check(node, report) {
    if (node.type !== "CallExpression" && node.type !== "NewExpression") return;
    const name = dottedName(node.callee)?.replace(/^(?:window|globalThis|global|self)\./, "");
    const isEval = name === "eval" && node.type === "CallExpression";
    if ((isEval || name === "Function") && !node.arguments.every(isStatic)) report(node);
  },
};

const SANITIZER = /saniti[sz]e|purify|escape/i;

const unsafeHtml: CodeRule = {
  info: {
    ruleId: "code/unsanitized-html",
    title: "HTML is inserted without visible sanitizing",
    category: "code",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    description:
      "A dynamic value is inserted into the page as raw HTML, and no sanitizer is visible at this point in the code.",
    impact:
      "If the value contains user input, an attacker can run scripts in other users' browsers (cross-site scripting).",
    remediation:
      "Render the value as text if you can. If it must be HTML, clean it first with a maintained library such as DOMPurify.",
    references: [
      {
        title: "OWASP: Cross-site scripting prevention",
        url: "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
      },
    ],
  },
  trigger: /dangerouslySetInnerHTML|innerHTML|outerHTML/,
  check(node, report) {
    const html = insertedHtml(node);
    if (!html || isStatic(html)) return;
    if (html.type === "CallExpression") {
      const callee = dottedName(html.callee) ?? "";
      if (SANITIZER.test(callee)) return;
      // Usually structured data (JSON-LD) written by the application itself.
      if (callee === "JSON.stringify") {
        report(node, { severity: "low", confidence: "low" });
        return;
      }
    }
    report(node);
  },
};

function insertedHtml(node: t.Node): t.Node | null {
  if (node.type === "JSXAttribute") {
    if (node.name.name !== "dangerouslySetInnerHTML") return null;
    const value = node.value?.type === "JSXExpressionContainer" ? node.value.expression : null;
    return value?.type === "ObjectExpression" ? property(value, "__html") : value;
  }
  if (node.type === "AssignmentExpression" && node.left.type === "MemberExpression") {
    const name = keyName(node.left.property, node.left.computed);
    return name === "innerHTML" || name === "outerHTML" ? node.right : null;
  }
  return null;
}

const tlsDisabled: CodeRule = {
  info: {
    ruleId: "config/tls-verification-disabled",
    title: "TLS certificate checking is turned off",
    category: "configuration",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description: "This code tells Node.js to accept any TLS certificate, including invalid ones.",
    impact:
      "Anyone between your server and the other side can read or change the traffic without being noticed.",
    remediation:
      "Remove the setting. For a private certificate authority, pass its certificate with the `ca` option or NODE_EXTRA_CA_CERTS.",
    references: [
      {
        title: "CWE-295: Improper certificate validation",
        url: "https://cwe.mitre.org/data/definitions/295.html",
      },
    ],
  },
  trigger: /rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED/,
  check(node, report) {
    if (node.type === "ObjectProperty") {
      const off = node.value.type === "BooleanLiteral" && !node.value.value;
      if (off && keyName(node.key, node.computed) === "rejectUnauthorized") report(node);
    } else if (node.type === "AssignmentExpression") {
      const { left, right } = node;
      const isZero =
        (right.type === "StringLiteral" && right.value === "0") ||
        (right.type === "NumericLiteral" && right.value === 0);
      if (isZero && dottedName(left) === "process.env.NODE_TLS_REJECT_UNAUTHORIZED") report(node);
    }
  },
};

export const CODE_RULES: readonly CodeRule[] = [
  dynamicCode,
  unsafeHtml,
  tlsDisabled,
  ...INJECTION_RULES,
  ...CORS_RULES,
  ...AUTH_RULES,
];
