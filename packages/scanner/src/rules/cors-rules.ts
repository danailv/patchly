import type * as t from "@babel/types";
import { dottedName, keyName, property } from "./ast.ts";
import type { CodeRule } from "./code-rule.ts";

const REFERENCES = [
  {
    title: "MDN: Cross-Origin Resource Sharing",
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
  },
];

const isTrue = (node: t.Node | null) => node?.type === "BooleanLiteral" && node.value;
const isText = (node: t.Node | null | undefined, value: string) =>
  node?.type === "StringLiteral" && node.value.toLowerCase() === value;

/** `(origin, callback) => callback(null, true)`, with no condition around it. */
function allowsEveryOrigin(node: t.Node | null): boolean {
  if (node?.type !== "ArrowFunctionExpression" && node?.type !== "FunctionExpression") return false;
  let body: t.Node | undefined = node.body;
  if (body.type === "BlockStatement") {
    if (body.body.length !== 1) return false;
    body = body.body[0];
    if (body?.type === "ExpressionStatement") body = body.expression;
    else if (body?.type === "ReturnStatement") body = body.argument ?? undefined;
  }
  return (
    body?.type === "CallExpression" &&
    body.arguments[0]?.type === "NullLiteral" &&
    isTrue(body.arguments[1] ?? null)
  );
}

/** The value in `setHeader("Access-Control-Allow-Origin", value)` and similar calls. */
function allowOriginHeader(node: t.Node): t.Node | null {
  const name = "access-control-allow-origin";
  if (node.type === "CallExpression" && node.callee.type === "MemberExpression") {
    const method = keyName(node.callee.property, node.callee.computed);
    if (!method || !/^(?:setHeader|header|set|append)$/.test(method)) return null;
    return isText(node.arguments[0], name) ? (node.arguments[1] ?? null) : null;
  }
  if (node.type === "ObjectProperty") return isText(node.key, name) ? node.value : null;
  // The { key, value } form in next.config.js.
  if (node.type === "ObjectExpression") {
    return isText(property(node, "key"), name) ? property(node, "value") : null;
  }
  return null;
}

/** `req.headers.origin`, `req.get("origin")` and `request.headers.get("origin")`. */
function isRequestOrigin(node: t.Node): boolean {
  if (node.type === "LogicalExpression") return isRequestOrigin(node.left);
  if (node.type === "CallExpression") {
    return (
      /\.(?:get|header)$/.test(dottedName(node.callee) ?? "") && isText(node.arguments[0], "origin")
    );
  }
  return /\.headers\.origin$/.test(dottedName(node) ?? "");
}

const reflectedOrigin: CodeRule = {
  info: {
    ruleId: "config/cors-any-origin-with-credentials",
    title: "Any website can make logged-in requests (CORS)",
    category: "configuration",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description:
      "This CORS setting accepts every origin and also allows credentials, so browsers send cookies along.",
    impact:
      "A malicious website can call your API as the visitor who is logged in, and read the answers.",
    remediation:
      "List the exact origins you trust, for example origin: ['https://app.example.com']. If the API does not use cookies, remove the credentials setting.",
    references: REFERENCES,
  },
  trigger: /origin/i,
  check(node, report, text) {
    if (node.type === "ObjectExpression") {
      const origin = property(node, "origin");
      const reflects = isTrue(origin) || allowsEveryOrigin(origin);
      if (reflects && isTrue(property(node, "credentials"))) report(node);
      return;
    }
    const header = allowOriginHeader(node);
    if (!header || !isRequestOrigin(header)) return;
    if (/access-control-allow-credentials/i.test(text)) {
      report(node, {
        confidence: "medium",
        status: "potential",
        description:
          "The request's own origin is sent back as the allowed origin, and this file also allows credentials. A check before this line may limit which origins get here.",
      });
    }
  },
};

const anyOrigin: CodeRule = {
  info: {
    ruleId: "config/cors-any-origin",
    title: "API accepts requests from any website (CORS)",
    category: "configuration",
    severity: "low",
    confidence: "medium",
    status: "potential",
    description:
      "This CORS setting allows every origin. That is correct for a public API, but often left over from development.",
    impact:
      "Scripts on any website can call this API and read its answers, without the visitor's cookies.",
    remediation:
      "If only your own sites use the API, list their origins. If it is public on purpose, ignore this.",
    references: REFERENCES,
  },
  trigger: /\bcors\b|access-control-allow-origin/i,
  check(node, report) {
    const header = allowOriginHeader(node);
    if (header) {
      if (isText(header, "*")) report(node);
      return;
    }
    if (node.type !== "CallExpression" || dottedName(node.callee) !== "cors") return;
    const [options] = node.arguments;
    if (!options) report(node);
    else if (options.type === "ObjectExpression" && isText(property(options, "origin"), "*")) {
      report(node);
    }
  },
};

export const CORS_RULES: readonly CodeRule[] = [reflectedOrigin, anyOrigin];
