import type * as t from "@babel/types";
import { dottedName, isStatic, keyName, property } from "./ast.ts";
import type { CodeRule } from "./code-rule.ts";

const SESSION_REFERENCE = {
  title: "OWASP: Session management",
  url: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
};
const JWT_REFERENCE = {
  title: "RFC 8725: JSON Web Token best practices",
  url: "https://www.rfc-editor.org/rfc/rfc8725",
};

const isBoolean = (node: t.Node | null, value: boolean) =>
  node?.type === "BooleanLiteral" && node.value === value;
const isFixedText = (node: t.Node | null | undefined) =>
  (node?.type === "StringLiteral" && node.value !== "") ||
  (node?.type === "TemplateLiteral" && isStatic(node));

/** The options object of jwt.verify(token, key, options). */
function jwtOptions(node: t.CallExpression, method: "sign" | "verify"): t.ObjectExpression | null {
  if (!isJwtCall(node, method)) return null;
  const options = node.arguments[2];
  return options?.type === "ObjectExpression" ? options : null;
}

const JWT_CALL = {
  sign: /^(?:jwt|jsonwebtoken|JWT)\.sign$/,
  verify: /^(?:jwt|jsonwebtoken|JWT)\.verify$/,
};
const isJwtCall = (node: t.CallExpression, method: "sign" | "verify") =>
  JWT_CALL[method].test(dottedName(node.callee) ?? "");

const signingSecret: CodeRule = {
  info: {
    ruleId: "auth/hardcoded-signing-secret",
    title: "Signing secret is written in the code",
    category: "authentication",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description: "The secret that signs sessions or tokens is a fixed text in the source code.",
    impact: "Anyone who can read the code can create a valid session or token for any user.",
    remediation:
      "Generate a long random secret, load it from an environment variable, and stop the app at startup if it is missing. Replacing it logs everyone out once.",
    references: [SESSION_REFERENCE, JWT_REFERENCE],
  },
  trigger: /jwt|jsonwebtoken|session|SECRET|PASSWORD|PRIVATE_KEY|SIGNING_KEY/i,
  check(node, report) {
    if (node.type === "LogicalExpression") {
      const name = dottedName(node.left) ?? "";
      const isSecret = /^process\.env\.\w*(?:SECRET|PASSWORD|PRIVATE_KEY|SIGNING_KEY)\w*$/.test(
        name,
      );
      if (isSecret && node.operator !== "&&" && isFixedText(node.right)) {
        report(node, {
          title: "Secret falls back to a value written in the code",
          severity: "medium",
          status: "potential",
          description:
            "If the environment variable is missing, the application silently uses a fixed secret from the source code.",
        });
      }
      return;
    }
    if (node.type !== "CallExpression") return;
    const [first, key] = node.arguments;
    if ((isJwtCall(node, "sign") || isJwtCall(node, "verify")) && key && isFixedText(key))
      report(key);
    if (/^(?:session|expressSession|cookieSession)$/.test(dottedName(node.callee) ?? "")) {
      const secret = first?.type === "ObjectExpression" ? property(first, "secret") : null;
      if (secret && isFixedText(secret)) report(secret);
    }
  },
};

const jwtChecks: CodeRule = {
  info: {
    ruleId: "auth/jwt-verification-weakened",
    title: "Token check is weakened",
    category: "authentication",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description: "jwt.verify() is told to accept unsigned tokens (algorithm 'none').",
    impact: "Anyone can write their own token and log in as any user.",
    remediation: "Allow only the algorithm you sign with, for example algorithms: ['HS256'].",
    references: [JWT_REFERENCE],
  },
  trigger: /\balgorithms\b|ignoreExpiration/,
  check(node, report) {
    if (node.type !== "CallExpression") return;
    const options = jwtOptions(node, "verify");
    if (!options) return;
    const algorithms = property(options, "algorithms");
    const allowsNone =
      algorithms?.type === "ArrayExpression" &&
      algorithms.elements.some(
        (e) => e?.type === "StringLiteral" && e.value.toLowerCase() === "none",
      );
    if (allowsNone) report(algorithms);
    if (isBoolean(property(options, "ignoreExpiration"), true)) {
      report(options, {
        severity: "medium",
        status: "potential",
        description: "jwt.verify() is told to accept expired tokens.",
        impact:
          "A stolen token keeps working forever. This is only safe in code that renews tokens.",
        remediation:
          "Remove ignoreExpiration, or limit it to the refresh step and check the user there.",
      });
    }
  },
};

const SESSION_COOKIE = /sess|token|auth|jwt|(?:^|[^a-z])sid$/i;

const cookieFlags: CodeRule = {
  info: {
    ruleId: "auth/insecure-cookie",
    title: "Cookie is missing a protection",
    category: "authentication",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    description: "This cookie sets httpOnly to false, so scripts on the page can read it.",
    impact:
      "If an attacker gets a script onto the page, they can steal the cookie and take over the session.",
    remediation:
      "Set httpOnly: true, secure: true and sameSite: 'lax' on cookies that identify a user. Cookies that page scripts need to read should not grant access.",
    references: [SESSION_REFERENCE],
  },
  trigger: /httpOnly|sameSite|\bcookie\b/,
  check(node, report) {
    if (node.type === "ObjectExpression") {
      if (isBoolean(property(node, "httpOnly"), false)) report(node);
      // Other settings, such as mail servers, also have a `secure` option.
      const isCookie = property(node, "httpOnly") !== null || property(node, "sameSite") !== null;
      if (isCookie && isBoolean(property(node, "secure"), false)) {
        report(node, {
          description:
            "This cookie sets secure to false, so browsers also send it over unencrypted HTTP.",
          impact: "Someone on the same network can read the cookie and take over the session.",
        });
      }
      return;
    }
    if (node.type !== "CallExpression" || node.callee.type !== "MemberExpression") return;
    if (keyName(node.callee.property, node.callee.computed) !== "cookie") return;
    const [name, value, options] = node.arguments;
    if (name?.type !== "StringLiteral" || !value || !SESSION_COOKIE.test(name.value)) return;
    if (/csrf|xsrf/i.test(name.value)) return;
    const isUnprotected =
      !options ||
      (options.type === "ObjectExpression" &&
        property(options, "httpOnly") === null &&
        options.properties.every((p) => p.type !== "SpreadElement"));
    if (isUnprotected) {
      report(node, {
        description:
          "This looks like a login cookie, and it is set without httpOnly, so scripts on the page can read it.",
      });
    }
  },
};

export const AUTH_RULES: readonly CodeRule[] = [signingSecret, jwtChecks, cookieFlags];
