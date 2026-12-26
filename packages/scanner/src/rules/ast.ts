import { parse, type ParserPlugin } from "@babel/parser";
import type * as t from "@babel/types";

export const isCodeFile = (path: string) =>
  /\.[cm]?[jt]sx?$/.test(path) && !/\.d\.[cm]?ts$/.test(path);

/** Returns null when the file cannot be parsed. */
export function parseCode(path: string, text: string): t.File | null {
  const typescript = /\.[cm]?tsx?$/.test(path);
  const jsx = !/\.[cm]?ts$/.test(path);
  const plugins: ParserPlugin[] = ["decorators"];
  if (typescript) plugins.push("typescript");
  if (jsx) plugins.push("jsx");
  // Flow syntax only appears in JavaScript files.
  if (!typescript) plugins.push("flow");
  try {
    return parse(text, {
      sourceType: "unambiguous",
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      attachComment: false,
      plugins,
    });
  } catch {
    // Errors quote source text, so callers get no detail beyond "not parsed".
    return null;
  }
}

function isNode(value: unknown): value is t.Node {
  return typeof value === "object" && value !== null && typeof (value as t.Node).type === "string";
}

/** Visits every node in source order. Iterative, so deep nesting cannot overflow the stack. */
export function visit(root: t.Node, enter: (node: t.Node) => void): void {
  const stack: t.Node[] = [root];
  for (let node = stack.pop(); node; node = stack.pop()) {
    enter(node);
    const firstChild = stack.length;
    for (const key in node) {
      if (key === "loc" || key === "errors" || key === "comments" || key === "tokens") continue;
      const value: unknown = node[key as keyof t.Node];
      if (Array.isArray(value)) {
        for (const item of value) if (isNode(item)) stack.push(item);
      } else if (isNode(value)) {
        stack.push(value);
      }
    }
    reverseFrom(stack, firstChild);
  }
}

/** The stack is read from the end, so the first child has to come last. */
function reverseFrom(stack: t.Node[], start: number): void {
  for (let i = start, j = stack.length - 1; i < j; i++, j--) {
    [stack[i], stack[j]] = [stack[j] as t.Node, stack[i] as t.Node];
  }
}

/** The name in `name`, `"name"`, `.name` or `["name"]`. */
export function keyName(node: t.Node, computed = false): string | null {
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "Identifier" && !computed) return node.name;
  return null;
}

/** `a.b.c` for a plain member chain, otherwise null. */
export function dottedName(node: t.Node): string | null {
  if (node.type === "Identifier") return node.name;
  if (node.type !== "MemberExpression" && node.type !== "OptionalMemberExpression") return null;
  const object = dottedName(node.object);
  const property = keyName(node.property, node.computed);
  return object !== null && property !== null ? `${object}.${property}` : null;
}

/** True when the value is fixed in the source, so no outside input can reach it. */
export function isStatic(node: t.Node): boolean {
  switch (node.type) {
    case "StringLiteral":
    case "NumericLiteral":
    case "BooleanLiteral":
    case "NullLiteral":
      return true;
    case "TemplateLiteral":
      return node.expressions.every(isStatic);
    case "BinaryExpression":
      return isStatic(node.left) && isStatic(node.right);
    case "ConditionalExpression":
      return isStatic(node.consequent) && isStatic(node.alternate);
    case "ParenthesizedExpression":
    case "TSAsExpression":
    case "TSSatisfiesExpression":
    case "TSNonNullExpression":
      return isStatic(node.expression);
    default:
      return false;
  }
}

export function property(object: t.ObjectExpression, name: string): t.Node | null {
  for (const p of object.properties) {
    if (p.type === "ObjectProperty" && keyName(p.key, p.computed) === name) return p.value;
  }
  return null;
}
