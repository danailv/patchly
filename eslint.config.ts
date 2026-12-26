import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import { defineConfig, globalIgnores } from "eslint/config";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

export default defineConfig(
  globalIgnores(["**/dist/", "**/coverage/", "tests/fixtures/"]),
  js.configs.recommended,
  tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
  {
    // The scanner must never run code from, or start programs in, a scanned project.
    files: ["packages/scanner/src/**", "packages/cli/src/**"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [
            "child_process",
            "node:child_process",
            "vm",
            "node:vm",
            "worker_threads",
            "node:worker_threads",
          ].map((name) => ({
            name,
            message: "Scanning must never execute code. See docs/SECURITY.md.",
          })),
        },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "ImportExpression[source.type!='Literal']",
          message:
            "Dynamic imports must use a fixed specifier, never a path from a scanned project.",
        },
      ],
      "no-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    files: ["apps/dashboard/src/**"],
    extends: [reactHooks.configs.flat["recommended-latest"]],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Reports are untrusted. Render text only.",
        },
      ],
    },
  },
  prettier,
);
