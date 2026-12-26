import { format } from "prettier";
import { expect, it } from "vitest";
import { ALL_RULES } from "../src/index.ts";

it("has unique, well-formed rule ids", () => {
  const ids = ALL_RULES.map((rule) => rule.ruleId);
  expect(new Set(ids).size).toBe(ids.length);
  for (const id of ids)
    expect(id).toMatch(/^(?:secrets|code|config|auth|supabase|deps)\/[a-z\d-]+$/);
});

it("never claims that something is secure, certain or exploited", () => {
  for (const { title, description, impact, remediation } of ALL_RULES) {
    expect(`${title} ${description} ${impact} ${remediation}`).not.toMatch(
      /\b(?:guarantee[sd]?|definitely|always safe|fully secure|has been (?:hacked|exploited))\b/i,
    );
  }
});

// To update the document after changing a rule: pnpm vitest run rules-doc -u
it("is documented in docs/RULES.md", async () => {
  const sections = ALL_RULES.map((rule) =>
    [
      `## \`${rule.ruleId}\``,
      `**${rule.title}**`,
      `Severity: ${rule.severity}. Confidence: ${rule.confidence}. Status: ${rule.status}.`,
      rule.description,
      `**Why it matters:** ${rule.impact}`,
      `**Fix:** ${rule.remediation}`,
      rule.references.map((r) => `- [${r.title}](${r.url})`).join("\n"),
    ].join("\n\n"),
  );
  const intro = `# Rules

<!-- Generated from the rule definitions by packages/scanner/test/rules-doc.test.ts. Do not edit. -->

These are the default values. A rule can report a lower severity or confidence for a specific case, and the report then says why.

- **Severity** is how serious the problem would be if it is real.
- **Confidence** is how reliable the detection is.
- **Status** is \`confirmed\` when the fact is visible in the files, and \`potential\` when it depends on something a file scan cannot see. Neither means that a problem can be exploited.

Findings in tests and examples are ranked low, except for credentials in a recognised format. Values that are only guessed to be secrets are not reported in tests at all.`;
  const markdown = await format([intro, ...sections].join("\n\n"), {
    parser: "markdown",
    printWidth: 100,
  });
  await expect(markdown).toMatchFileSnapshot("../../../docs/RULES.md");
});
