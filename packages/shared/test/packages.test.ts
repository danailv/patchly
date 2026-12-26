import { expect, it } from "vitest";
import { groupByPackage, type Finding } from "../src/index.ts";

const finding = (
  name: string,
  severity: Finding["severity"],
  fixedVersion: string | null,
  relationship: "direct" | "transitive" = "direct",
) =>
  ({
    severity,
    location: { path: "yarn.lock" },
    dependency: { name, installedVersion: "1.0.0", fixedVersion, relationship },
  }) as unknown as Finding;

it("groups advisories by package and finds the version that fixes the most", () => {
  const groups = groupByPackage([
    finding("a", "low", "1.10.0"),
    finding("b", "high", null, "transitive"),
    finding("a", "high", "1.9.0"),
    { severity: "critical" } as Finding,
    finding("a", "medium", null),
  ]);
  expect(groups.map((g) => [g.name, g.severity, g.findings.length, g.updateTo, g.unfixed])).toEqual(
    [
      ["a", "high", 3, "1.10.0", 1],
      ["b", "high", 1, null, 1],
    ],
  );
});
