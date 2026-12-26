import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { scan } from "@patchly-cli/scanner";

// Uses the real OSV.dev service: pnpm test:live
it("finds a known advisory through the real service", async () => {
  const root = fileURLToPath(new URL("../fixtures/lockfiles/npm3", import.meta.url));
  const report = await scan(root, { toolVersion: "0.0.0" });
  expect(report.coverage.checks.find((c) => c.id === "dependencies")).toMatchObject({
    status: "completed",
  });
  expect(report.findings.map((f) => f.dependency?.advisoryId)).toContain("GHSA-35jh-r3h4-6jhm");
}, 60_000);
