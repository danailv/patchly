import type { Report } from "@patchly-cli/shared";
import { createProject } from "../../../tests/support/project.ts";
import { scan } from "../src/index.ts";

export async function scanFiles(files: Readonly<Record<string, string>>): Promise<Report> {
  return scan(await createProject(files), { toolVersion: "0.0.0", offline: true });
}

/** Rule ids found in one file, most serious first. */
export async function rulesFor(path: string, content: string, others: Record<string, string> = {}) {
  const { findings } = await scanFiles({ [path]: content, ...others });
  return findings.filter((f) => f.location?.path === path).map((f) => f.ruleId);
}
