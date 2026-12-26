import type { Finding } from "@patchly-cli/shared";

/** Puts repeats of the same problem under one explanation. */
export function groupFindings(findings: readonly Finding[]): Finding[][] {
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = JSON.stringify([
      f.ruleId,
      f.title,
      f.severity,
      f.severityNote,
      f.confidence,
      f.status,
      f.description,
      f.remediation,
    ]);
    const group = groups.get(key);
    if (group) group.push(f);
    else groups.set(key, [f]);
  }
  return [...groups.values()];
}
