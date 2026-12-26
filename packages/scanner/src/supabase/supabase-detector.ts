import type { Diagnostic } from "@patchly-cli/shared";
import type { Detector, FindingDraft, ScannedFile } from "../detector.ts";
import { LineIndex } from "../line-index.ts";
import { createFinding } from "../rules/rule.ts";
import {
  functionWithoutJwt,
  openReadPolicy,
  openWritePolicy,
  rlsDisabled,
  rlsMissing,
  userMetadataPolicy,
} from "./rules.ts";
import { SchemaState, type Policy, type Table } from "./schema-state.ts";
import { parseSql } from "./sql.ts";

const DEFAULT_EXPOSED_SCHEMAS = ["public", "graphql_public"];

export const supabaseDetector: Detector = {
  id: "supabase",
  name: "Supabase configuration and Row Level Security",
  async run({ files, project }) {
    const configs = files.filter((f) => /(?:^|\/)supabase\/config\.toml$/.test(f.path));
    const groups = groupSqlFiles(files, project.types.includes("Supabase"));
    if (configs.length === 0 && groups.size === 0) {
      return {
        findings: [],
        status: "not-applicable",
        reason: "No Supabase configuration or SQL files found.",
      };
    }

    const findings: FindingDraft[] = [];
    const diagnostics: Diagnostic[] = [];
    const exposed = new Map<string, string[]>();
    for (const file of configs) {
      const text = await file.read();
      if (text === null) continue;
      exposed.set(file.path.slice(0, -"config.toml".length), exposedSchemas(text));
      const lines = new LineIndex(text);
      for (const match of text.matchAll(/^[ \t]*verify_jwt[ \t]*=[ \t]*false\b/gm)) {
        const range = lines.range(match.index, match.index + match[0].length);
        findings.push(createFinding(functionWithoutJwt, { path: file.path, ...range }));
      }
    }

    for (const [directory, sqlFiles] of groups) {
      const state = new SchemaState();
      let hasFailures = false;
      for (const file of sqlFiles) {
        const text = await file.read();
        if (text === null) {
          hasFailures = true;
          continue;
        }
        const { statements, failures } = await parseSql(text);
        const lines = new LineIndex(text);
        for (const { statement, offset } of statements) {
          state.apply(statement, (location) => {
            const { line, column } = lines.position(offset(location));
            return { path: file.path, startLine: line, startColumn: column };
          });
        }
        if (failures > 0) {
          hasFailures = true;
          const message = `${failures} SQL ${failures === 1 ? "statement" : "statements"} could not be parsed, so Row Level Security results may be incomplete.`;
          diagnostics.push({ level: "warning", message, path: file.path });
        }
      }
      const schemas = exposed.get(directory) ?? DEFAULT_EXPOSED_SCHEMAS;
      const isUncertain = hasFailures || state.hasDynamicRls;
      for (const table of state.tables) {
        if (schemas.includes(table.schema)) findings.push(...checkTable(table, isUncertain));
      }
    }

    if (groups.size === 0) {
      const reason = "No SQL files found, so Row Level Security could not be checked.";
      return { findings, status: "partial", reason };
    }
    return diagnostics.length === 0
      ? { findings, status: "completed" }
      : { findings, diagnostics, status: "partial", reason: "Some SQL could not be parsed." };
  },
};

/**
 * Groups SQL files that describe one database, in the order they run. Without a supabase
 * directory, a Supabase project's other SQL files are treated as one group.
 */
function groupSqlFiles(
  files: readonly ScannedFile[],
  usesSupabase: boolean,
): Map<string, ScannedFile[]> {
  const sql = files.filter(
    (f) => f.name.endsWith(".sql") && !/(?:^|\/)seeds?(?:\/|\.sql$)/.test(f.path),
  );
  const groups = new Map<string, ScannedFile[]>();
  for (const kind of ["migrations", "schemas"]) {
    const found = new Map<string, ScannedFile[]>();
    for (const file of sql) {
      const match = new RegExp(`^((?:.*/)?supabase/)${kind}/`).exec(file.path);
      if (match?.[1]) found.set(match[1], [...(found.get(match[1]) ?? []), file]);
    }
    // Declarative schemas describe the same tables as the migrations made from them.
    for (const [directory, group] of found)
      if (!groups.has(directory)) groups.set(directory, group);
  }
  if (groups.size === 0 && usesSupabase && sql.length > 0) groups.set("", sql);
  return groups;
}

function exposedSchemas(config: string): string[] {
  const api = /^\[api\][^\S\n]*\n((?:(?!\[)[^\n]*\n?)*)/m.exec(config)?.[1] ?? "";
  const list = /^[ \t]*schemas[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(api)?.[1];
  if (list === undefined) return DEFAULT_EXPOSED_SCHEMAS;
  return [...list.matchAll(/["']([^"']+)["']/g)].map((m) => m[1] ?? "");
}

function checkTable(table: Table, isUncertain: boolean): FindingDraft[] {
  const evidence = `Table: ${table.schema}.${table.name}`;
  if (table.rls !== "enabled") {
    const rule = table.rls === "disabled" ? rlsDisabled : rlsMissing;
    return [
      createFinding(rule, table.location, {
        evidence,
        ...(isUncertain ? { confidence: "low", status: "potential" } : {}),
      }),
    ];
  }
  return [...table.policies.values()].flatMap((policy) => checkPolicy(policy, evidence));
}

function checkPolicy(policy: Policy, tableEvidence: string): FindingDraft[] {
  // A restrictive policy only ever removes access.
  if (!policy.permissive) return [];
  const roles = policy.roles.filter((role) => ["public", "anon", "authenticated"].includes(role));
  if (roles.length === 0) return [];
  const isPublic = roles.some((role) => role !== "authenticated");
  const evidence = `${tableEvidence}, policy: "${policy.name}", for: ${policy.command}, to: ${policy.roles.join(", ")}`;

  const findings: FindingDraft[] = [];
  if (policy.usesUserMetadata) {
    findings.push(createFinding(userMetadataPolicy, policy.location, { evidence }));
  }
  if (policy.allowsAllWrites) {
    findings.push(
      createFinding(openWritePolicy, policy.location, {
        evidence,
        ...(isPublic
          ? {}
          : { title: "Policy lets every logged-in user change data", severity: "medium" }),
      }),
    );
  } else if (policy.allowsAllReads && isPublic) {
    findings.push(createFinding(openReadPolicy, policy.location, { evidence }));
  }
  return findings;
}
