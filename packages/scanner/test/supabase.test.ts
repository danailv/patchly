import { describe, expect, it } from "vitest";
import { scanFiles } from "./support.ts";

const DIR = "supabase/migrations";
async function check(...migrations: string[]) {
  const files = migrations.map((sql, i) => [`${DIR}/${String(i).padStart(3, "0")}_step.sql`, sql]);
  return scanFiles(Object.fromEntries(files) as Record<string, string>);
}
const rules = async (...migrations: string[]) =>
  (await check(...migrations)).findings.map((f) => f.ruleId);

const TABLE = "create table notes (id int, user_id uuid);";
const RLS = "alter table notes enable row level security;";

describe("Row Level Security", () => {
  it.each([
    ["never enabled", [TABLE], ["supabase/rls-not-enabled"]],
    ["enabled in the same file", [`${TABLE}\n${RLS}`], []],
    [
      "enabled in a later migration",
      [TABLE, 'ALTER TABLE "public"."notes" ENABLE ROW LEVEL SECURITY'],
      [],
    ],
    [
      "disabled again later",
      [TABLE, RLS, "alter table notes disable row level security;"],
      ["supabase/rls-disabled"],
    ],
    ["table dropped", [TABLE, "drop table if exists public.notes cascade;"], []],
    [
      "dropped and created again without RLS",
      [`${TABLE}${RLS}`, "drop table notes;", TABLE],
      ["supabase/rls-not-enabled"],
    ],
    [
      "renamed, then enabled",
      [TABLE, "alter table notes rename to memos;", "alter table memos enable row level security;"],
      [],
    ],
    ["moved to a private schema", [TABLE, "alter table notes set schema private;"], []],
    ["created in a private schema", ["create table private.notes (id int);"], []],
    ["temporary table", ["create temp table notes (id int);"], []],
    [
      "create if not exists keeps RLS",
      [`${TABLE}${RLS}`, "create table if not exists notes (id int);"],
      [],
    ],
    ["only mentioned in a comment", [`${TABLE}\n-- ${RLS}`], ["supabase/rls-not-enabled"]],
    [
      "table made from a query",
      ["create table notes as select 1 as id;"],
      ["supabase/rls-not-enabled"],
    ],
  ])("%s", async (_name, migrations, expected) => {
    expect(await rules(...migrations)).toEqual(expected);
  });

  it("points at the table name, also after wide characters", async () => {
    const report = await check(`-- é😀\n\ncreate table\n  public.notes (id int);`);
    expect(report.findings[0]?.location).toMatchObject({ startLine: 4, startColumn: 3 });
  });

  it("uses the exposed schemas from config.toml", async () => {
    const { findings } = await scanFiles({
      "supabase/config.toml": '[api]\nenabled = true\nschemas = ["api"]\n[db]\nport = 1\n',
      [`${DIR}/1.sql`]: "create table public.a (id int); create table api.b (id int);",
    });
    expect(findings.map((f) => f.evidence)).toEqual(["Table: api.b"]);
  });

  it("is less certain when RLS is turned on by dynamic SQL", async () => {
    const dynamic = `do $$ begin execute format('alter table %I enable row level security', 'notes'); end $$;`;
    const { findings } = await check(TABLE, dynamic);
    expect(findings).toMatchObject([{ ruleId: "supabase/rls-not-enabled", confidence: "low" }]);
  });

  it("continues after SQL it cannot parse, and says so", async () => {
    const report = await check(`\\restrict abc;\n${TABLE}\n${RLS}\ncreate table other (id int);`);
    expect(report.findings).toMatchObject([{ evidence: "Table: public.other", confidence: "low" }]);
    expect(report.coverage.checks.find((c) => c.id === "supabase")).toMatchObject({
      status: "partial",
    });
    expect(report.diagnostics).toHaveLength(1);
  });
});

describe("policies", () => {
  const policy = async (sql: string, ...later: string[]) => {
    const { findings } = await check(`${TABLE}${RLS}${sql}`, ...later);
    return findings.map((f) => `${f.ruleId.slice("supabase/policy-".length)} ${f.severity}`);
  };
  it.each([
    ["create policy p on notes for insert with check (true);", ["allows-all-writes high"]],
    ["create policy p on notes for all to anon using (true);", ["allows-all-writes high"]],
    [
      "create policy p on notes for delete to authenticated using (true);",
      ["allows-all-writes medium"],
    ],
    ["create policy p on notes for select using (true);", ["public-read info"]],
    ["create policy p on notes for select to authenticated using (true);", []],
    ["create policy p on notes for all to service_role using (true);", []],
    ["create policy p on notes for update using (true) with check (auth.uid() = user_id);", []],
    ["create policy p on notes as restrictive for all using (true);", []],
    ["create policy p on notes for all using (auth.uid() = user_id);", []],
    [
      "create policy p on notes for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');",
      ["trusts-user-metadata high"],
    ],
  ])("%s", async (sql, expected) => {
    expect(await policy(sql)).toEqual(expected);
  });

  it("uses the final state of a policy", async () => {
    const open = "create policy p on notes for insert with check (true);";
    expect(await policy(open, "drop policy p on notes;")).toEqual([]);
    expect(await policy(open, 'drop policy if exists "p" on public.notes;')).toEqual([]);
    expect(
      await policy(open, "alter policy p on notes with check (auth.uid() = user_id);"),
    ).toEqual([]);
  });
});

it("reports Edge Functions without token checks", async () => {
  const { findings, coverage } = await scanFiles({
    "supabase/config.toml":
      "[functions.a]\nverify_jwt = true\n[functions.b]\nverify_jwt = false\n# verify_jwt = false\n",
  });
  expect(findings).toMatchObject([
    { ruleId: "supabase/function-without-jwt", location: { startLine: 4 } },
  ]);
  expect(coverage.checks.find((c) => c.id === "supabase")?.status).toBe("partial");
});

describe("policies for all commands with one open condition", () => {
  const policy = (conditions: string) => `create policy "p" on notes for all ${conditions};`;
  const OWNER = "(auth.uid() = user_id)";
  const OPEN = "supabase/policy-allows-all-writes";
  it.each([
    ["everyone can delete", policy(`using (true) with check ${OWNER}`), [OPEN]],
    ["everyone can insert", policy(`using ${OWNER} with check (true)`), [OPEN]],
    ["both limited", policy(`using ${OWNER} with check ${OWNER}`), []],
    [
      "opened later",
      `${policy(`using ${OWNER} with check ${OWNER}`)} alter policy "p" on notes using (true);`,
      [OPEN],
    ],
    [
      "update needs both",
      `create policy "p" on notes for update using ${OWNER} with check (true);`,
      [],
    ],
  ])("%s", async (_name, sql, expected) => {
    expect(await rules(TABLE, RLS, sql)).toEqual(expected);
  });
});
