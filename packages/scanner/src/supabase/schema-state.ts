import type { Location } from "@patchly-cli/shared";
import type { Statement } from "./sql.ts";

interface PolicyDefinition {
  readonly name: string;
  readonly command: "all" | "select" | "insert" | "update" | "delete";
  readonly roles: readonly string[];
  readonly permissive: boolean;
  /** Syntax trees of the USING and WITH CHECK conditions. */
  readonly using: unknown;
  readonly check: unknown;
  readonly location: Location;
}

export interface Policy extends PolicyDefinition {
  /** The condition that decides is literally `true`. */
  readonly allowsAllReads: boolean;
  readonly allowsAllWrites: boolean;
  readonly usesUserMetadata: boolean;
}

export interface Table {
  readonly schema: string;
  readonly name: string;
  readonly rls: "never-set" | "enabled" | "disabled";
  /** Where RLS was last changed, or where the table was created. */
  readonly location: Location;
  readonly policies: ReadonlyMap<string, Policy>;
}

interface RangeVar {
  schemaname?: string;
  relname?: string;
  location?: number;
}

const DEFAULT_SCHEMA = "public";

/** Replays migrations in order and keeps the final state of tables and policies. */
export class SchemaState {
  readonly #tables = new Map<string, Table>();
  /** RLS may be turned on by SQL that is built at run time, which cannot be followed. */
  hasDynamicRls = false;

  get tables(): Table[] {
    return [...this.#tables.values()];
  }

  apply(statement: Statement, locate: (location: number | undefined) => Location): void {
    if ("CreateStmt" in statement) {
      const { relation, partbound } = statement.CreateStmt;
      // Rows of a partition are reached through its parent. Temporary tables disappear.
      if (!partbound && relation?.relpersistence !== "t") this.#create(relation, locate);
    } else if ("CreateTableAsStmt" in statement) {
      const { into, objtype } = statement.CreateTableAsStmt;
      if (objtype === "OBJECT_TABLE" && into?.rel?.relpersistence !== "t") {
        this.#create(into?.rel, locate);
      }
    } else if ("AlterTableStmt" in statement) {
      const { relation, cmds = [] } = statement.AlterTableStmt;
      for (const command of cmds) {
        const subtype = "AlterTableCmd" in command ? command.AlterTableCmd.subtype : undefined;
        const location = locate(relation?.location);
        if (subtype === "AT_EnableRowSecurity")
          this.#update(relation, { rls: "enabled", location });
        if (subtype === "AT_DisableRowSecurity")
          this.#update(relation, { rls: "disabled", location });
      }
    } else if ("RenameStmt" in statement) {
      const { renameType, relation, newname } = statement.RenameStmt;
      if (renameType === "OBJECT_TABLE" && newname) this.#move(relation, { name: newname });
    } else if ("AlterObjectSchemaStmt" in statement) {
      const { objectType, relation, newschema } = statement.AlterObjectSchemaStmt;
      if (objectType === "OBJECT_TABLE" && newschema) this.#move(relation, { schema: newschema });
    } else if ("CreatePolicyStmt" in statement) {
      this.#createPolicy(statement.CreatePolicyStmt, locate);
    } else if ("AlterPolicyStmt" in statement) {
      this.#alterPolicy(statement.AlterPolicyStmt, locate);
    } else if ("DropStmt" in statement) {
      this.#drop(statement.DropStmt);
    } else if ("DoStmt" in statement || "CreateFunctionStmt" in statement) {
      const body = JSON.stringify(statement);
      if (/enable\s+row\s+level\s+security/i.test(body.replaceAll(/\\[nrt]/g, " "))) {
        this.hasDynamicRls = true;
      }
    }
  }

  #create(relation: RangeVar | undefined, locate: (l: number | undefined) => Location): void {
    if (!relation?.relname) return;
    const key = keyOf(relation);
    // CREATE TABLE IF NOT EXISTS leaves an existing table as it is.
    if (this.#tables.has(key)) return;
    this.#tables.set(key, {
      schema: relation.schemaname ?? DEFAULT_SCHEMA,
      name: relation.relname,
      rls: "never-set",
      location: locate(relation.location),
      policies: new Map(),
    });
  }

  #update(relation: RangeVar | undefined, change: Partial<Table>): void {
    if (!relation?.relname) return;
    const table = this.#tables.get(keyOf(relation));
    if (table) this.#tables.set(keyOf(relation), { ...table, ...change });
  }

  #move(relation: RangeVar | undefined, change: { name?: string; schema?: string }): void {
    if (!relation?.relname) return;
    const table = this.#tables.get(keyOf(relation));
    if (!table) return;
    const moved = { ...table, ...change };
    this.#tables.delete(keyOf(relation));
    this.#tables.set(`${moved.schema}.${moved.name}`, moved);
  }

  #setPolicy(relation: RangeVar | undefined, policy: Policy): void {
    if (!relation?.relname) return;
    const table = this.#tables.get(keyOf(relation));
    if (!table) return;
    this.#update(relation, { policies: new Map(table.policies).set(policy.name, policy) });
  }

  #createPolicy(
    statement: Extract<Statement, { CreatePolicyStmt: unknown }>["CreatePolicyStmt"],
    locate: (l: number | undefined) => Location,
  ): void {
    const {
      policy_name: name,
      table,
      cmd_name = "all",
      permissive,
      roles,
      qual,
      with_check,
    } = statement;
    if (!name) return;
    const policy = createPolicy({
      name,
      command: cmd_name as Policy["command"],
      roles: roleNames(roles),
      permissive: permissive ?? false,
      using: qual,
      check: with_check,
      location: locate(table?.location),
    });
    this.#setPolicy(table, policy);
  }

  #alterPolicy(
    statement: Extract<Statement, { AlterPolicyStmt: unknown }>["AlterPolicyStmt"],
    locate: (l: number | undefined) => Location,
  ): void {
    const { policy_name: name, table, roles, qual, with_check } = statement;
    const old = table?.relname
      ? this.#tables.get(keyOf(table))?.policies.get(name ?? "")
      : undefined;
    if (!old) return;
    const policy = createPolicy({
      ...old,
      roles: roles ? roleNames(roles) : old.roles,
      using: qual ?? old.using,
      check: with_check ?? old.check,
      location: locate(table?.location),
    });
    this.#setPolicy(table, policy);
  }

  #drop(statement: Extract<Statement, { DropStmt: unknown }>["DropStmt"]): void {
    for (const object of statement.objects ?? []) {
      const names = nameParts(object);
      if (statement.removeType === "OBJECT_TABLE") {
        this.#tables.delete(
          names.length > 1 ? names.slice(-2).join(".") : `${DEFAULT_SCHEMA}.${names.join("")}`,
        );
      } else if (statement.removeType === "OBJECT_SCHEMA") {
        for (const [key, table] of this.#tables)
          if (table.schema === names[0]) this.#tables.delete(key);
      } else if (statement.removeType === "OBJECT_POLICY") {
        const [policy, relname, schemaname] = [...names].reverse();
        if (!policy || !relname) continue;
        const relation = { relname, ...(schemaname ? { schemaname } : {}) };
        const policies = new Map(this.#tables.get(keyOf(relation))?.policies);
        policies.delete(policy);
        this.#update(relation, { policies });
      }
    }
  }
}

const keyOf = ({ schemaname = DEFAULT_SCHEMA, relname = "" }: RangeVar) =>
  `${schemaname}.${relname}`;

function nameParts(node: unknown): string[] {
  const { List, String: text } = node as {
    List?: { items?: unknown[] };
    String?: { sval?: string };
  };
  if (List) return (List.items ?? []).flatMap(nameParts);
  return text?.sval === undefined ? [] : [text.sval];
}

function roleNames(roles: readonly unknown[] | undefined): string[] {
  return (roles ?? []).map((role) => {
    const { RoleSpec } = role as { RoleSpec?: { roletype?: string; rolename?: string } };
    return RoleSpec?.rolename ?? "public";
  });
}

function isAlwaysTrue(node: unknown): boolean {
  const { A_Const } = (node ?? {}) as { A_Const?: { boolval?: { boolval?: boolean } } };
  return A_Const?.boolval?.boolval === true;
}

const createPolicy = (definition: PolicyDefinition): Policy => ({
  ...definition,
  allowsAllReads:
    (definition.command === "select" || definition.command === "all") &&
    isAlwaysTrue(definition.using),
  allowsAllWrites: allowsAllWrites(definition),
  usesUserMetadata: readsUserMetadata([definition.using, definition.check]),
});

/** USING selects the existing rows that can be changed, and WITH CHECK the rows that can be written. */
function allowsAllWrites({ command, using, check }: PolicyDefinition): boolean {
  // Without WITH CHECK, the USING condition also applies to new rows.
  const newRows = check ?? using;
  switch (command) {
    case "select":
      return false;
    case "insert":
      return isAlwaysTrue(check);
    case "delete":
      return isAlwaysTrue(using);
    case "update":
      return isAlwaysTrue(using) && isAlwaysTrue(newRows);
    case "all":
      // Deleting only looks at USING, and inserting only at WITH CHECK, so one open side is enough.
      return isAlwaysTrue(using) || isAlwaysTrue(newRows);
  }
}

const readsUserMetadata = (conditions: readonly unknown[]) =>
  /"(?:raw_)?user_meta_?data"/.test(JSON.stringify(conditions));
