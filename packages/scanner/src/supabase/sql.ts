import type { ParseResult } from "libpg-query";

/** libpg-query loads a WebAssembly build of PostgreSQL's parser, so load it only when needed. */
const loadParser = () => import("libpg-query");

type RawStatement = NonNullable<ParseResult["stmts"]>[number];
export type Statement = NonNullable<RawStatement["stmt"]>;

export interface ParsedSql {
  readonly statements: readonly {
    readonly statement: Statement;
    /** Turns a position in this statement's tree into a position in the file's text. */
    readonly offset: (location: number | undefined) => number;
  }[];
  /** Statements that could not be parsed. */
  readonly failures: number;
}

export async function parseSql(text: string): Promise<ParsedSql> {
  const { parse, scan } = await loadParser();
  const bytes = Buffer.from(text);
  const toOffset = byteToCharacter(text, bytes);

  const convert = (result: ParseResult, base: number) =>
    (result.stmts ?? []).flatMap(({ stmt, stmt_location = 0 }) =>
      stmt
        ? [
            {
              statement: stmt,
              offset: (location: number | undefined) =>
                toOffset(base + (location ?? stmt_location)),
            },
          ]
        : [],
    );

  try {
    return { statements: convert(await parse(text), 0), failures: 0 };
  } catch {
    // One unusual statement fails the whole file, so try them one at a time.
  }

  let ends: number[];
  try {
    const { tokens } = await scan(text);
    ends = tokens.filter((token) => token.text === ";").map((token) => token.end);
  } catch {
    return { statements: [], failures: 1 };
  }
  const statements: ParsedSql["statements"][number][] = [];
  let failures = 0;
  let start = 0;
  for (const end of [...ends, bytes.length]) {
    const part = bytes.subarray(start, end).toString();
    try {
      if (part.trim() !== "") statements.push(...convert(await parse(part), start));
    } catch {
      failures++;
    }
    start = end;
  }
  return { statements, failures };
}

/** PostgreSQL counts bytes, but the rest of the scanner counts characters. */
function byteToCharacter(text: string, bytes: Uint8Array): (byte: number) => number {
  if (bytes.length === text.length) return (byte) => byte;
  const offsets = new Uint32Array(bytes.length + 1);
  let characters = 0;
  bytes.forEach((byte, i) => {
    offsets[i] = characters;
    // Continuation bytes add nothing. Four-byte sequences become two UTF-16 units.
    if ((byte & 0xc0) !== 0x80) characters += byte >= 0xf0 ? 2 : 1;
  });
  offsets[bytes.length] = characters;
  return (byte) => offsets[byte] ?? characters;
}
