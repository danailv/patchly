import { setTimeout as sleep } from "node:timers/promises";
import { z } from "zod";

const API = "https://api.osv.dev/v1";
const QUERIES_PER_REQUEST = 500;
const MAX_PAGES = 20;
/** Advisories are fetched one by one, so this mostly decides how long a scan takes. */
const PARALLEL_REQUESTS = 25;
const TIMEOUT_MS = 20_000;
export const RETRY_DELAYS_MS: readonly number[] = [500, 2000];

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export interface PackageVersion {
  readonly name: string;
  readonly version: string;
}

const eventSchema = z.object({
  introduced: z.string().optional(),
  fixed: z.string().optional(),
  last_affected: z.string().optional(),
});
const advisorySchema = z.object({
  id: z.string().regex(/^[\w-]{1,100}$/),
  summary: z.string().optional(),
  aliases: z.array(z.string()).default([]),
  withdrawn: z.string().optional(),
  database_specific: z
    .object({ severity: z.string().optional().catch(undefined) })
    .optional()
    .catch(undefined),
  affected: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }).optional(),
        ranges: z.array(z.object({ type: z.string(), events: z.array(eventSchema) })).default([]),
        versions: z.array(z.string()).default([]),
      }),
    )
    .default([]),
});
export type Advisory = z.infer<typeof advisorySchema>;

const batchSchema = z.object({
  results: z.array(
    z.object({
      vulns: z.array(z.object({ id: advisorySchema.shape.id })).default([]),
      next_page_token: z.string().optional(),
    }),
  ),
});

/** The database could not be reached or gave an unusable answer. The message is safe to show. */
export class OsvError extends Error {}

export interface OsvResult {
  /** Advisory ids for each package, in the order they were asked. */
  readonly ids: readonly (readonly string[])[];
  readonly advisories: ReadonlyMap<string, Advisory>;
}

/** Looks up known vulnerabilities. Sends package names and versions, and nothing else. */
export async function queryOsv(
  packages: readonly PackageVersion[],
  fetch: Fetch,
  retryDelaysMs: readonly number[],
): Promise<OsvResult> {
  const request = createRequest(fetch, retryDelaysMs);
  const ids = packages.map((): string[] => []);
  let pending: { index: number; page_token?: string }[] = packages.map((_, index) => ({ index }));
  for (let page = 0; pending.length > 0; page++) {
    if (page === MAX_PAGES) throw new OsvError("the answer had too many pages");
    const chunks = Array.from({ length: Math.ceil(pending.length / QUERIES_PER_REQUEST) }, (_, i) =>
      pending.slice(i * QUERIES_PER_REQUEST, (i + 1) * QUERIES_PER_REQUEST),
    );
    const next: typeof pending = [];
    await inParallel(chunks, async (chunk) => {
      const queries = chunk.map(({ index, page_token }) => ({
        package: { ecosystem: "npm", name: packages[index]?.name },
        version: packages[index]?.version,
        ...(page_token ? { page_token } : {}),
      }));
      const { results } = await request(`${API}/querybatch`, batchSchema, { queries });
      if (results.length !== chunk.length) throw new OsvError("the answer was incomplete");
      results.forEach(({ vulns, next_page_token }, i) => {
        const index = chunk[i]?.index ?? 0;
        ids[index]?.push(...vulns.map((v) => v.id));
        if (next_page_token) next.push({ index, page_token: next_page_token });
      });
    });
    pending = next;
  }

  const advisories = new Map<string, Advisory>();
  await inParallel([...new Set(ids.flat())], async (id) => {
    advisories.set(id, await request(`${API}/vulns/${id}`, advisorySchema));
  });
  return { ids, advisories };
}

const createRequest = (fetch: Fetch, retryDelaysMs: readonly number[]) =>
  async function request<T>(url: string, schema: z.ZodType<T>, body?: unknown): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const delay = retryDelaysMs[attempt];
      let problem: string;
      try {
        const response = await fetch(url, {
          redirect: "error",
          signal: AbortSignal.timeout(TIMEOUT_MS),
          ...(body === undefined
            ? {}
            : {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify(body),
              }),
        });
        if (response.ok) {
          const parsed = schema.safeParse(await response.json());
          if (parsed.success) return parsed.data;
          throw new OsvError("the answer had an unexpected format");
        }
        problem = `it answered with status ${response.status}`;
        const isTemporary = response.status === 429 || response.status >= 500;
        if (!isTemporary) throw new OsvError(problem);
      } catch (error) {
        if (error instanceof OsvError) throw error;
        const isTimeout = error instanceof Error && error.name === "TimeoutError";
        problem = isTimeout ? "it did not answer in time" : "the connection failed";
      }
      if (delay === undefined) throw new OsvError(problem);
      await sleep(delay);
    }
  };

/** Stops starting new work after the first failure. */
async function inParallel<T>(items: readonly T[], work: (item: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(
    Array.from({ length: Math.min(PARALLEL_REQUESTS, queue.length) }, async () => {
      for (let item = queue.shift(); item !== undefined; item = queue.shift()) {
        try {
          await work(item);
        } catch (error) {
          queue.length = 0;
          throw error;
        }
      }
    }),
  );
}
