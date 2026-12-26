import type { Diagnostic, Project } from "@patchly-cli/shared";
import { z } from "zod";
import type { ScannedFile } from "./detector.ts";

const dependencyMap = z.record(z.string(), z.string()).catch({});

const manifestSchema = z.object({
  name: z.string().min(1).max(214).optional().catch(undefined),
  packageManager: z.string().optional().catch(undefined),
  dependencies: dependencyMap.default({}),
  devDependencies: dependencyMap.default({}),
  optionalDependencies: dependencyMap.default({}),
});

export interface Manifest extends z.infer<typeof manifestSchema> {
  readonly path: string;
}

/** The first matching package decides the label. Order is the order shown to users. */
const PROJECT_TYPES: readonly (readonly [label: string, packages: readonly string[]])[] = [
  ["Next.js", ["next"]],
  ["Nuxt", ["nuxt"]],
  ["Remix", ["@remix-run/react", "@remix-run/node"]],
  ["React Router", ["@react-router/dev"]],
  ["SvelteKit", ["@sveltejs/kit"]],
  ["Astro", ["astro"]],
  ["React", ["react"]],
  ["Vue", ["vue"]],
  ["Svelte", ["svelte"]],
  ["Angular", ["@angular/core"]],
  ["NestJS", ["@nestjs/core"]],
  ["Express", ["express"]],
  ["Fastify", ["fastify"]],
  ["Koa", ["koa"]],
  ["Hono", ["hono"]],
  ["Vite", ["vite"]],
  ["Supabase", ["@supabase/supabase-js", "@supabase/ssr"]],
];

const PACKAGE_MANAGERS = ["npm", "pnpm", "yarn"] as const;
const LOCKFILE_MANAGER: Readonly<Record<string, Project["packageManagers"][number]>> = {
  "package-lock.json": "npm",
  "npm-shrinkwrap.json": "npm",
  "pnpm-lock.yaml": "pnpm",
  "yarn.lock": "yarn",
};

export async function detectProject(
  files: readonly ScannedFile[],
): Promise<{ project: Project; manifests: Manifest[]; diagnostics: Diagnostic[] }> {
  const manifests: Manifest[] = [];
  const diagnostics: Diagnostic[] = [];

  for (const file of files) {
    if (file.name !== "package.json") continue;
    const text = await file.read();
    if (text === null) continue;
    const manifest = manifestSchema.safeParse(parseJson(text));
    if (manifest.success) {
      manifests.push({ path: file.path, ...manifest.data });
    } else {
      // The parser's own message quotes file content, so it is not repeated here.
      diagnostics.push({
        level: "warning",
        message: "This is not a valid package.json.",
        path: file.path,
      });
    }
  }

  const packages = new Set(
    manifests.flatMap((m) => [
      ...Object.keys(m.dependencies),
      ...Object.keys(m.devDependencies),
      ...Object.keys(m.optionalDependencies),
    ]),
  );
  const names = new Set(files.map((f) => f.name));
  const types = PROJECT_TYPES.filter(([, any]) => any.some((p) => packages.has(p))).map(([t]) => t);
  if (manifests.length > 0) types.push("Node.js");
  if (packages.has("typescript") || names.has("tsconfig.json")) types.push("TypeScript");

  const managers = new Set(files.map((f) => LOCKFILE_MANAGER[f.name]));
  for (const { packageManager } of manifests) {
    managers.add(PACKAGE_MANAGERS.find((m) => packageManager?.startsWith(`${m}@`)));
  }

  return {
    project: {
      name: manifests.find((m) => m.path === "package.json")?.name ?? null,
      types,
      packageManagers: PACKAGE_MANAGERS.filter((m) => managers.has(m)),
    },
    manifests,
    diagnostics,
  };
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
