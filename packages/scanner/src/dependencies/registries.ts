import { parse } from "yaml";
import type { ScannedFile } from "../detector.ts";
import { isObject, objectEntries, text, type LockedPackage } from "./lockfile.ts";

const PUBLIC_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"]);

function isPublicUrl(url: string): boolean {
  const parsed = URL.parse(url);
  return parsed !== null && /^https?:$/.test(parsed.protocol) && PUBLIC_HOSTS.has(parsed.hostname);
}
const isWebUrl = (url: string) => /^https?:/i.test(url);

/** Registry settings from the project's .npmrc, .yarnrc, .yarnrc.yml and pnpm-workspace.yaml. */
export interface Registries {
  readonly isDefaultPublic: boolean;
  /** Scopes such as "@acme" that come from another registry. */
  readonly privateScopes: ReadonlySet<string>;
}

export async function readRegistries(files: readonly ScannedFile[]): Promise<Registries> {
  let isDefaultPublic = true;
  const privateScopes = new Set<string>();
  const add = (scope: string | undefined, url: string) => {
    if (isPublicUrl(url)) return;
    if (scope) privateScopes.add(scope);
    else isDefaultPublic = false;
  };

  for (const file of files) {
    if (file.name === ".npmrc" || file.name === ".yarnrc") {
      const source = (await file.read()) ?? "";
      for (const match of source.matchAll(
        /^[ \t]*"?(?:(@[^:\s"]+):)?registry"?[ \t]*[= \t][ \t]*"?([^\s"]+)/gm,
      )) {
        add(match[1], match[2] ?? "");
      }
    } else if (file.name === ".yarnrc.yml") {
      const settings = parseYaml((await file.read()) ?? "");
      const server = text(settings.npmRegistryServer);
      if (server) add(undefined, server);
      for (const [scope, { npmRegistryServer }] of objectEntries(settings.npmScopes)) {
        if (typeof npmRegistryServer === "string") add(`@${scope}`, npmRegistryServer);
      }
    } else if (file.name === "pnpm-workspace.yaml") {
      const settings = parseYaml((await file.read()) ?? "");
      const registry = text(settings.registry);
      if (registry) add(undefined, registry);
      const registries = isObject(settings.registries) ? Object.entries(settings.registries) : [];
      for (const [key, value] of registries) {
        // Either `"@scope": address`, or `address: { scopes: ["@scope"] }`.
        if (typeof value === "string") add(key === "default" ? undefined : key, value);
        else if (isObject(value) && Array.isArray(value.scopes)) {
          for (const scope of value.scopes) if (typeof scope === "string") add(scope, key);
        }
      }
    }
  }
  return { isDefaultPublic, privateScopes };
}

function parseYaml(source: string): Record<string, unknown> {
  try {
    const value: unknown = parse(source, { logLevel: "silent" });
    return isObject(value) ? value : {};
  } catch {
    return {};
  }
}

export type Origin = "public" | "private" | "local";

/** Where a package came from. Only names of public packages may be looked up online. */
export function originOf({ name, url }: LockedPackage, registries: Registries): Origin {
  const scope = name.startsWith("@") ? name.slice(0, name.indexOf("/")) : null;
  // This comes first: a proxy can record a public-looking address for a private package.
  if (scope && registries.privateScopes.has(scope)) return "private";
  if (url !== null) return isPublicUrl(url) ? "public" : isWebUrl(url) ? "private" : "local";
  return registries.isDefaultPublic ? "public" : "private";
}
