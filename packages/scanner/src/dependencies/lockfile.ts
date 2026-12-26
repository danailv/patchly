import type { DependencyDetails } from "@patchly-cli/shared";
import type { Manifest } from "../project.ts";

/** One installed package version, as recorded in a lockfile. */
export interface LockedPackage {
  /** The real package name, also when it is installed under an alias. */
  readonly name: string;
  readonly version: string;
  readonly isDirect: boolean;
  /** Download address, when the lockfile records one. */
  readonly url: string | null;
  /** Text at the start of the entry, used to find its line. */
  readonly marker: string;
}

export interface Lockfile {
  readonly path: string;
  readonly manager: DependencyDetails["packageManager"];
  readonly packages: readonly LockedPackage[];
}

export type LockfileParser = (text: string, manifests: readonly Manifest[]) => LockedPackage[];

/** Thrown with a message that is safe to show. It never quotes the file. */
export class LockfileError extends Error {}

export const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export const text = (value: unknown): string | null => (typeof value === "string" ? value : null);

/** Entries of an object whose values are objects. Anything else is ignored. */
export const objectEntries = (value: unknown): [string, Record<string, unknown>][] =>
  isObject(value)
    ? Object.entries(value).filter((e): e is [string, Record<string, unknown>] => isObject(e[1]))
    : [];

/** Splits "name@1.0.0" and "@scope/name@1.0.0" at the separating "@". */
export function splitSpec(spec: string): { name: string; version: string } | null {
  const at = spec.indexOf("@", 1);
  return at === -1 ? null : { name: spec.slice(0, at), version: spec.slice(at + 1) };
}

export const allDependencies = (manifest: Manifest) => ({
  ...manifest.dependencies,
  ...manifest.devDependencies,
  ...manifest.optionalDependencies,
});

/** Folders in or near the project hold the user's own code, not published packages. */
export const isFolder = (address: string) => /^(?:file|link|portal|workspace):/.test(address);
