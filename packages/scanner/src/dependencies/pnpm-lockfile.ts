import { parseAllDocuments } from "yaml";
import {
  isObject,
  LockfileError,
  objectEntries,
  splitSpec,
  text,
  type LockedPackage,
  type LockfileParser,
} from "./lockfile.ts";

const SUPPORTED = /^(?:6\.\d+|9\.\d+)$/;

/** Removes the leading "/" of version 6 and the "(peer@1.0.0)" suffix. */
const cleanKey = (key: string) => key.replace(/^\//, "").replace(/\(.*$/s, "");

export const parsePnpmLockfile: LockfileParser = (source) => {
  // Newer pnpm versions put its own tools in a separate YAML document in the same file.
  const documents = parseAllDocuments(source, { logLevel: "silent" });
  if ("empty" in documents) return [];
  const packages: LockedPackage[] = [];
  for (const document of documents) {
    if (document.errors.length > 0) throw new LockfileError("it is not valid YAML");
    let lockfile: unknown;
    try {
      lockfile = document.toJS();
    } catch {
      // The library stops when aliases would expand to an enormous result.
      throw new LockfileError("it could not be parsed");
    }
    if (lockfile === null) continue;
    if (!isObject(lockfile)) throw new LockfileError("it has an unknown structure");
    const version = String(lockfile.lockfileVersion);
    if (!SUPPORTED.test(version)) {
      throw new LockfileError("its format version is not supported (6 and 9 are)");
    }
    packages.push(...fromDocument(lockfile));
  }
  return packages;
};

function fromDocument(lockfile: Record<string, unknown>): LockedPackage[] {
  const direct = new Set<string>();
  // Version 6 lists the dependencies at the top level when there is only one project.
  const importers = isObject(lockfile.importers)
    ? objectEntries(lockfile.importers)
    : [["", lockfile] as const];
  for (const [, importer] of importers) {
    for (const [field, dependencies] of objectEntries(importer)) {
      if (!/dependencies$/i.test(field)) continue;
      for (const [name, dependency] of objectEntries(dependencies)) {
        const version = cleanKey(text(dependency.version) ?? "");
        // An alias records the full "name@version" of the real package.
        direct.add(splitSpec(version) ? version : `${name}@${version}`);
      }
    }
  }
  return objectEntries(lockfile.packages).flatMap(([key, entry]) => {
    const spec = splitSpec(cleanKey(key));
    const resolution = isObject(entry.resolution) ? entry.resolution : {};
    if (!spec) return [];
    const isLocal = resolution.type === "git" || resolution.type === "directory";
    const address = /^[a-z+]+:/i.test(spec.version) ? spec.version : null;
    return [
      {
        name: spec.name,
        version: text(entry.version) ?? spec.version,
        isDirect: direct.has(`${spec.name}@${spec.version}`),
        url: text(resolution.tarball) ?? address ?? (isLocal ? "local:" : null),
        marker: key,
      },
    ];
  });
}
