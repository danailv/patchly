import {
  isFolder,
  isObject,
  LockfileError,
  objectEntries,
  splitSpec,
  text,
  type LockedPackage,
  type LockfileParser,
} from "./lockfile.ts";

const MODULES = "node_modules/";

export const parseNpmLockfile: LockfileParser = (source, manifests) => {
  let lockfile: unknown;
  try {
    lockfile = JSON.parse(source);
  } catch {
    throw new LockfileError("it is not valid JSON");
  }
  if (!isObject(lockfile)) throw new LockfileError("it has an unknown structure");
  if (isObject(lockfile.packages)) return fromPackages(lockfile.packages);
  if (isObject(lockfile.dependencies)) {
    return fromTree(
      lockfile.dependencies,
      new Set(
        manifests.flatMap((m) =>
          [m.dependencies, m.devDependencies, m.optionalDependencies].flatMap(Object.keys),
        ),
      ),
    );
  }
  if (lockfile.lockfileVersion !== undefined) return [];
  throw new LockfileError("it has an unknown structure");
};

/** Versions 2 and 3: a flat map from install path to package. */
function fromPackages(entries: Record<string, unknown>): LockedPackage[] {
  const direct = new Set<string>();
  for (const [path, entry] of objectEntries(entries)) {
    // The root package and workspaces are the entries outside node_modules.
    if (path.includes(MODULES)) continue;
    const own = path === "" ? "" : `${path}/`;
    for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
      const names = isObject(entry[field]) ? Object.keys(entry[field]) : [];
      for (const name of names) {
        const nested = `${own}${MODULES}${name}`;
        direct.add(nested in entries ? nested : `${MODULES}${name}`);
      }
    }
  }
  return objectEntries(entries).flatMap(([path, entry]) => {
    const version = text(entry.version);
    if (!path.includes(MODULES) || entry.link === true || !version) return [];
    if (isFolder(text(entry.resolved) ?? "")) return [];
    const installedAs = path.slice(path.lastIndexOf(MODULES) + MODULES.length);
    return [
      {
        name: text(entry.name) ?? installedAs,
        version,
        isDirect: direct.has(path),
        url: text(entry.resolved),
        marker: `${JSON.stringify(path)}: {`,
      },
    ];
  });
}

/** Version 1: nested dependencies. */
function fromTree(root: Record<string, unknown>, direct: ReadonlySet<string>): LockedPackage[] {
  const packages: LockedPackage[] = [];
  const pending = [{ entries: root, isTop: true }];
  for (let next = pending.pop(); next; next = pending.pop()) {
    for (const [installedAs, entry] of objectEntries(next.entries)) {
      const recorded = text(entry.version) ?? "";
      if (isObject(entry.dependencies)) pending.push({ entries: entry.dependencies, isTop: false });
      if (isFolder(recorded)) continue;
      const alias = recorded.startsWith("npm:") ? splitSpec(recorded.slice(4)) : null;
      packages.push({
        name: alias?.name ?? installedAs,
        version: alias?.version ?? recorded,
        isDirect: next.isTop && direct.has(installedAs),
        // For git, file and link dependencies, the version field holds the address.
        url: text(entry.resolved) ?? (/^[a-z+]+:/i.test(recorded) && !alias ? recorded : null),
        marker: `${JSON.stringify(installedAs)}: {`,
      });
    }
  }
  return packages;
}
