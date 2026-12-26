import { parseSyml } from "@yarnpkg/parsers";
import {
  allDependencies,
  isFolder,
  isObject,
  LockfileError,
  objectEntries,
  splitSpec,
  text,
  type LockedPackage,
  type LockfileParser,
} from "./lockfile.ts";

/** Reads the formats of Yarn 1 (classic) and Yarn 2 and later. */
export const parseYarnLockfile: LockfileParser = (source, manifests) => {
  let lockfile: unknown;
  try {
    lockfile = parseSyml(source);
  } catch {
    throw new LockfileError("it could not be parsed");
  }
  if (!isObject(lockfile)) throw new LockfileError("it has an unknown structure");

  // Yarn 2 adds "npm:" to ranges that have no protocol.
  const direct = new Set(
    manifests.flatMap((m) =>
      Object.entries(allDependencies(m)).flatMap(([name, range]) => [
        `${name}@${range}`,
        `${name}@npm:${range}`,
      ]),
    ),
  );
  return objectEntries(lockfile).flatMap(([key, entry]): LockedPackage[] => {
    const version = text(entry.version);
    const descriptors = key.split(/,\s*/);
    if (key === "__metadata" || !version) return [];
    const isDirect = descriptors.some((d) => direct.has(d));
    const marker = descriptors[0] ?? key;

    const resolution = text(entry.resolution);
    if (resolution !== null) {
      const resolved = parseResolution(resolution);
      return resolved ? [{ ...resolved, isDirect, marker }] : [];
    }
    const requested = splitSpec(marker);
    if (!requested || isFolder(requested.version)) return [];
    const alias = requested.version.startsWith("npm:")
      ? splitSpec(requested.version.slice(4))
      : null;
    // Without an address, the package came from a folder or a git repository.
    const url = text(entry.resolved) ?? "local:";
    return [{ name: alias?.name ?? requested.name, version, isDirect, url, marker }];
  });
};

/** Handles "lodash@npm:4.17.20" and patched packages, which wrap the original. */
function parseResolution(
  resolution: string,
): Pick<LockedPackage, "name" | "version" | "url"> | null {
  const spec = splitSpec(resolution);
  if (!spec || isFolder(spec.version)) return null;
  if (spec.version.startsWith("patch:")) {
    const original = /^patch:(.+?)#/.exec(spec.version)?.[1];
    // A patch can fix a vulnerability, but it can also do something else, so check it anyway.
    return original && !original.startsWith("patch:")
      ? parseResolution(safeDecode(original))
      : null;
  }
  if (!spec.version.startsWith("npm:")) return { ...spec, url: "local:" };
  const [version = "", parameters] = spec.version.slice(4).split("::");
  const archive = new URLSearchParams(parameters).get("__archiveUrl");
  return { name: spec.name, version, url: archive };
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
