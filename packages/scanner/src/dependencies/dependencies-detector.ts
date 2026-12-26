import type { Diagnostic } from "@patchly-cli/shared";
import { valid } from "semver";
import type { Detector, DetectorResult, FindingDraft, ScannedFile } from "../detector.ts";
import { LineIndex } from "../line-index.ts";
import { createDependencyFinding, selectAdvisories } from "./advisory.ts";
import {
  LockfileError,
  type LockedPackage,
  type Lockfile,
  type LockfileParser,
} from "./lockfile.ts";
import { parseNpmLockfile } from "./npm-lockfile.ts";
import { OsvError, queryOsv, RETRY_DELAYS_MS, type Fetch } from "./osv.ts";
import { parsePnpmLockfile } from "./pnpm-lockfile.ts";
import { originOf, readRegistries } from "./registries.ts";
import { parseYarnLockfile } from "./yarn-lockfile.ts";

export interface DependencyOptions {
  readonly fetch: Fetch;
  /** Package names that are never sent. "*" matches any text. */
  readonly excludePackages: readonly string[];
  /** Also look up packages from registries other than npmjs.org. */
  readonly includePrivateRegistries: boolean;
  /** Waiting times before each new attempt when the service is busy. */
  readonly retryDelaysMs?: readonly number[];
}

const PARSERS: Readonly<Record<string, [Lockfile["manager"], LockfileParser]>> = {
  "package-lock.json": ["npm", parseNpmLockfile],
  "npm-shrinkwrap.json": ["npm", parseNpmLockfile],
  "pnpm-lock.yaml": ["pnpm", parsePnpmLockfile],
  "yarn.lock": ["yarn", parseYarnLockfile],
};

export function createDependenciesDetector(options: DependencyOptions): Detector {
  return {
    id: "dependencies",
    name: "Known vulnerabilities in dependencies",
    async run({ files, manifests, offline }) {
      const skipped = (reason: string): DetectorResult => ({
        findings: [],
        status: "skipped",
        reason,
      });
      const lockfileFiles = files.filter((f) => Object.hasOwn(PARSERS, f.name));
      if (lockfileFiles.length === 0) {
        if (manifests.length === 0) {
          return {
            findings: [],
            status: "not-applicable",
            reason: "No package.json or lockfile found.",
          };
        }
        return skipped(
          "No lockfile found, so the installed versions are unknown. Run your package manager's install command to create one.",
        );
      }
      if (offline) return skipped("Offline mode: dependencies were not checked.");

      const { lockfiles, sources, diagnostics } = await readLockfiles(lockfileFiles, manifests);
      if (lockfiles.length === 0) {
        // Nothing was checked, so this must not look like a pass.
        return {
          findings: [],
          diagnostics,
          status: "failed",
          reason: "No lockfile could be read, so dependencies were not checked.",
        };
      }
      const registries = await readRegistries(files);
      const isExcluded = matcher(options.excludePackages);

      let notSent = 0;
      const wanted: { lockfile: Lockfile; item: LockedPackage }[] = [];
      for (const lockfile of lockfiles) {
        for (const item of lockfile.packages) {
          const origin = originOf(item, registries);
          const isAllowed =
            origin === "public" || (origin === "private" && options.includePrivateRegistries);
          if (isAllowed && !isExcluded(item.name) && valid(item.version))
            wanted.push({ lockfile, item });
          else notSent++;
        }
      }

      const gaps = [
        diagnostics.length > 0 &&
          `${diagnostics.length} of ${lockfileFiles.length} lockfiles could not be read`,
        notSent > 0 &&
          `${notSent} ${notSent === 1 ? "package was" : "packages were"} not looked up (from another registry, git or a folder, or excluded)`,
      ].filter((gap) => gap !== false);
      const reason = gaps.length === 0 ? undefined : `${gaps.join(". ")}.`;

      const keyOf = ({ name, version }: LockedPackage) => `${name}@${version}`;
      const unique = [...new Map(wanted.map(({ item }) => [keyOf(item), item])).values()];
      let result;
      try {
        const packages = unique.map(({ name, version }) => ({ name, version }));
        result = await queryOsv(packages, options.fetch, options.retryDelaysMs ?? RETRY_DELAYS_MS);
      } catch (error) {
        if (!(error instanceof OsvError)) throw error;
        return {
          findings: [],
          diagnostics,
          status: "failed",
          reason: `The OSV vulnerability database could not be used: ${error.message}. Dependencies were not checked. Try again, or use --offline to skip this check.`,
        };
      }

      const advisories = new Map(
        unique.map((item, i) => {
          const found = (result.ids[i] ?? []).flatMap((id) => result.advisories.get(id) ?? []);
          return [keyOf(item), selectAdvisories(found)];
        }),
      );
      const findings: FindingDraft[] = [];
      const seen = new Set<string>();
      // Direct dependencies first, so a package installed both ways is reported as direct.
      wanted.sort((a, b) => Number(b.item.isDirect) - Number(a.item.isDirect));
      for (const { lockfile, item } of wanted) {
        const key = `${lockfile.path}|${keyOf(item)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const list = advisories.get(keyOf(item)) ?? [];
        if (list.length === 0) continue;
        const line = findLine(sources.get(lockfile.path) ?? "", item.marker);
        for (const advisory of list)
          findings.push(createDependencyFinding(advisory, item, lockfile, line));
      }
      return reason === undefined
        ? { findings, status: "completed" }
        : { findings, diagnostics, status: "partial", reason };
    },
  };
}

async function readLockfiles(
  files: readonly ScannedFile[],
  manifests: Parameters<LockfileParser>[1],
): Promise<{ lockfiles: Lockfile[]; sources: Map<string, string>; diagnostics: Diagnostic[] }> {
  const lockfiles: Lockfile[] = [];
  const sources = new Map<string, string>();
  const diagnostics: Diagnostic[] = [];
  for (const file of files) {
    const entry = PARSERS[file.name];
    const source = await file.read();
    if (!entry) continue;
    const fail = (why: string) => {
      const message = `This lockfile was not checked because ${why}.`;
      diagnostics.push({ level: "warning", message, path: file.path });
    };
    if (source === null) {
      fail("it could not be read");
      continue;
    }
    const [manager, parse] = entry;
    const directory = file.path.slice(0, -file.name.length);
    try {
      const nearby = manifests.filter((m) => m.path.startsWith(directory));
      lockfiles.push({ path: file.path, manager, packages: parse(source, nearby) });
      sources.set(file.path, source);
    } catch (error) {
      if (!(error instanceof LockfileError)) throw error;
      fail(error.message);
    }
  }
  return { lockfiles, sources, diagnostics };
}

/** The line where a package's entry starts. The marker opens a line, apart from indentation and quotes. */
function findLine(source: string, marker: string): number | null {
  for (let at = source.indexOf(marker); at !== -1; at = source.indexOf(marker, at + 1)) {
    const lineStart = source.lastIndexOf("\n", at) + 1;
    const next = source[at + marker.length];
    const isWhole = marker.endsWith("{") || next === undefined || /[:,'"]/.test(next);
    if (isWhole && /^[\s'"]*$/.test(source.slice(lineStart, at))) {
      return new LineIndex(source).position(at).line;
    }
  }
  return null;
}

function matcher(patterns: readonly string[]): (name: string) => boolean {
  const tests = patterns.map(
    (p) =>
      new RegExp(
        `^${p
          .split(/\*+/)
          .map((part) => part.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"))
          .join(".*")}$`,
      ),
  );
  return (name) => tests.some((test) => test.test(name));
}
