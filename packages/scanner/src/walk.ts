import { constants, type Dirent } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { dirname, join, relative, sep } from "node:path";
import type { Diagnostic } from "@patchly-cli/shared";
import ignore, { type Ignore } from "ignore";
import type { ScannedFile } from "./detector.ts";

export const SKIP_REASONS = {
  excluded: "In an excluded directory (dependencies, build output or version control)",
  gitignored: "Ignored by .gitignore",
  symlink: "Symbolic link",
  tooLarge: "Larger than the size limit",
  binary: "Binary file",
  unreadable: "Could not be read",
  special: "Not a regular file",
} as const;
type SkipReason = keyof typeof SKIP_REASONS;

const EXCLUDED_DIRECTORIES = new Set([
  "node_modules",
  "bower_components",
  "jspm_packages",
  ".git",
  ".hg",
  ".svn",
  ".pnpm-store",
  "dist",
  "build",
  "out",
  "coverage",
  "storybook-static",
  ".next",
  ".nuxt",
  ".output",
  ".svelte-kit",
  ".astro",
  ".angular",
  ".turbo",
  ".cache",
  ".parcel-cache",
  ".vercel",
  ".netlify",
  ".venv",
  "__pycache__",
]);

const LOCKFILES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
]);
/** Say what is installed and from which registry. */
const PACKAGE_SETTINGS = new Set([
  "package.json",
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  "pnpm-workspace.yaml",
]);
const BINARY_EXTENSION =
  /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|woff2?|ttf|otf|eot|mp[34]|m4a|mov|webm|ogg|wav|flac|pdf|zip|gz|tgz|bz2|xz|br|7z|rar|jar|wasm|node|so|dll|dylib|exe|bin|sqlite3?|db)$/i;

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
/** Each `**` makes matching a deep path about 20 times slower, so very wild patterns are dropped. */
const MAX_PATTERN_WILDCARDS = 4;
export const isUsablePattern = (pattern: string) =>
  pattern.length <= 1000 && (pattern.match(/\*+/g)?.length ?? 0) <= MAX_PATTERN_WILDCARDS;

export const isEnvFile = (name: string) => /^\.env(?:\..+)?$/.test(name);

/** Files a check needs even when git ignores them. */
const isAlwaysInspected = (name: string) =>
  isEnvFile(name) || LOCKFILES.has(name) || PACKAGE_SETTINGS.has(name);

export interface WalkResult {
  readonly files: readonly ScannedFile[];
  readonly diagnostics: readonly Diagnostic[];
  /** Call after all detectors have finished, because reads can still skip a file. */
  coverage(): { filesScanned: number; filesSkipped: { reason: string; count: number }[] };
}

interface IgnoreScope {
  /** Directory of the .gitignore, "" for the root, otherwise ending in "/". */
  readonly base: string;
  /** For a .gitignore above the root: the way from there to the root, ending in "/". */
  readonly prefix: string;
  readonly rules: Ignore;
}

/** The deepest .gitignore with an opinion wins, as in git. */
function isGitignored(path: string, scopes: readonly IgnoreScope[]): boolean {
  for (const { base, prefix, rules } of [...scopes].reverse()) {
    const result = rules.test(prefix + path.slice(base.length));
    if (result.ignored) return true;
    if (result.unignored) return false;
  }
  return false;
}

/** Lists files below `root` without following links or leaving it. */
export async function walk(
  root: string,
  options: { gitignore?: boolean } = {},
): Promise<WalkResult> {
  const realRoot = await realpath(root);
  if (!(await lstat(realRoot)).isDirectory())
    throw new Error("The scan target is not a directory.");

  const files: ScannedFile[] = [];
  const diagnostics: Diagnostic[] = [];
  const skipped = new Map<SkipReason, number>();
  const read = new Set<string>();
  const failed = new Set<string>();
  const skip = (reason: SkipReason) => skipped.set(reason, (skipped.get(reason) ?? 0) + 1);

  async function readFile(path: string, limit: number): Promise<string | null> {
    if (failed.has(path)) return null;
    const result = await readText(join(realRoot, path), limit);
    if ("text" in result) {
      read.add(path);
      return result.text;
    }
    failed.add(path);
    skip(result.skip);
    if (result.skip === "unreadable") {
      diagnostics.push({ level: "warning", message: "This file could not be read.", path });
    }
    return null;
  }

  async function loadGitignore(directory: string): Promise<IgnoreScope | null> {
    const loaded = await readGitignore(join(realRoot, directory));
    if (!loaded) return null;
    if (loaded.isIncomplete) {
      diagnostics.push({
        level: "warning",
        message: "Some patterns were not applied because they are too complex.",
        path: `${directory}.gitignore`,
      });
    }
    return { base: directory, prefix: "", rules: loaded.rules };
  }

  const pending: { directory: string; scopes: readonly IgnoreScope[] }[] = [
    { directory: "", scopes: options.gitignore === false ? [] : await parentScopes(realRoot) },
  ];
  for (let next = pending.pop(); next; next = pending.pop()) {
    const { directory } = next;
    let entries: Dirent[];
    try {
      entries = await readdir(join(realRoot, directory), { withFileTypes: true });
    } catch (error) {
      if (directory === "") throw error;
      diagnostics.push({
        level: "warning",
        message: "This directory could not be read, so its files were not checked.",
        path: directory.slice(0, -1),
      });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));

    let scopes = next.scopes;
    if (options.gitignore !== false && entries.some((e) => e.name === ".gitignore" && e.isFile())) {
      const scope = await loadGitignore(directory);
      if (scope) scopes = [...scopes, scope];
    }

    for (const entry of entries) {
      const path = `${directory}${entry.name}`;
      if (entry.isSymbolicLink()) {
        skip("symlink");
      } else if (entry.isDirectory()) {
        if (EXCLUDED_DIRECTORIES.has(entry.name)) skip("excluded");
        else if (isGitignored(`${path}/`, scopes)) skip("gitignored");
        else pending.push({ directory: `${path}/`, scopes });
      } else if (!entry.isFile()) {
        skip("special");
      } else {
        const gitignored = isGitignored(path, scopes);
        if (gitignored && !isAlwaysInspected(entry.name)) {
          skip("gitignored");
        } else if (BINARY_EXTENSION.test(entry.name)) {
          skip("binary");
        } else {
          const limit = LOCKFILES.has(entry.name) ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;
          files.push({ path, name: entry.name, gitignored, read: () => readFile(path, limit) });
        }
      }
    }
  }
  files.sort((a, b) => (a.path < b.path ? -1 : 1));

  return {
    files,
    diagnostics,
    coverage: () => ({
      filesScanned: read.size,
      filesSkipped: (Object.keys(SKIP_REASONS) as SkipReason[]).flatMap((reason) => {
        const count = skipped.get(reason);
        return count ? [{ reason: SKIP_REASONS[reason], count }] : [];
      }),
    }),
  };
}

async function readGitignore(
  directory: string,
): Promise<{ rules: Ignore; isIncomplete: boolean } | null> {
  const result = await readText(join(directory, ".gitignore"), MAX_FILE_BYTES);
  if (!("text" in result)) return null;
  const lines = result.text.split(/\r?\n/);
  const usable = lines.filter(isUsablePattern);
  return {
    rules: ignore({ ignorecase: false }).add(usable),
    isIncomplete: usable.length < lines.length,
  };
}

/**
 * When the root is a folder inside a git repository, the .gitignore files above it apply too.
 * These are the only files read outside the root.
 */
async function parentScopes(realRoot: string): Promise<IgnoreScope[]> {
  const isRepository = (directory: string) =>
    lstat(join(directory, ".git")).then(
      () => true,
      () => false,
    );
  const scopes: IgnoreScope[] = [];
  let directory = realRoot;
  while (!(await isRepository(directory))) {
    const parent = dirname(directory);
    if (parent === directory) return [];
    directory = parent;
    const loaded = await readGitignore(directory);
    const prefix = `${relative(directory, realRoot).split(sep).join("/")}/`;
    // The user chose to scan this folder, so a rule that ignores all of it does not count.
    if (loaded && !loaded.rules.test(prefix).ignored) {
      scopes.unshift({ base: "", prefix, rules: loaded.rules });
    }
  }
  return scopes;
}

async function readText(
  path: string,
  limit: number,
): Promise<{ text: string } | { skip: SkipReason }> {
  let handle;
  try {
    // O_NOFOLLOW closes the gap between listing a file and opening it. Windows does not have it.
    handle = await open(
      path,
      constants.O_RDONLY | ((constants.O_NOFOLLOW as number | undefined) ?? 0),
    );
  } catch {
    return { skip: "unreadable" };
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) return { skip: "special" };
    if (stats.size > limit) return { skip: "tooLarge" };
    const bytes = await handle.readFile();
    if (bytes[0] === 0xff && bytes[1] === 0xfe) {
      return { text: new TextDecoder("utf-16le").decode(bytes) };
    }
    if (bytes.subarray(0, 8192).includes(0)) return { skip: "binary" };
    return { text: new TextDecoder().decode(bytes) };
  } catch {
    return { skip: "unreadable" };
  } finally {
    await handle.close();
  }
}
