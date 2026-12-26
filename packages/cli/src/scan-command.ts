import { randomUUID } from "node:crypto";
import { rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, extname, join, resolve } from "node:path";
import { Command, Option } from "commander";
import {
  isAtLeast,
  SEVERITIES,
  type CheckStatus,
  type Report,
  type Severity,
} from "@patchly-cli/shared";
import { CONFIG_FILE, scan } from "@patchly-cli/scanner";
import { EXIT, type Output } from "./output.ts";
import { renderHtml } from "./html.ts";
import { renderTerminal } from "./terminal.ts";
import { VERSION } from "./version.ts";

const FORMATS = ["terminal", "json", "html"] as const;
type Format = (typeof FORMATS)[number];

interface ScanFlags {
  format?: Format;
  output?: string;
  offline: boolean;
  strict: boolean;
  config: boolean;
  gitignore: boolean;
  excludePackage: string[];
  includePrivateRegistries: boolean;
  failOn: Severity | "none";
}

export function createScanCommand(output: Output, finish: (code: number) => void): Command {
  return new Command("scan")
    .description("Scan a project directory")
    .argument("[path]", "directory to scan", ".")
    .addOption(
      new Option(
        "-f, --format <format>",
        "report format (default: from the --output file name, else terminal)",
      ).choices(FORMATS),
    )
    .option("-o, --output <file>", "write the report to a file, replacing it if it exists")
    .addOption(
      new Option("--fail-on <severity>", "exit with code 1 for findings at or above this severity")
        .choices([...SEVERITIES, "none"])
        .default("high"),
    )
    .option("--offline", "never use the network (dependencies are then not checked)", false)
    .option(
      "--exclude-package <name>",
      "never look up this package online, for example '@acme/*' (repeatable)",
      (name: string, others: string[]) => [...others, name],
      [],
    )
    .option("--include-private-registries", "also look up packages from other registries", false)
    .option("--strict", "exit with code 2 if any check did not fully run", false)
    .option("--no-config", `disregard the ignore settings in ${CONFIG_FILE}`)
    .option("--no-gitignore", "also check files that .gitignore excludes")
    .action(async (path: string, flags: ScanFlags) => {
      const root = resolve(path);
      const target = await stat(root).catch(() => null);
      if (!target?.isDirectory()) throw new Error(`"${path}" is not a directory that can be read.`);

      const report = await scan(root, {
        toolVersion: VERSION,
        offline: flags.offline,
        gitignore: flags.gitignore,
        config: flags.config,
        dependencies: {
          excludePackages: flags.excludePackage,
          includePrivateRegistries: flags.includePrivateRegistries,
        },
      });
      const format = flags.format ?? formatFor(flags.output);
      if (flags.output === undefined) {
        output.stdout(render(report, format, output));
      } else {
        await writeReport(resolve(flags.output), render(report, format, { color: false }));
        output.stderr(
          `${report.summary.total} ${report.summary.total === 1 ? "finding" : "findings"}. Report written to ${flags.output}\n`,
        );
      }
      finish(exitCode(report, flags));
    });
}

function formatFor(file: string | undefined): Format {
  const extension = extname(file ?? "").toLowerCase();
  if (extension === ".json") return "json";
  return extension === ".html" || extension === ".htm" ? "html" : "terminal";
}

function render(report: Report, format: Format, style: Pick<Output, "color" | "width">): string {
  if (format === "json") return `${JSON.stringify(report, null, 2)}\n`;
  return format === "html" ? renderHtml(report) : renderTerminal(report, style);
}

function exitCode(report: Report, { failOn, strict }: ScanFlags): number {
  // A check that broke must not look like a pass, so this comes before the findings.
  const incomplete: readonly CheckStatus[] = strict ? ["failed", "skipped", "partial"] : ["failed"];
  if (report.coverage.checks.some((check) => incomplete.includes(check.status))) return EXIT.error;
  if (failOn === "none") return EXIT.ok;
  return report.findings.some((f) => isAtLeast(f.severity, failOn)) ? EXIT.findings : EXIT.ok;
}

/**
 * Writes beside the target, then renames. A scanned project could contain a link named
 * like the report; renaming replaces the link instead of writing through it.
 */
async function writeReport(path: string, content: string): Promise<void> {
  const temporary = join(dirname(path), `.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, content, { flag: "wx" });
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    const code = error instanceof Error && "code" in error ? ` (${String(error.code)})` : "";
    throw new Error(`The report could not be written to ${path}${code}.`, { cause: error });
  }
}
