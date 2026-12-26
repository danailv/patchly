import { Command, CommanderError } from "commander";
import { PRODUCT } from "@patchly-cli/shared";
import { EXIT, type Output } from "./output.ts";
import { createScanCommand } from "./scan-command.ts";
import { printable } from "./terminal.ts";
import { VERSION } from "./version.ts";

function createProgram(output: Output, finish: (code: number) => void): Command {
  const program = new Command()
    .name(PRODUCT.command)
    .description(
      "Scans a local web project for exposed secrets, vulnerable dependencies and unsafe configuration.\n" +
        "The project is only read. Its code is never executed.",
    )
    .version(VERSION)
    .configureOutput({
      writeOut: (text) => {
        output.stdout(text);
      },
      writeErr: (text) => {
        output.stderr(text);
      },
    })
    .exitOverride();
  // copyInheritedSettings gives the subcommand the same output and exit handling.
  program.addCommand(createScanCommand(output, finish).copyInheritedSettings(program));
  return program;
}

/** Runs the CLI and returns its exit code. Never calls process.exit, so output is not cut off. */
export async function run(args: readonly string[], output: Output): Promise<number> {
  let code: number = EXIT.ok;
  const program = createProgram(output, (value) => {
    code = value;
  });
  try {
    if (args.length === 0) {
      program.outputHelp();
      return EXIT.ok;
    }
    await program.parseAsync(args, { from: "user" });
    return code;
  } catch (error) {
    // Commander has already printed its own message.
    if (error instanceof CommanderError) return error.exitCode === 0 ? EXIT.ok : EXIT.error;
    output.stderr(`error: ${printable(error instanceof Error ? error.message : String(error))}\n`);
    return EXIT.error;
  }
}
