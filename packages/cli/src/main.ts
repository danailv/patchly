#!/usr/bin/env node
import { run } from "./cli.ts";

// `patchly scan | head` closes the pipe early. That is not an error.
process.stdout.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code !== "EPIPE") throw error;
});

process.exitCode = await run(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  // hasColors() also respects NO_COLOR.
  color: process.stdout.isTTY && process.stdout.hasColors(),
  ...(process.stdout.isTTY ? { width: process.stdout.columns } : {}),
});
