import { parseReport, type ParseReportResult } from "@patchly-cli/shared";

const MAX_BYTES = 100 * 1024 * 1024;

export type LoadResult = Extract<ParseReportResult, { ok: true }> | { ok: false; message: string };

/** Reads a report the user picked. The file never leaves the browser. */
export async function loadReport(file: File): Promise<LoadResult> {
  if (file.size > MAX_BYTES) {
    return {
      ok: false,
      message: "This file is larger than 100 MB, which is too large to open here.",
    };
  }
  let data: unknown;
  try {
    data = JSON.parse(await file.text());
  } catch {
    return {
      ok: false,
      message: "This file is not valid JSON. Choose a report made with --output report.json.",
    };
  }
  return parseReport(data);
}
