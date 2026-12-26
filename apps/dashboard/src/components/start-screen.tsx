import { FileJson, FolderOpen } from "lucide-react";
import { PRODUCT } from "@patchly-cli/shared";
import { Button } from "./ui.tsx";

export function StartScreen({
  isDragging,
  error,
  onOpen,
}: {
  isDragging: boolean;
  error: string | null;
  onOpen: () => void;
}) {
  return (
    <main className="mx-auto w-full max-w-xl px-4 py-16 sm:py-24">
      <h1 className="text-2xl font-semibold text-balance">Open a scan report</h1>
      <p className="text-ink-soft mt-2 leading-relaxed">
        Scan your project on your own computer, then open the report file here. The file stays in
        this browser tab and is not uploaded.
      </p>

      <div
        className={`mt-8 flex flex-col items-center gap-4 rounded-lg border border-dashed px-6 py-10 text-center ${
          isDragging ? "border-accent bg-raised" : "border-line-strong bg-surface"
        }`}
      >
        <FileJson aria-hidden className="text-ink-faint size-8" />
        <p className="text-ink-soft">
          {isDragging ? "Drop the report to open it" : "Drop a report.json file here, or"}
        </p>
        <Button onClick={onOpen}>
          <FolderOpen aria-hidden className="size-4" />
          Choose a report
        </Button>
      </div>

      <div role="alert">
        {error !== null && (
          <p className="border-critical bg-surface mt-4 rounded-md border px-3 py-2 break-words">
            {error}
          </p>
        )}
      </div>

      <h2 className="mt-10 font-medium">No report yet?</h2>
      <p className="text-ink-soft mt-1">Run this in your project folder:</p>
      <pre className="border-line bg-surface mt-2 overflow-x-auto rounded-md border px-3 py-2 font-mono text-[13px]">
        {PRODUCT.command} scan . --output report.json
      </pre>
    </main>
  );
}
