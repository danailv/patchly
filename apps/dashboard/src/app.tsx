import { FolderOpen, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { PRODUCT, type Report } from "@patchly-cli/shared";
import { ReportView } from "./components/report-view.tsx";
import { StartScreen } from "./components/start-screen.tsx";
import { Button } from "./components/ui.tsx";
import { loadReport } from "./load-report.ts";

export function App() {
  const [opened, setOpened] = useState<{ report: Report; fileName: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const open = async (file: File | undefined) => {
    if (!file) return;
    const result = await loadReport(file);
    if (result.ok) {
      setOpened({ report: result.report, fileName: file.name });
      setError(null);
    } else {
      setError(result.message);
    }
  };

  useEffect(() => {
    // The whole window accepts a drop. Without this, a near miss would leave the page.
    const onDragOver = (event: DragEvent) => {
      event.preventDefault();
      setIsDragging(true);
    };
    const onDragLeave = (event: DragEvent) => {
      if (event.relatedTarget === null) setIsDragging(false);
    };
    const onDrop = (event: DragEvent) => {
      event.preventDefault();
      setIsDragging(false);
      void open(event.dataTransfer?.files[0]);
    };
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, []);

  const choose = () => input.current?.click();
  return (
    <>
      <header className="border-line bg-surface border-b">
        <div className="mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 sm:px-6">
          <ShieldCheck aria-hidden className="size-5" />
          <span className="font-semibold">{PRODUCT.name}</span>
          {opened && (
            <>
              <span className="text-ink-soft min-w-0 flex-1 truncate text-right text-xs">
                {opened.fileName}
              </span>
              <Button onClick={choose}>
                <FolderOpen aria-hidden className="size-4" />
                <span>
                  Open <span className="max-sm:sr-only">another report</span>
                </span>
              </Button>
            </>
          )}
        </div>
      </header>
      <input
        ref={input}
        type="file"
        accept=".json,application/json"
        aria-label="Report file"
        className="hidden"
        onChange={(event) => {
          void open(event.target.files?.[0]);
          // Lets the user pick the same file again after a new scan.
          event.target.value = "";
        }}
      />
      {opened ? (
        <>
          {error !== null && (
            <p
              role="alert"
              className="border-critical bg-surface mx-4 mt-4 rounded-md border px-3 py-2 sm:mx-6"
            >
              {error} The previous report is still shown.
            </p>
          )}
          <ReportView key={opened.report.scan.startedAt + opened.fileName} report={opened.report} />
        </>
      ) : (
        <StartScreen isDragging={isDragging} error={error} onOpen={choose} />
      )}
    </>
  );
}
