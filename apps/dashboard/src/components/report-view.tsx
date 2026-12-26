import { ArrowLeft } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import type { Report, Severity } from "@patchly-cli/shared";
import { filterFindings, NO_FILTERS, toItems, type Filters } from "../items.ts";
import { formatNumber, plural } from "../labels.ts";
import { FilterBar } from "./filter-bar.tsx";
import { DETAIL_HEADING_ID, ItemDetail } from "./item-detail.tsx";
import { ItemList } from "./item-list.tsx";
import { Overview } from "./overview.tsx";
import { Button } from "./ui.tsx";

export function ReportView({ report }: { report: Report }) {
  const [filters, setFilters] = useState(NO_FILTERS);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const applied = useDeferredValue(filters);
  const findings = useMemo(() => filterFindings(report.findings, applied), [report, applied]);
  const items = useMemo(() => toItems(findings), [findings]);

  // Wide screens always show a detail. Narrow ones show the list until something is chosen.
  const chosen = items.find((item) => item.key === selectedKey) ?? null;
  const shown = chosen ?? items[0] ?? null;

  const chosenKey = chosen?.key ?? null;
  useEffect(() => {
    // On narrow screens the list is replaced, so move the focus along with it.
    if (chosenKey === null || listRef.current?.offsetParent !== null) return;
    document.getElementById(DETAIL_HEADING_ID)?.focus();
  }, [chosenKey]);

  const change = (next: Filters) => {
    setFilters(next);
    setSelectedKey(null);
  };
  const toggleSeverity = (severity: Severity) => {
    const severities = new Set(filters.severities);
    if (!severities.delete(severity)) severities.add(severity);
    change({ ...filters, severities });
  };
  const goBack = () => {
    setSelectedKey(null);
    requestAnimationFrame(() => {
      const rows = listRef.current?.querySelectorAll<HTMLElement>("[data-key]") ?? [];
      [...rows].find((row) => row.dataset.key === chosenKey)?.focus();
    });
  };

  const { project, scan, tool } = report;
  return (
    <main className="mx-auto w-full max-w-[90rem] space-y-4 px-4 py-6 sm:px-6">
      <div>
        <h1 className="text-xl font-semibold break-words">{project.name ?? "Unnamed project"}</h1>
        <p className="text-ink-soft mt-1">
          {project.types.length > 0 && `${project.types.join(", ")}. `}
          Scanned{" "}
          <time dateTime={scan.startedAt}>
            {new Date(scan.startedAt).toLocaleString("en", {
              dateStyle: "medium",
              timeStyle: "short",
            })}
          </time>{" "}
          with {tool.name} {tool.version}
          {scan.offline && ", offline"}.
        </p>
      </div>

      <Overview
        report={report}
        filters={filters}
        onToggleSeverity={toggleSeverity}
        onToggleCategory={(category) => {
          change({ ...filters, category: filters.category === category ? "all" : category });
        }}
      />

      {report.findings.length === 0 ? (
        <Message title="No findings in the checks that ran">
          This does not mean the project is secure. See “What was checked” for anything that did not
          run.
        </Message>
      ) : (
        <>
          <div className={chosen ? "max-lg:hidden" : ""}>
            <FilterBar filters={filters} onChange={change} />
          </div>
          <p
            aria-live="polite"
            className={`text-ink-soft text-xs ${chosen ? "max-lg:hidden" : ""}`}
          >
            Showing {formatNumber(findings.length)} of {plural(report.findings.length, "finding")}
            {items.length < findings.length &&
              `, with vulnerable packages grouped into ${plural(items.length, "row")}`}
          </p>
          {shown === null ? (
            <Message title="No findings match these filters">
              <Button
                className="mt-3"
                onClick={() => {
                  change(NO_FILTERS);
                }}
              >
                Clear filters
              </Button>
            </Message>
          ) : (
            <div className="border-line bg-surface grid grid-cols-[minmax(0,1fr)] rounded-lg border lg:grid-cols-[minmax(20rem,2fr)_minmax(0,3fr)]">
              <div
                ref={listRef}
                className={`lg:border-line lg:max-h-[80dvh] lg:overflow-y-auto lg:border-r ${chosen ? "max-lg:hidden" : ""}`}
              >
                <ItemList
                  key={JSON.stringify([
                    ...applied.severities,
                    applied.category,
                    applied.confidence,
                    applied.text,
                  ])}
                  items={items}
                  selectedKey={shown.key}
                  onSelect={setSelectedKey}
                />
              </div>
              <div
                key={shown.key}
                className={`min-w-0 p-4 sm:p-6 lg:max-h-[80dvh] lg:overflow-y-auto ${chosen ? "" : "max-lg:hidden"}`}
              >
                <Button className="mb-4 lg:hidden" onClick={goBack}>
                  <ArrowLeft aria-hidden className="size-4" />
                  Back to the list
                </Button>
                <ItemDetail item={shown} />
              </div>
            </div>
          )}
        </>
      )}
      <p className="text-ink-faint text-xs">{report.disclaimer}</p>
    </main>
  );
}

function Message({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-line bg-surface rounded-lg border px-4 py-12 text-center">
      <p className="font-medium">{title}</p>
      <div className="text-ink-soft mt-1">{children}</div>
    </div>
  );
}
