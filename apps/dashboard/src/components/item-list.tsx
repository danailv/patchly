import { useState } from "react";
import type { Item } from "../items.ts";
import { formatNumber, plural, SEVERITY_LABEL } from "../labels.ts";
import { SeverityIcon } from "./severity-icon.tsx";
import { Button } from "./ui.tsx";

/** Rows drawn at first. Drawing thousands at once would make the page slow. */
const PAGE = 100;

export function ItemList({
  items,
  selectedKey,
  onSelect,
}: {
  items: readonly Item[];
  selectedKey: string | null;
  onSelect: (key: string) => void;
}) {
  const [limit, setLimit] = useState(PAGE);
  return (
    <>
      <ul aria-label="Findings" className="divide-line divide-y">
        {items.slice(0, limit).map((item) => {
          const isSelected = item.key === selectedKey;
          return (
            <li key={item.key}>
              <button
                type="button"
                data-key={item.key}
                aria-current={isSelected}
                onClick={() => {
                  onSelect(item.key);
                }}
                className={`flex w-full gap-3 px-4 py-3 text-left -outline-offset-2 ${
                  isSelected ? "bg-raised" : "hover:bg-raised/60"
                }`}
              >
                <span className="mt-0.5">
                  <SeverityIcon severity={item.severity} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="sr-only">{SEVERITY_LABEL[item.severity]}: </span>
                  <Row item={item} />
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      {items.length > limit && (
        <div className="border-line border-t p-3 text-center">
          <Button
            onClick={() => {
              setLimit(limit + PAGE);
            }}
          >
            Show more ({formatNumber(items.length - limit)} left)
          </Button>
        </div>
      )}
    </>
  );
}

function Row({ item }: { item: Item }) {
  if (item.kind === "package") {
    const { name, version, findings, relationship, path } = item.package;
    return (
      <>
        <span className="block font-medium break-words">
          {name} {version}
        </span>
        <span className="text-ink-soft block text-xs">
          {plural(findings.length, "known vulnerability", "known vulnerabilities")}, {relationship}{" "}
          dependency
        </span>
        {path !== null && (
          <span className="text-ink-faint block font-mono text-xs break-all">{path}</span>
        )}
      </>
    );
  }
  const { title, location, evidence } = item.finding;
  return (
    <>
      <span className="block font-medium break-words">{title}</span>
      {location && (
        <span className="text-ink-soft block font-mono text-xs break-all">
          {location.path}
          {location.startLine !== undefined && `:${location.startLine}`}
        </span>
      )}
      {evidence !== undefined && (
        <span className="text-ink-faint block truncate text-xs">{evidence}</span>
      )}
    </>
  );
}
