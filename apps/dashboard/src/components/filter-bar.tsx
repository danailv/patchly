import { Search, X } from "lucide-react";
import { CATEGORIES, CONFIDENCES } from "@patchly-cli/shared";
import { hasFilters, NO_FILTERS, type Filters } from "../items.ts";
import { CATEGORY_LABEL, CONFIDENCE_LABEL } from "../labels.ts";
import { Button } from "./ui.tsx";

const FIELD = "border-line-strong bg-surface text-ink h-9 rounded-md border px-2.5";

export function FilterBar({
  filters,
  onChange,
}: {
  filters: Filters;
  onChange: (filters: Filters) => void;
}) {
  return (
    <div role="search" aria-label="Filter findings" className="flex flex-wrap items-center gap-2">
      <div className="relative min-w-48 flex-1">
        <Search
          aria-hidden
          className="text-ink-faint pointer-events-none absolute top-2.5 left-2.5 size-4"
        />
        <input
          type="search"
          aria-label="Search by title, file, package or rule"
          placeholder="Search title, file, package or rule"
          value={filters.text}
          onChange={(event) => {
            onChange({ ...filters, text: event.target.value });
          }}
          className={`${FIELD} placeholder:text-ink-faint w-full pl-8`}
        />
      </div>
      <select
        aria-label="Category"
        value={filters.category}
        onChange={(event) => {
          onChange({ ...filters, category: event.target.value as Filters["category"] });
        }}
        className={FIELD}
      >
        <option value="all">All categories</option>
        {CATEGORIES.map((category) => (
          <option key={category} value={category}>
            {CATEGORY_LABEL[category]}
          </option>
        ))}
      </select>
      <select
        aria-label="Confidence"
        value={filters.confidence}
        onChange={(event) => {
          onChange({ ...filters, confidence: event.target.value as Filters["confidence"] });
        }}
        className={FIELD}
      >
        <option value="all">Any confidence</option>
        {CONFIDENCES.map((confidence) => (
          <option key={confidence} value={confidence}>
            {CONFIDENCE_LABEL[confidence]}
          </option>
        ))}
      </select>
      {hasFilters(filters) && (
        <Button
          onClick={() => {
            onChange(NO_FILTERS);
          }}
        >
          <X aria-hidden className="size-4" />
          Clear filters
        </Button>
      )}
    </div>
  );
}
