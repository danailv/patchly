import { CircleCheck, CircleDashed, CircleMinus, CircleX, type LucideIcon } from "lucide-react";
import {
  CATEGORIES,
  SEVERITIES,
  type Category,
  type CheckStatus,
  type Report,
  type Severity,
} from "@patchly-cli/shared";
import type { Filters } from "../items.ts";
import {
  CATEGORY_LABEL,
  CHECK_STATUS_LABEL,
  formatNumber,
  plural,
  SEVERITY_LABEL,
} from "../labels.ts";
import { SeverityIcon } from "./severity-icon.tsx";
import { Panel } from "./ui.tsx";

const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};

const CHECK_ICON: Record<CheckStatus, [LucideIcon, string]> = {
  completed: [CircleCheck, "text-good"],
  partial: [CircleDashed, "text-medium"],
  "not-applicable": [CircleMinus, "text-info"],
  skipped: [CircleDashed, "text-medium"],
  failed: [CircleX, "text-critical"],
};

export function Overview({
  report,
  filters,
  onToggleSeverity,
  onToggleCategory,
}: {
  report: Report;
  filters: Filters;
  onToggleSeverity: (severity: Severity) => void;
  onToggleCategory: (category: Category) => void;
}) {
  const { summary } = report;
  const mostInSeverity = Math.max(...Object.values(summary.bySeverity));
  const mostInCategory = Math.max(...Object.values(summary.byCategory));
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <Panel title={`Severity of ${plural(summary.total, "finding")}`}>
        <ul>
          {SEVERITIES.map((severity) => (
            <CountRow
              key={severity}
              label={SEVERITY_LABEL[severity]}
              icon={<SeverityIcon severity={severity} />}
              count={summary.bySeverity[severity]}
              most={mostInSeverity}
              barColor={SEVERITY_BAR[severity]}
              isActive={filters.severities.has(severity)}
              onToggle={() => {
                onToggleSeverity(severity);
              }}
            />
          ))}
        </ul>
      </Panel>
      <Panel title="Findings by category">
        <ul>
          {CATEGORIES.map((category) => (
            <CountRow
              key={category}
              label={CATEGORY_LABEL[category]}
              count={summary.byCategory[category]}
              most={mostInCategory}
              barColor="bg-ink-faint"
              isActive={filters.category === category}
              onToggle={() => {
                onToggleCategory(category);
              }}
            />
          ))}
        </ul>
      </Panel>
      <div className="md:col-span-2 xl:col-span-1">
        <Coverage report={report} />
      </div>
    </div>
  );
}

function CountRow(props: {
  label: string;
  icon?: React.ReactNode;
  count: number;
  most: number;
  barColor: string;
  isActive: boolean;
  onToggle: () => void;
}) {
  const { label, icon, count, most, barColor, isActive, onToggle } = props;
  return (
    <li>
      <button
        type="button"
        aria-pressed={isActive}
        disabled={count === 0 && !isActive}
        onClick={onToggle}
        className={`grid w-full grid-cols-[8.5rem_1fr_3.5rem] items-center gap-3 rounded px-2 py-1.5 text-left ${
          isActive ? "bg-raised ring-line-strong ring-1 ring-inset" : "enabled:hover:bg-raised"
        }`}
      >
        <span className="flex items-center gap-2">
          {icon}
          {label}
        </span>
        <span aria-hidden className="h-2">
          {count > 0 && (
            <span
              className={`block h-full min-w-1 rounded-r ${barColor}`}
              style={{ width: `${(count / most) * 100}%` }}
            />
          )}
        </span>
        <span className={`text-right tabular-nums ${count === 0 ? "text-ink-faint" : ""}`}>
          {formatNumber(count)}
          <span className="sr-only"> findings. Filter by this.</span>
        </span>
      </button>
    </li>
  );
}

function Coverage({ report }: { report: Report }) {
  const { checks, filesScanned, filesSkipped } = report.coverage;
  const { diagnostics, suppressedCount } = report;
  return (
    <Panel title="What was checked">
      <ul className="space-y-2">
        {checks.map((check) => {
          const [Icon, color] = CHECK_ICON[check.status];
          return (
            <li key={check.id} className="flex gap-2">
              <Icon aria-hidden className={`mt-0.5 size-4 shrink-0 ${color}`} />
              <div className="min-w-0">
                {check.name}
                {check.status !== "completed" && (
                  <p className="text-ink-soft text-xs leading-relaxed break-words">
                    {CHECK_STATUS_LABEL[check.status]}. {check.reason}
                  </p>
                )}
                {check.status === "completed" && <span className="sr-only">: completed</span>}
              </div>
            </li>
          );
        })}
      </ul>
      <details className="text-ink-soft mt-3 text-xs">
        <summary className="hover:text-ink cursor-pointer py-1">
          {plural(filesScanned, "file")} read
          {diagnostics.length > 0 && `, ${plural(diagnostics.length, "problem")} during the scan`}
          {suppressedCount > 0 &&
            `, ${plural(suppressedCount, "finding")} hidden by ignore settings`}
        </summary>
        <ul className="mt-1 max-h-60 space-y-1 overflow-y-auto break-words">
          {filesSkipped.map(({ reason, count }) => (
            <li key={reason}>
              {formatNumber(count)} skipped: {reason}
            </li>
          ))}
          {diagnostics.slice(0, 100).map(({ message, path }, i) => (
            <li key={i}>
              {path !== undefined && <span className="font-mono">{path}: </span>}
              {message}
            </li>
          ))}
        </ul>
      </details>
    </Panel>
  );
}
