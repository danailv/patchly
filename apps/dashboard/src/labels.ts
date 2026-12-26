import type {
  Category,
  CheckStatus,
  Confidence,
  DependencyDetails,
  Severity,
} from "@patchly-cli/shared";

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const CATEGORY_LABEL: Record<Category, string> = {
  secrets: "Secrets",
  dependencies: "Dependencies",
  configuration: "Configuration",
  authentication: "Authentication",
  supabase: "Supabase",
  code: "Code",
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  high: "High confidence",
  medium: "Medium confidence",
  low: "Low confidence",
};

export const RELATIONSHIP_LABEL: Record<DependencyDetails["relationship"], string> = {
  direct: "Direct dependency",
  transitive: "Transitive dependency",
  unknown: "Dependency",
};

export const CHECK_STATUS_LABEL: Record<CheckStatus, string> = {
  completed: "Completed",
  partial: "Partly completed",
  "not-applicable": "Not applicable",
  skipped: "Did not run",
  failed: "Failed",
};

const numbers = new Intl.NumberFormat("en");
export const formatNumber = (value: number) => numbers.format(value);
export const plural = (count: number, one: string, many = `${one}s`) =>
  `${formatNumber(count)} ${count === 1 ? one : many}`;
