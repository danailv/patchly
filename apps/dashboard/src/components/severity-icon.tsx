import type { Severity } from "@patchly-cli/shared";
import {
  CircleAlert,
  Info,
  Minus,
  OctagonAlert,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";

const ICONS: Record<Severity, [LucideIcon, string]> = {
  critical: [OctagonAlert, "text-critical"],
  high: [TriangleAlert, "text-high"],
  medium: [CircleAlert, "text-medium"],
  low: [Minus, "text-low"],
  info: [Info, "text-info"],
};

/** Decorative: always place the severity's name beside it. */
export function SeverityIcon({ severity }: { severity: Severity }) {
  const [Icon, color] = ICONS[severity];
  return <Icon aria-hidden className={`size-4 shrink-0 ${color}`} />;
}
