/** Shorter values would match ordinary words and damage the report. */
const MIN_LENGTH = 8;

/**
 * Fields that only ever hold Patchly's own words. A password can be the same word, such as
 * "completed", and replacing it here would make the report invalid.
 */
const FIXED_FIELDS = new Set([
  "ruleId",
  "category",
  "severity",
  "confidence",
  "status",
  "level",
  "id",
  "url",
  "packageManager",
  "packageManagers",
  "relationship",
]);

/**
 * Replaces every known secret in every string of `content`. Checks already avoid putting
 * secrets into results; this catches a mistake, or a secret inside a file name.
 */
export function scrub<T>(content: T, secrets: ReadonlySet<string>): T {
  const all = JSON.stringify(content);
  const present = [...secrets]
    .filter((s) => s.length >= MIN_LENGTH && all.includes(JSON.stringify(s).slice(1, -1)))
    .sort((a, b) => b.length - a.length);
  if (present.length === 0) return content;

  const clean = (value: unknown): unknown => {
    if (typeof value === "string") {
      return present.reduce((text, secret) => text.replaceAll(secret, "[redacted]"), value);
    }
    if (Array.isArray(value)) return value.map(clean);
    if (typeof value === "object" && value !== null) {
      return Object.fromEntries(
        Object.entries(value).map(([key, item]) => [
          key,
          FIXED_FIELDS.has(key) ? item : clean(item),
        ]),
      );
    }
    return value;
  };
  return clean(content) as T;
}
