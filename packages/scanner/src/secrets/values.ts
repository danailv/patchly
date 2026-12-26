/** Decides whether a value looks like a real secret. Nothing here stores or returns the value. */

const OBVIOUS_PLACEHOLDER =
  /example|placeholder|change[-_ ]?(?:me|this|it)|your[-_ ]|replace[-_ ]?(?:me|this|with)|insert[-_ ]|redacted|dummy|x{4,}|\*{3,}|\.{3}|1234567|abcdefg|(.)\1{7,}/i;

/** Values that a template engine or shell fills in, or that a tool has encrypted. */
const REFERENCE =
  /^(?:<.*>|\[.*\]|\{\{.*\}\}|%.+%|@.+@|\$.+|encrypted:.+|env\(.*\)|op:\/\/.+|vault:.+)$|\$\{|\$\(/;

const WEAK_WORDS =
  /^(?:password|passwd|secret|token|admin|root|postgres|mysql|user|test|testing|none|null|undefined|true|false|changeit|default|local|development|supabase)[\d!@#$_-]{0,4}$/i;

/** For values whose format already identifies them. Only certain placeholders count. */
export const isKnownPlaceholder = (value: string) =>
  OBVIOUS_PLACEHOLDER.test(value) || REFERENCE.test(value);

/** For values judged by their name and shape alone, where false alarms are common. */
export const isPlaceholder = (value: string) =>
  isKnownPlaceholder(value) ||
  WEAK_WORDS.test(value) ||
  /\b(?:test|fake|mock|demo|sample|todo)/i.test(value);

/** Shannon entropy in bits per character. */
export function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** "reset-password", "auth.token.refresh", "/api/v2/token": words, not secrets. */
const isWords = (value: string) =>
  value.split(/[-_./:\s]+/).every((part) => /^[a-z]*\d{0,2}$/i.test(part));

/** Real credentials are plain ASCII. Translated texts often are not. */
const isPrintableAscii = (value: string) => /^[!-~]+$/.test(value);

/** A long random-looking string, as services generate for tokens and keys. */
export const looksGenerated = (value: string) =>
  value.length >= 16 &&
  isPrintableAscii(value) &&
  /\d/.test(value) &&
  /[a-z]/i.test(value) &&
  !isWords(value) &&
  entropy(value) >= 3.5;

/** Weaker evidence: a person may have chosen it. */
export const looksLikePassword = (value: string) =>
  value.length >= 8 &&
  isPrintableAscii(value) &&
  /[a-z]/i.test(value) &&
  /[\d!@#$%^&*]/.test(value) &&
  !isWords(value) &&
  entropy(value) >= 2.5;

const isLocalHost = (host: string) =>
  /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|db|postgres|mysql|redis|mongo|.*\.(?:local|test|example|invalid)|example\.(?:com|org|net))$/i.test(
    host,
  );

/** The password and host in `scheme://user:password@host`, if the text contains one. */
export function urlCredentials(text: string): { password: string; local: boolean } | null {
  const match =
    /[a-z][a-z\d+.-]{1,30}:\/\/[^\s:/@"'`]{0,200}:([^\s/@"'`]{1,200})@([^\s:/?#"'`]{1,253})/i.exec(
      text,
    );
  if (!match) return null;
  return { password: match[1] ?? "", local: isLocalHost(match[2] ?? "") };
}
