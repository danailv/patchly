/** Documented in the README. Scripts depend on these values. */
export const EXIT = {
  ok: 0,
  /** The scan worked and found something at or above the chosen severity. */
  findings: 1,
  /** Bad usage, the scan could not run, or one of its checks crashed. */
  error: 2,
} as const;

export interface Output {
  stdout(text: string): void;
  stderr(text: string): void;
  readonly color: boolean;
  readonly width?: number;
}
