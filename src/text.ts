/**
 * An expected, user-actionable failure. Its message is reported verbatim;
 * anything else that is thrown is reported as an unexpected error.
 */
export class ActionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ActionError";
  }
}

const DEFAULT_MAX_LENGTH = 500;

// C0/C1 control characters plus the Unicode line and paragraph separators
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;

export function truncate(
  s: string,
  maxLength: number = DEFAULT_MAX_LENGTH,
): string {
  if (s.length <= maxLength) return s;
  return s.substring(0, maxLength) + "... (truncated)";
}

/**
 * Makes an untrusted value safe to write to the job log. The runner treats
 * any stdout line starting with "::" as a workflow command, so a value
 * containing a newline could otherwise inject commands such as ::add-mask::
 * or ::error::. Collapsing control characters keeps it on a single line.
 * The runner also still honours the legacy "##[command]" form, and looks
 * for it anywhere in a line, so that marker is broken up as well.
 */
export function sanitizeForLog(
  value: unknown,
  maxLength: number = DEFAULT_MAX_LENGTH,
): string {
  const s = typeof value === "string" ? value : String(value);
  const singleLine = s
    .replace(CONTROL_CHARACTERS, " ")
    .replace(/##\[/g, "## [");
  return truncate(singleLine.trim(), maxLength);
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * Describes an error including its `cause` chain. fetch() reports every
 * network failure as "fetch failed" and puts the real reason (DNS, TLS,
 * connection refused) in `cause`, so the top-level message alone is useless.
 */
export function describeError(error: unknown): string {
  const parts: string[] = [];
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current != null; depth++) {
    if (!(current instanceof Error)) {
      parts.push(String(current));
      break;
    }
    let message = current.message;
    if (!message && current instanceof AggregateError) {
      message = current.errors
        .map((e: unknown) => (e instanceof Error ? e.message : String(e)))
        .join("; ");
    }
    if (!message) {
      message = (current as NodeJS.ErrnoException).code ?? "";
    }
    if (message && !parts.includes(message)) parts.push(message);
    current = current.cause;
  }
  return sanitizeForLog(parts.join(": ") || "unknown error", 1000);
}
