/** Text that came from the daemon, a file name or a process is untrusted: this makes it safe to show. */

// C0 and C1 controls, DEL, line and paragraph separators, and the bidirectional overrides and isolates.
const UNSAFE = new RegExp("[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069\\u200e\\u200f]", "g");

/** Replaces every control or direction character with `?` and cuts the text to `max` characters. */
export function sanitize(text: unknown, max = 300): string {
  const value = typeof text === "string" ? text : String(text);
  const clean = value.replace(UNSAFE, "?");
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}
