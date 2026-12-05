/** Text that came from the daemon, a file name or a process is untrusted: this makes it safe to show. */

/**
 * What a text must not carry into a terminal or onto the screen: C0 and C1 controls, DEL, the soft
 * hyphen, the Arabic letter mark, the Mongolian vowel separator, zero-width and direction marks,
 * line and paragraph separators, the bidirectional overrides and isolates, the invisible
 * operators and the byte order mark (T-121).
 */
export const HIDING_CLASS =
  "\\u0000-\\u001f\\u007f-\\u009f\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff";
const UNSAFE = new RegExp(`[${HIDING_CLASS}]`, "gu");

/** Replaces every hiding character with `?` and cuts the text to `max` code points (a pair is never split). */
export function sanitize(text: unknown, max = 300): string {
  const value = typeof text === "string" ? text : String(text);
  const clean = Array.from(value.replace(UNSAFE, "?"));
  return clean.length > max ? `${clean.slice(0, max - 1).join("")}…` : clean.join("");
}
