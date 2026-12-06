/**
 * The text the extension types into a terminal, and the proposal it writes. It never answers a
 * prompt itself (M-26): it types the user's command and leaves the Enter key to the user.
 */

import { HIDING_CLASS } from "./text";

export type Answer = "once" | "always" | "deny";
const ANSWERS: readonly string[] = ["once", "always", "deny"];
const CONTROL = new RegExp(`[${HIDING_CLASS}]`, "u");
const PROMPT_ID = /^[0-9]{1,18}$/;
const PROGRAM_HASH = /^[0-9a-fA-F]{64}$/;
const AGENT_NAME = /^[a-z0-9_][a-z0-9_-]{0,63}$/;
/** What one API message can carry as a path or section text. */
const MAX_TEXT = 4096;
const MAX_ENTRY = 256;
const MAX_ENTRIES = 16;

export interface TerminalLike {
  sendText(text: string, shouldExecute?: boolean): void;
}

/** `crypthix approve <id> <answer>`; the prompt number is digits only. */
export function approveCommand(id: string, answer: Answer): string {
  if (!PROMPT_ID.test(id)) throw new Error("not a prompt number");
  if (!ANSWERS.includes(answer)) throw new Error("not an answer");
  return `crypthix approve ${id} ${answer}`;
}

/** `crypthix revoke <n>`: takes back the standing approval the list shows under that number. */
export function revokeCommand(index: string): string {
  if (!PROMPT_ID.test(index)) throw new Error("not an approval number");
  return `crypthix revoke ${index}`;
}

/**
 * `crypthix rollback [--dry-run] [<program hash>]`: the dry run lists what a rollback would put back
 * and asks for nothing; the real one is the command line asking the user for presence itself.
 * The hash is 64 hex digits, so no option or shell text can ride along.
 */
export function rollbackCommand(dryRun: boolean, program?: string): string {
  if (program !== undefined && !PROGRAM_HASH.test(program)) throw new Error("not a program hash");
  return `crypthix rollback${dryRun ? " --dry-run" : ""}${program === undefined ? "" : ` ${program}`}`;
}

/** `crypthix agent add '<file>'` for an absolute path that needs no escaping inside single quotes. */
export function agentAddCommand(file: string): string {
  if (!file.startsWith("/") || file.length > MAX_TEXT || file.includes("'") || CONTROL.test(file)) {
    throw new Error("not a file name the command can carry");
  }
  return `crypthix agent add '${file}'`;
}

/** Types `text` and does not press Enter: the second argument is false, and a line break cannot get in. */
export function sendToTerminal(terminal: TerminalLike, text: string): void {
  if (CONTROL.test(text)) throw new Error("the text holds a control character");
  terminal.sendText(text, false);
}

export interface AgentProfile {
  name: string;
  matchAncestor?: string[];
  matchScript?: string[];
  matchEnv?: string[];
  deny?: string[];
  allow?: string[];
}

/** A TOML basic string: quote, backslash and control characters escaped. */
function quote(text: string): string {
  let out = '"';
  for (const ch of text) {
    const code = ch.codePointAt(0) as number;
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\t") out += "\\t";
    else out += code < 0x20 || code === 0x7f ? `\\u${code.toString(16).padStart(4, "0")}` : ch;
  }
  return `${out}"`;
}

function list(key: string, entries: string[] | undefined): string {
  if (entries === undefined || entries.length === 0) return "";
  if (entries.length > MAX_ENTRIES) throw new Error(`${key}: too many entries`);
  for (const entry of entries) {
    // A tab is text; any other control character, an empty entry or a long one is refused.
    if (entry.length === 0 || entry.length > MAX_ENTRY || CONTROL.test(entry.replaceAll("\t", " "))) {
      throw new Error(`${key}: an entry that is empty, too long or holds a control character`);
    }
  }
  return `${key} = [${entries.map(quote).join(", ")}]\n`;
}

/** The `[[agent]]` table that `crypthix agent add` reads. The daemon checks it again. */
export function buildAgentSection(profile: AgentProfile): string {
  if (!AGENT_NAME.test(profile.name)) throw new Error("the name must be 1-64 of a-z, 0-9, _ and -, not starting with -");
  const text =
    `[[agent]]\nname = ${quote(profile.name)}\n` +
    list("match_ancestor", profile.matchAncestor) +
    list("match_script", profile.matchScript) +
    list("match_env", profile.matchEnv) +
    list("deny", profile.deny) +
    list("allow", profile.allow);
  if (Buffer.byteLength(text) > MAX_TEXT) throw new Error("the section is larger than one message");
  return text;
}
