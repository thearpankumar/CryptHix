/** View models: what an API answer becomes on screen. Pure functions; every daemon string is made safe first. */
import { type Answer, ProtocolError } from "./protocol";
import { sanitize } from "./text";

export type Outcome = Answer | ProtocolError;

const SHOWN_STATUS = [
  ["keys_level", "keys memory"],
  ["buffers_level", "buffers memory"],
  ["minimum_level", "minimum memory"],
  ["core_dumps", "core dumps"],
  ["bpf_lsm", "BPF LSM"],
  ["served_by", "served by"],
  ["connections", "connections"],
  ["vault", "vault"],
  ["root", "root"],
  ["epoch", "epoch"],
  ["entries", "entries"],
] as const;

export interface StatusModel {
  state: "not-running" | "locked" | "unlocked" | "error";
  barText: string;
  degraded: boolean;
  lines: string[];
}

/** A scalar the screen may show; objects, arrays and null are dropped. */
function scalar(value: unknown): string | undefined {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? sanitize(value) : undefined;
}

function textLines(value: unknown): string[] {
  return typeof value === "string" ? value.split("\n").filter((line) => line.length > 0) : [];
}

export function statusModel(outcome: Outcome): StatusModel {
  if (outcome instanceof ProtocolError) {
    if (outcome.kind === "not-running") {
      return { state: "not-running", barText: "CryptHix: daemon not running", degraded: false, lines: ["The daemon is not running."] };
    }
    return { state: "error", barText: "CryptHix: error", degraded: false, lines: [sanitize(`${outcome.kind}: ${outcome.message}`)] };
  }
  const unlocked = outcome["unlocked"] === true;
  const degraded = outcome["mode"] === "degraded";
  const lines: string[] = [];
  const why = scalar(outcome["mode_why"]);
  const mode = scalar(outcome["mode"]);
  if (mode !== undefined) lines.push(`hardening: ${mode}${degraded && why ? ` (${why})` : ""}`);
  for (const [key, label] of SHOWN_STATUS) {
    const value = scalar(outcome[key]);
    if (value !== undefined) lines.push(`${label}: ${value}`);
  }
  const state = unlocked ? "unlocked" : "locked";
  return { state, barText: `CryptHix: ${state}${degraded ? " (degraded)" : ""}`, degraded, lines };
}

/** The longest label a tree row shows; the whole line is the tooltip. */
const LABEL_CODE_POINTS = 140;
/** The longest line of one prompt, rule or log entry kept for a tooltip. */
const LINE_CODE_POINTS = 1200;

export interface PromptItem {
  /** Digits only, or undefined: only an item with an id gets Approve and Revoke. */
  id: string | undefined;
  /** The line cut for a row: what is asked first, the program's long details left for the tooltip. */
  label: string;
  /** The whole line, made safe, for the tooltip and for the person to read before answering. */
  text: string;
}
export interface PromptsModel {
  items: PromptItem[];
  notice: string;
}

export function promptsModel(outcome: Outcome): PromptsModel {
  if (outcome instanceof ProtocolError) return { items: [], notice: "" };
  const items = textLines(outcome["lines"]).map((line): PromptItem => {
    const match = /^([0-9]{1,18}): (.*)$/s.exec(line);
    const text = sanitize(line, LINE_CODE_POINTS);
    const details = text.lastIndexOf(" (program ");
    return { id: match?.[1], label: sanitize(details > 0 ? text.slice(0, details) : text, LABEL_CODE_POINTS), text };
  });
  return { items, notice: sanitize(outcome["notice"] ?? "") };
}

export interface FeedEntry {
  time: number;
  op: string;
  verdict: "allowed" | "denied";
  /** The file name of the program of the agent's tree that asked. */
  program: string;
  path: string;
}
export interface FeedModel {
  names: string[];
  entries: FeedEntry[];
}

export function feedModel(outcome: Outcome, names: boolean): FeedModel {
  if (outcome instanceof ProtocolError) return { names: [], entries: [] };
  const lines = textLines(outcome["lines"]);
  if (names) return { names: lines.map((line) => sanitize(line, 64)), entries: [] };
  const entries: FeedEntry[] = [];
  for (const line of lines) {
    const match = /^([0-9]{1,15}) (\S{1,16}) (allowed|denied) (\S{1,64}) (.*)$/s.exec(line);
    if (match) {
      entries.push({
        time: Number(match[1]),
        op: sanitize(match[2]),
        verdict: match[3] as FeedEntry["verdict"],
        program: sanitize(match[4], 64),
        path: sanitize(match[5]),
      });
    }
  }
  return { names: [], entries };
}

export interface BlockedEntry extends FeedEntry {
  agent: string;
}

/** The denied accesses of all agents, newest first. */
export function blockedModel(feeds: Array<{ agent: string; answer: Outcome }>): BlockedEntry[] {
  const out: BlockedEntry[] = [];
  for (const { agent, answer } of feeds) {
    for (const entry of feedModel(answer, false).entries) {
      if (entry.verdict === "denied") out.push({ ...entry, agent: sanitize(agent, 64) });
    }
  }
  return out.sort((a, b) => b.time - a.time);
}

export interface LogModel {
  summary: string;
  denials: string[];
}

export function logModel(outcome: Outcome): LogModel {
  if (outcome instanceof ProtocolError) return { summary: "", denials: [] };
  return {
    summary: sanitize(outcome["summary"] ?? ""),
    denials: textLines(outcome["lines"])
      .filter((line) => /\bdenials? of program\b/.test(line))
      .map((line) => sanitize(line)),
  };
}

export interface RuleItem {
  /** Digits: the number `crypthix revoke` takes. */
  index: string;
  text: string;
}
export interface RulesModel {
  items: RuleItem[];
}

/** The standing approvals: lines `<n>: <text>`; a line of any other shape is not offered for revoking. */
export function rulesModel(outcome: Outcome): RulesModel {
  if (outcome instanceof ProtocolError) return { items: [] };
  const items: RuleItem[] = [];
  for (const line of textLines(outcome["lines"])) {
    const match = /^([0-9]{1,9}): (.*)$/s.exec(line);
    if (match) items.push({ index: match[1] as string, text: sanitize(match[2], LINE_CODE_POINTS) });
  }
  return { items };
}

export interface IncidentItem {
  /** The incident's number: the entry of the log that opened it. */
  id: string;
  open: boolean;
  text: string;
}

export interface IncidentsModel {
  items: IncidentItem[];
}

/** The incident list: `<n>: open|closed at <time>, ...` one to a line; anything else is dropped. */
export function incidentsModel(outcome: Outcome): IncidentsModel {
  if (outcome instanceof ProtocolError) return { items: [] };
  const items: IncidentItem[] = [];
  for (const line of textLines(outcome["lines"])) {
    const match = /^([1-9][0-9]{0,14}): (open|closed at [0-9]{1,18})(.*)$/s.exec(line);
    if (match) items.push({ id: match[1] as string, open: match[2] === "open", text: sanitize(line, LINE_CODE_POINTS) });
  }
  return { items };
}

export interface IncidentView {
  /** Only a real `true` from the daemon makes an incident open, so no action is offered on a guess. */
  open: boolean;
  lines: string[];
}

/** One incident: the lines of its view (header, programs, actions, timeline), each made safe. */
export function incidentModel(outcome: Outcome): IncidentView {
  if (outcome instanceof ProtocolError) return { open: false, lines: [] };
  return {
    open: outcome["open"] === true,
    lines: textLines(outcome["text"]).map((line) => sanitize(line, LINE_CODE_POINTS)),
  };
}
