/**
 * What the extension does that needs no editor: one refresh of every view, the prompts that are
 * new since the last one, the words for the outcome of a rotation and the proposal file. Nothing
 * here imports `vscode`, so the tests and the benchmark run the real code with a fake daemon.
 */
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import {
  type BlockedEntry,
  type IncidentsModel,
  type PromptItem,
  type PromptsModel,
  type RulesModel,
  type StatusModel,
  blockedModel,
  feedModel,
  incidentsModel,
  logModel,
  promptsModel,
  rulesModel,
  statusModel,
} from "./models";
import { type Answer, type Method, type Params, ProtocolError } from "./protocol";
import { sanitize } from "./text";

/** Per-agent feeds read in one round: a bound on the calls made each refresh. */
export const MAX_AGENTS = 8;
/** `rotate` writes a new epoch of a big vault; the extension waits this long (R-33). */
export const ROTATE_TIMEOUT_MS = 120_000;

export type Ask = (method: Method, params?: Params) => Promise<Answer | ProtocolError>;

export interface Snapshot {
  status: StatusModel;
  prompts: PromptsModel;
  rules: RulesModel;
  incidents: IncidentsModel;
  blocked: BlockedEntry[];
  denials: string[];
  /** The prompts that were not in the last snapshot: the user is told about these. */
  fresh: PromptItem[];
}

/** Reads the daemon for every view. One refresh at a time; the policy log only when `withLog` (R-33). */
export class Refresher {
  private busy = false;
  private seen = new Set<string>();
  private denials: string[] = [];

  constructor(private readonly ask: Ask) {}

  /** Undefined when a refresh is already running. */
  async refresh(withLog: boolean): Promise<Snapshot | undefined> {
    if (this.busy) return undefined;
    this.busy = true;
    try {
      const status = statusModel(await this.ask("status"));
      const down = status.state === "not-running" || status.state === "error";
      if (down) {
        this.seen = new Set();
        return { status, prompts: { items: [], notice: "" }, rules: { items: [] }, incidents: { items: [] }, blocked: [], denials: [], fresh: [] };
      }
      const prompts = promptsModel(await this.ask("prompts"));
      const rules = rulesModel(await this.ask("rules"));
      const incidents = incidentsModel(await this.ask("incident_list"));
      const names = feedModel(await this.ask("agent_feed"), true).names.slice(0, MAX_AGENTS);
      const feeds: Array<{ agent: string; answer: Answer | ProtocolError }> = [];
      for (const agent of names) feeds.push({ agent, answer: await this.ask("agent_feed", { agent }) });
      // `log` walks the whole chain: it is asked when the user opens or refreshes, not on a timer.
      if (withLog) this.denials = logModel(await this.ask("log")).denials;
      const ids = prompts.items.flatMap((item) => (item.id === undefined ? [] : [item.id]));
      const fresh = prompts.items.filter((item) => item.id !== undefined && !this.seen.has(item.id));
      this.seen = new Set(ids);
      return { status, prompts, rules, incidents, blocked: blockedModel(feeds), denials: this.denials, fresh };
    } finally {
      this.busy = false;
    }
  }
}

export interface RotateOutcome {
  kind: "done" | "failed" | "unknown";
  text: string;
}

/**
 * Words for what `rotate` returned. A deadline is not a failure: the daemon may still be
 * writing the epoch, so the text says it is unknown (T-141).
 */
export function rotateOutcome(outcome: Answer | Error): RotateOutcome {
  if (outcome instanceof ProtocolError) {
    if (outcome.kind === "timeout") {
      return { kind: "unknown", text: "Rotate may still be running or may have finished: the daemon did not answer in time. Check the status before you rotate again." };
    }
    return { kind: "failed", text: `Rotate failed: ${outcome.message}` };
  }
  if (outcome instanceof Error) return { kind: "failed", text: "Rotate failed." };
  return { kind: "done", text: `Rotated: epoch ${sanitize(outcome["epoch"] ?? "?")}, root ${sanitize(outcome["root"] ?? "?")}.` };
}

/** The proposal files the profile editor writes: a random name, created new, read by the owner only, one at a time. */
export class ProposalFiles {
  private last: string | undefined;

  constructor(private readonly dir: string) {}

  /** Writes `section`, removes the file of the last call and returns the new path. */
  write(section: string): string {
    this.remove();
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const file = path.join(this.dir, `agent-${crypto.randomBytes(16).toString("hex")}.toml`);
    fs.writeFileSync(file, section, { mode: 0o600, flag: "wx" });
    this.last = file;
    return file;
  }

  remove(): void {
    if (this.last !== undefined) fs.rmSync(this.last, { force: true });
    this.last = undefined;
  }
}
