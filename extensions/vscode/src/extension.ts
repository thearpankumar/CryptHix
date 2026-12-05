/**
 * The CryptHix extension: shows the daemon's state and helps the user type commands. It holds no
 * passphrase and sends no answer to a prompt: Approve, Revoke and a changed agent profile open a
 * terminal and type the `crypthix` command without pressing Enter (M-26). The only thing it
 * sends to the daemon besides reads is `rotate`, after a confirmation.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import * as vscode from "vscode";

import { type Answer, agentAddCommand, approveCommand, buildAgentSection, sendToTerminal } from "./commands";
import { type BlockedEntry, blockedModel, feedModel, logModel, promptsModel, statusModel } from "./models";
import { type Answer as ApiAnswer, ProtocolError, call } from "./protocol";
import { sanitize } from "./text";

const DEFAULT_SOCKET = "/run/crypthix/api.sock";
/** Per-agent feeds read in one round: a bound on the calls made each poll. */
const MAX_AGENTS = 8;
/** `log` walks the whole chain, so it is asked rarely (R-33). */
const LOG_EVERY_MS = 60_000;

function socketPath(): string {
  return vscode.workspace.getConfiguration("crypthix").get<string>("socketPath") || DEFAULT_SOCKET;
}

async function ask(method: Parameters<typeof call>[1], params: Parameters<typeof call>[2] = {}): Promise<ApiAnswer | ProtocolError> {
  try {
    return await call(socketPath(), method, params);
  } catch (error) {
    return error instanceof ProtocolError ? error : new ProtocolError("io", "unexpected failure");
  }
}

class Lines implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;
  items: vscode.TreeItem[] = [];
  set(items: vscode.TreeItem[]): void {
    this.items = items;
    this.changed.fire();
  }
  getTreeItem(item: vscode.TreeItem): vscode.TreeItem {
    return item;
  }
  getChildren(): vscode.TreeItem[] {
    return this.items;
  }
}

function plain(label: string, description?: string): vscode.TreeItem {
  const item = new vscode.TreeItem(sanitize(label), vscode.TreeItemCollapsibleState.None);
  if (description !== undefined) item.description = sanitize(description);
  item.tooltip = item.label as string;
  return item;
}

function typeIntoTerminal(command: string): void {
  const terminal = vscode.window.createTerminal({ name: "CryptHix" });
  terminal.show();
  sendToTerminal(terminal, command);
  void vscode.window.showInformationMessage("Typed the command into the terminal. Check it, then press Enter yourself.");
}

function answerPrompt(item: vscode.TreeItem | undefined, answer: Answer): void {
  const id = typeof item?.id === "string" ? item.id : "";
  try {
    typeIntoTerminal(approveCommand(id, answer));
  } catch {
    void vscode.window.showErrorMessage("That entry is not a prompt that can be answered.");
  }
}

async function editProfile(context: vscode.ExtensionContext): Promise<void> {
  const name = await vscode.window.showInputBox({ prompt: "Agent profile name (a-z, 0-9, _ and -)", ignoreFocusOut: true });
  if (name === undefined) return;
  const split = (text: string | undefined): string[] =>
    (text ?? "")
      .split(",")
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
  const ancestor = await vscode.window.showInputBox({ prompt: "Program names that identify the agent (match_ancestor, comma separated)", ignoreFocusOut: true });
  if (ancestor === undefined) return;
  const allow = await vscode.window.showInputBox({ prompt: "Paths the agent may read (allow, comma separated globs)", ignoreFocusOut: true });
  if (allow === undefined) return;
  const deny = await vscode.window.showInputBox({ prompt: "Paths the agent may not read (deny, comma separated globs)", ignoreFocusOut: true });
  if (deny === undefined) return;
  try {
    const section = buildAgentSection({ name, matchAncestor: split(ancestor), allow: split(allow), deny: split(deny) });
    const dir = context.globalStorageUri.fsPath;
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = path.join(dir, `agent-${Date.now()}.toml`);
    fs.writeFileSync(file, section, { mode: 0o600, flag: "wx" });
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(file), { preview: true });
    typeIntoTerminal(agentAddCommand(file));
  } catch (error) {
    void vscode.window.showErrorMessage(`Not a profile that can be proposed: ${sanitize(error instanceof Error ? error.message : "error")}`);
  }
}

async function rotateNow(): Promise<void> {
  const sure = await vscode.window.showWarningMessage(
    "Rotate the vault's keys now? This writes a new epoch.",
    { modal: true },
    "Rotate now",
  );
  if (sure !== "Rotate now") return;
  const outcome = await call(socketPath(), "rotate", {}, { timeoutMs: 120_000 }).catch((error: unknown) => error);
  if (outcome instanceof ProtocolError) {
    void vscode.window.showErrorMessage(`Rotate failed: ${outcome.message}`);
  } else if (outcome instanceof Error) {
    void vscode.window.showErrorMessage("Rotate failed.");
  } else {
    const result = outcome as ApiAnswer;
    void vscode.window.showInformationMessage(`Rotated: epoch ${sanitize(result["epoch"] ?? "?")}, root ${sanitize(result["root"] ?? "?")}.`);
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  bar.command = "crypthix.refresh";
  bar.show();
  const status = new Lines();
  const prompts = new Lines();
  const blocked = new Lines();
  let lastLog = 0;
  let denials: string[] = [];
  let timer: NodeJS.Timeout | undefined;
  let busy = false;
  let disposed = false;

  const refresh = async (withLog: boolean): Promise<void> => {
    if (busy) return;
    busy = true;
    try {
      const model = statusModel(await ask("status"));
      bar.text = model.barText;
      bar.backgroundColor = model.degraded || model.state !== "unlocked" ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
      status.set(model.lines.map((line) => plain(line)));
      if (model.state === "not-running" || model.state === "error") {
        prompts.set([]);
        blocked.set([plain(model.state === "not-running" ? "daemon not running" : "daemon error")]);
        return;
      }
      const pending = promptsModel(await ask("prompts"));
      prompts.set([
        ...(pending.notice ? [plain(pending.notice)] : []),
        ...pending.items.map((entry) => {
          const item = plain(entry.text);
          if (entry.id !== undefined) {
            item.id = entry.id;
            item.contextValue = "prompt";
          }
          return item;
        }),
      ]);
      const names = feedModel(await ask("agent_feed"), true).names.slice(0, MAX_AGENTS);
      const feeds: Array<{ agent: string; answer: ApiAnswer | ProtocolError }> = [];
      for (const agent of names) feeds.push({ agent, answer: await ask("agent_feed", { agent }) });
      if (withLog || Date.now() - lastLog > LOG_EVERY_MS) {
        lastLog = Date.now();
        denials = logModel(await ask("log")).denials;
      }
      const rows: BlockedEntry[] = blockedModel(feeds);
      blocked.set([
        ...rows.map((row) => plain(`${row.agent}: ${row.op} ${row.path}`, new Date(row.time * 1000).toISOString())),
        ...denials.map((line) => plain(line)),
      ]);
    } finally {
      busy = false;
    }
  };

  const loop = (): void => {
    const seconds = Math.max(2, vscode.workspace.getConfiguration("crypthix").get<number>("pollSeconds") ?? 5);
    timer = setTimeout(() => {
      void (vscode.window.state.focused ? refresh(false) : Promise.resolve()).finally(() => {
        if (!disposed) loop();
      });
    }, seconds * 1000);
  };

  context.subscriptions.push(
    bar,
    vscode.window.registerTreeDataProvider("crypthix.status", status),
    vscode.window.registerTreeDataProvider("crypthix.prompts", prompts),
    vscode.window.registerTreeDataProvider("crypthix.blocked", blocked),
    vscode.commands.registerCommand("crypthix.refresh", () => refresh(true)),
    vscode.commands.registerCommand("crypthix.approveOnce", (item?: vscode.TreeItem) => answerPrompt(item, "once")),
    vscode.commands.registerCommand("crypthix.approveAlways", (item?: vscode.TreeItem) => answerPrompt(item, "always")),
    vscode.commands.registerCommand("crypthix.revoke", (item?: vscode.TreeItem) => answerPrompt(item, "deny")),
    vscode.commands.registerCommand("crypthix.editProfile", () => editProfile(context)),
    vscode.commands.registerCommand("crypthix.rotateNow", () => rotateNow()),
    { dispose: () => { disposed = true; if (timer) clearTimeout(timer); } },
  );
  void refresh(true).finally(loop);
}

export function deactivate(): void {}
