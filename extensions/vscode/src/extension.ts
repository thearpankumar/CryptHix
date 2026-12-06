/**
 * The CryptHix extension: shows the daemon's state and helps the user type commands. It holds no
 * passphrase and sends no answer to a prompt: Approve, Revoke and a changed agent profile open a
 * terminal and type the `crypthix` command without pressing Enter (M-26), and so do the actions
 * of an incident (A15). The only thing it sends to the daemon besides reads is `rotate`, after a
 * confirmation.
 */
import * as vscode from "vscode";

import { type Answer, type IncidentAction, agentAddCommand, approveCommand, buildAgentSection, incidentCommand, revokeCommand, rollbackCommand, sendToTerminal } from "./commands";
import { ProposalFiles, ROTATE_TIMEOUT_MS, Refresher, rotateOutcome } from "./controller";
import { incidentModel } from "./models";
import { type Answer as ApiAnswer, ProtocolError, call } from "./protocol";
import { sanitize } from "./text";

const DEFAULT_SOCKET = "/run/crypthix/api.sock";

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

function plain(label: string, description?: string, tooltip?: string): vscode.TreeItem {
  const item = new vscode.TreeItem(sanitize(label), vscode.TreeItemCollapsibleState.None);
  if (description !== undefined) item.description = sanitize(description);
  item.tooltip = sanitize(tooltip ?? label, 1200);
  return item;
}

/**
 * The incidents of the log: each row opens to the lines of its view (programs by hash, the
 * actions the log shows and the timeline by entry number, never a path), read when it is opened.
 */
class Incidents implements vscode.TreeDataProvider<vscode.TreeItem> {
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
  async getChildren(element?: vscode.TreeItem): Promise<vscode.TreeItem[]> {
    if (element === undefined) return this.items;
    const id = typeof element.id === "string" ? element.id : "";
    if (!/^[1-9][0-9]{0,14}$/.test(id)) return [];
    const view = incidentModel(await ask("incident_show", { incident: id }));
    return view.lines.map((line) => plain(line));
  }
}

/** One action of an incident: the command is typed into a terminal and the user presses Enter and gives presence there. */
function incidentAction(item: vscode.TreeItem | undefined, action: IncidentAction, options: { dryRun?: boolean; wholeVault?: boolean } = {}): void {
  const id = typeof item?.id === "string" ? item.id : "";
  try {
    typeIntoTerminal(incidentCommand(action, id, options));
  } catch {
    void vscode.window.showErrorMessage("That entry is not an incident.");
  }
}

/** Typing into a terminal is off in an untrusted workspace: its settings and tasks could aim the command elsewhere (T-141). */
function typeIntoTerminal(command: string): void {
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showErrorMessage("CryptHix does not type commands in an untrusted workspace. Trust the workspace first.");
    return;
  }
  const terminal = vscode.window.createTerminal({ name: "CryptHix" });
  terminal.show();
  sendToTerminal(terminal, command);
  void vscode.window.showInformationMessage("Typed the command into the terminal. Check it and press Enter yourself: `crypthix` is looked up on your PATH.");
}

function answerPrompt(item: vscode.TreeItem | undefined, answer: Answer): void {
  const id = typeof item?.id === "string" ? item.id : "";
  try {
    typeIntoTerminal(approveCommand(id, answer));
  } catch {
    void vscode.window.showErrorMessage("That entry is not a prompt that can be answered.");
  }
}

function takeBack(item: vscode.TreeItem | undefined): void {
  const index = typeof item?.id === "string" ? item.id : "";
  try {
    typeIntoTerminal(revokeCommand(index));
  } catch {
    void vscode.window.showErrorMessage("That entry is not a standing approval that can be taken back.");
  }
}

/** The rollback after an attack: the dry run, or the real command that asks the user for presence in the terminal. */
function rollback(dryRun: boolean): void {
  typeIntoTerminal(rollbackCommand(dryRun));
}

async function editProfile(proposals: ProposalFiles): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showErrorMessage("CryptHix does not write a profile in an untrusted workspace. Trust the workspace first.");
    return;
  }
  const name = await vscode.window.showInputBox({ prompt: "Agent profile name (a-z, 0-9, _ and -)", ignoreFocusOut: true });
  if (name === undefined) return;
  const split = (text: string | undefined): string[] =>
    (text ?? "")
      .split(",")
      .map((part) => part.trim())
      .filter((part) => part.length > 0);
  const ancestor = await vscode.window.showInputBox({ prompt: "Program names that identify the agent (match_ancestor, comma separated)", ignoreFocusOut: true });
  if (ancestor === undefined) return;
  const script = await vscode.window.showInputBox({ prompt: "Script names that identify the agent (match_script, comma separated, may be empty)", ignoreFocusOut: true });
  if (script === undefined) return;
  const env = await vscode.window.showInputBox({ prompt: "Environment variable names that identify the agent (match_env, comma separated, may be empty)", ignoreFocusOut: true });
  if (env === undefined) return;
  const allow = await vscode.window.showInputBox({ prompt: "Paths the agent may read (allow, comma separated globs)", ignoreFocusOut: true });
  if (allow === undefined) return;
  const deny = await vscode.window.showInputBox({ prompt: "Paths the agent may not read (deny, comma separated globs)", ignoreFocusOut: true });
  if (deny === undefined) return;
  try {
    const section = buildAgentSection({ name, matchAncestor: split(ancestor), matchScript: split(script), matchEnv: split(env), allow: split(allow), deny: split(deny) });
    const file = proposals.write(section);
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
  const outcome = await call(socketPath(), "rotate", {}, { timeoutMs: ROTATE_TIMEOUT_MS }).catch((error: unknown) =>
    error instanceof Error ? error : new Error("rotate"),
  );
  const result = rotateOutcome(outcome);
  if (result.kind === "done") void vscode.window.showInformationMessage(result.text);
  else if (result.kind === "unknown") void vscode.window.showWarningMessage(result.text);
  else void vscode.window.showErrorMessage(result.text);
}

export function activate(context: vscode.ExtensionContext): void {
  const bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  bar.command = "crypthix.refresh";
  bar.show();
  const status = new Lines();
  const prompts = new Lines();
  const rules = new Lines();
  const blocked = new Lines();
  const incidents = new Incidents();
  const proposals = new ProposalFiles(context.globalStorageUri.fsPath);
  const refresher = new Refresher(ask);
  let timer: NodeJS.Timeout | undefined;
  let disposed = false;

  const refresh = async (withLog: boolean): Promise<void> => {
    const snap = await refresher.refresh(withLog);
    if (snap === undefined) return;
    const { state, degraded } = snap.status;
    bar.text = snap.status.barText;
    bar.backgroundColor = degraded || state !== "unlocked" ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
    status.set(snap.status.lines.map((line) => plain(line)));
    if (state === "not-running" || state === "error") {
      prompts.set([]);
      rules.set([]);
      incidents.set([]);
      blocked.set([plain(state === "not-running" ? "daemon not running" : "daemon error")]);
      return;
    }
    prompts.set([
      ...(snap.prompts.notice ? [plain(snap.prompts.notice)] : []),
      ...snap.prompts.items.map((entry) => {
        const item = plain(entry.label, undefined, entry.text);
        if (entry.id !== undefined) {
          item.id = entry.id;
          item.contextValue = "prompt";
        }
        return item;
      }),
    ]);
    rules.set(
      snap.rules.items.map((entry) => {
        const item = plain(entry.text);
        item.id = entry.index;
        item.contextValue = "rule";
        return item;
      }),
    );
    incidents.set(
      snap.incidents.items.map((entry) => {
        const item = new vscode.TreeItem(sanitize(entry.text), vscode.TreeItemCollapsibleState.Collapsed);
        item.id = entry.id;
        item.tooltip = sanitize(entry.text, 1200);
        item.contextValue = entry.open ? "incident-open" : "incident-closed";
        return item;
      }),
    );
    blocked.set([
      ...snap.blocked.map((row) => plain(`${row.agent}: ${row.program} ${row.op} ${row.path}`, new Date(row.time * 1000).toISOString())),
      ...snap.denials.map((line) => plain(line)),
    ]);
    if (snap.fresh.length > 0) {
      void vscode.window.showWarningMessage(
        `CryptHix: ${snap.fresh.length} program${snap.fresh.length === 1 ? " is" : "s are"} waiting for an answer. Open the prompts view and read each one before you answer it.`,
      );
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
    vscode.window.registerTreeDataProvider("crypthix.rules", rules),
    vscode.window.registerTreeDataProvider("crypthix.blocked", blocked),
    vscode.window.registerTreeDataProvider("crypthix.incidents", incidents),
    vscode.commands.registerCommand("crypthix.refresh", () => refresh(true)),
    vscode.commands.registerCommand("crypthix.approveOnce", (item?: vscode.TreeItem) => answerPrompt(item, "once")),
    vscode.commands.registerCommand("crypthix.approveAlways", (item?: vscode.TreeItem) => answerPrompt(item, "always")),
    vscode.commands.registerCommand("crypthix.revoke", (item?: vscode.TreeItem) => answerPrompt(item, "deny")),
    vscode.commands.registerCommand("crypthix.takeBack", (item?: vscode.TreeItem) => takeBack(item)),
    vscode.commands.registerCommand("crypthix.editProfile", () => editProfile(proposals)),
    vscode.commands.registerCommand("crypthix.rotateNow", () => rotateNow()),
    vscode.commands.registerCommand("crypthix.rollbackPreview", () => rollback(true)),
    vscode.commands.registerCommand("crypthix.rollback", () => rollback(false)),
    vscode.commands.registerCommand("crypthix.incidentRollbackPreview", (item?: vscode.TreeItem) => incidentAction(item, "rollback", { dryRun: true })),
    vscode.commands.registerCommand("crypthix.incidentRollback", (item?: vscode.TreeItem) => incidentAction(item, "rollback")),
    vscode.commands.registerCommand("crypthix.incidentRotate", (item?: vscode.TreeItem) => incidentAction(item, "rotate")),
    vscode.commands.registerCommand("crypthix.incidentRevoke", (item?: vscode.TreeItem) => incidentAction(item, "revoke")),
    vscode.commands.registerCommand("crypthix.incidentUnfreeze", (item?: vscode.TreeItem) => incidentAction(item, "unfreeze")),
    vscode.commands.registerCommand("crypthix.incidentUnfreezeVault", (item?: vscode.TreeItem) => incidentAction(item, "unfreeze", { wholeVault: true })),
    vscode.commands.registerCommand("crypthix.incidentClose", (item?: vscode.TreeItem) => incidentAction(item, "close")),
    {
      dispose: () => {
        disposed = true;
        if (timer) clearTimeout(timer);
        proposals.remove();
      },
    },
  );
  void refresh(true).finally(loop);
}

export function deactivate(): void {}
