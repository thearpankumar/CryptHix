import { strict as assert } from "node:assert";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

const SRC = path.join(__dirname, "..", "..", "src");
const files = fs.readdirSync(SRC).filter((name) => name.endsWith(".ts"));
const read = (name: string): string => fs.readFileSync(path.join(SRC, name), "utf8");

test("the extension has no webview, no eval, no process, no network and no telemetry", () => {
  const banned = [
    "createWebviewPanel", "registerWebview", "innerHTML", "eval(", "new Function", "child_process", "node:http", "node:https",
    "fetch(", "XMLHttpRequest", "node:vm", "worker_threads", "telemetry", "node:dgram", "node:dns",
  ];
  for (const name of files) {
    for (const word of banned) assert.ok(!read(name).includes(word), `${name} has ${word}`);
  }
});

test("a terminal is written to only through sendToTerminal, which passes false", () => {
  for (const name of files.filter((f) => f !== "commands.ts")) {
    assert.ok(!read(name).includes("sendText("), `${name} calls sendText itself`);
  }
  assert.match(read("commands.ts"), /terminal\.sendText\(text, false\)/);
});

test("the socket is reached only from the protocol module, which names no answering method", () => {
  for (const name of files.filter((f) => f !== "protocol.ts")) {
    assert.ok(!read(name).includes("createConnection"), `${name} opens a socket`);
  }
  const protocol = read("protocol.ts");
  const list = /const METHODS: readonly string\[\] = \[([^\]]*)\]/.exec(protocol)?.[1] ?? "";
  assert.equal(list.replaceAll('"', "").replaceAll(" ", ""), "status,log,prompts,agent_feed,mount_status,rules,rotate,incident_list,incident_show");
  for (const word of ["approve", "review", "agent_add", "unlock", "revoke", "incident_close", "rollback"]) {
    assert.ok(!new RegExp(`"${word}"`).test(protocol.replace(/\/\*[\s\S]*?\*\//g, "")), `protocol.ts names ${word}`);
  }
});

test("the extension never asks for or keeps a passphrase", () => {
  for (const name of files) {
    assert.ok(!/passphrase|password/i.test(read(name).replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")), `${name} mentions a passphrase`);
  }
});

const manifest = JSON.parse(fs.readFileSync(path.join(SRC, "..", "package.json"), "utf8")) as {
  contributes: { commands: Array<{ command: string; enablement?: string }>; menus: Record<string, Array<{ command: string; when?: string }>> };
};

test("every command in package.json is registered and every registered command is in package.json", () => {
  const declared = manifest.contributes.commands.map((c) => c.command).sort();
  const registered = [...read("extension.ts").matchAll(/registerCommand\("([^"]+)"/g)].map((m) => m[1] as string).sort();
  assert.deepEqual(registered, declared);
});

test("every command that types into a terminal or writes a profile is off in an untrusted workspace", () => {
  const typing = ["crypthix.approveOnce", "crypthix.approveAlways", "crypthix.revoke", "crypthix.takeBack", "crypthix.editProfile", "crypthix.rollbackPreview", "crypthix.rollback", "crypthix.incidentRollbackPreview", "crypthix.incidentRollback", "crypthix.incidentRotate", "crypthix.incidentRevoke", "crypthix.incidentUnfreeze", "crypthix.incidentClose"];
  for (const command of manifest.contributes.commands.filter((c) => typing.includes(c.command))) {
    assert.equal(command.enablement, "isWorkspaceTrusted", command.command);
  }
  for (const entry of [...(manifest.contributes.menus["view/item/context"] ?? []), ...(manifest.contributes.menus["view/title"] ?? [])]) {
    if (typing.includes(entry.command)) assert.match(entry.when ?? "", /isWorkspaceTrusted/, entry.command);
  }
  const extension = read("extension.ts");
  assert.match(extension, /if \(!vscode\.workspace\.isTrusted\)[\s\S]*?sendToTerminal/);
  assert.equal([...extension.matchAll(/vscode\.workspace\.isTrusted/g)].length, 2, "the terminal and the profile editor");
});

test("the extension sends only the one write, rotate, and only after a confirmation", () => {
  const extension = read("extension.ts");
  assert.equal([...extension.matchAll(/call\(socketPath\(\), "([a-z_]+)"/g)].map((m) => m[1]).join(","), "rotate");
  assert.match(extension, /modal: true/);
});

test("a prompt answer and a revoke are typed only through the checked command builders", () => {
  const extension = read("extension.ts");
  assert.match(extension, /typeIntoTerminal\(approveCommand\(id, answer\)\)/);
  assert.match(extension, /typeIntoTerminal\(revokeCommand\(index\)\)/);
  assert.match(extension, /typeIntoTerminal\(agentAddCommand\(file\)\)/);
  assert.match(extension, /typeIntoTerminal\(rollbackCommand\(dryRun\)\)/);
  assert.match(extension, /typeIntoTerminal\(incidentCommand\(action, id, options\)\)/);
  assert.equal([...extension.matchAll(/typeIntoTerminal\(/g)].length, 6, "the definition and the five uses");
});

test("the rollback buttons only type: the dry run first, and the real one is the command line asking for presence", () => {
  const extension = read("extension.ts");
  assert.match(extension, /registerCommand\("crypthix\.rollbackPreview", \(\) => rollback\(true\)\)/);
  assert.match(extension, /registerCommand\("crypthix\.rollback", \(\) => rollback\(false\)\)/);
  assert.ok(!/call\(socketPath\(\), "rollback"/.test(extension), "no rollback request from the extension");
});

test("the incident actions only type, and each is offered on an open incident alone", () => {
  const extension = read("extension.ts");
  for (const name of ["incidentRollbackPreview", "incidentRollback", "incidentRotate", "incidentRevoke", "incidentUnfreeze", "incidentUnfreezeVault", "incidentClose"]) {
    assert.match(extension, new RegExp(`registerCommand\\("crypthix\\.${name}", \\(item\\?: vscode\\.TreeItem\\) => incidentAction\\(item, "`), name);
    const entry = manifest.contributes.menus["view/item/context"]?.find((m) => m.command === `crypthix.${name}`);
    assert.match(entry?.when ?? "", /viewItem == incident-open/, name);
    assert.match(entry?.when ?? "", /isWorkspaceTrusted/, name);
  }
  assert.ok(!/call\(socketPath\(\), "incident/.test(extension), "no incident request is sent from a button");
  assert.equal([...extension.matchAll(/ask\("(incident_[a-z]+)"/g)].map((m) => m[1]).join(","), "incident_show", "the view reads one incident");
});
