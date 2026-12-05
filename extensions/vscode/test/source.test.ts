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
  assert.equal(list.replaceAll('"', "").replaceAll(" ", ""), "status,log,prompts,agent_feed,mount_status,rotate");
  for (const word of ["approve", "review", "agent_add", "unlock"]) {
    assert.ok(!new RegExp(`"${word}"`).test(protocol.replace(/\/\*[\s\S]*?\*\//g, "")), `protocol.ts names ${word}`);
  }
});

test("the extension never asks for or keeps a passphrase", () => {
  for (const name of files) {
    assert.ok(!/passphrase|password/i.test(read(name).replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")), `${name} mentions a passphrase`);
  }
});
