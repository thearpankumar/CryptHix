import { strict as assert } from "node:assert";
import { test } from "node:test";

import { agentAddCommand, approveCommand, buildAgentSection, revokeCommand, rollbackCommand, sendToTerminal } from "../src/commands";

class FakeTerminal {
  sent: Array<[string, boolean | undefined]> = [];
  sendText(text: string, shouldExecute?: boolean): void {
    this.sent.push([text, shouldExecute]);
  }
}

test("an approve command is typed, with the number and the answer from a fixed list", () => {
  assert.equal(approveCommand("42", "once"), "crypthix approve 42 once");
  assert.equal(approveCommand("7", "always"), "crypthix approve 7 always");
  assert.equal(approveCommand("7", "deny"), "crypthix approve 7 deny");
});

test("a prompt number that is not digits, or an answer that is not listed, makes no command", () => {
  for (const id of ["", "x", "1 2", "1;rm -rf ~", "1\n", "-1", "0x1", "1".repeat(19), "$(id)", "1\u0000"]) {
    assert.throws(() => approveCommand(id, "once"), /prompt number/, JSON.stringify(id));
  }
  assert.throws(() => approveCommand("1", "yes" as never), /answer/);
});

test("a rollback is typed as a dry run first or as the real command, with an optional program hash", () => {
  assert.equal(rollbackCommand(true), "crypthix rollback --dry-run");
  assert.equal(rollbackCommand(false), "crypthix rollback");
  const hash = "ab".repeat(32);
  assert.equal(rollbackCommand(true, hash), `crypthix rollback --dry-run ${hash}`);
  assert.equal(rollbackCommand(false, hash.toUpperCase()), `crypthix rollback ${hash.toUpperCase()}`);
});

test("a program that is not 64 hex digits makes no rollback command and no option can ride along", () => {
  for (const program of ["", "abab", "x".repeat(64), `${"ab".repeat(32)} --whole`, `${"ab".repeat(32)};id`, `${"ab".repeat(31)}a\n`, "$(id)"]) {
    assert.throws(() => rollbackCommand(false, program), /program/, JSON.stringify(program));
  }
});

test("the terminal gets the text and is never told to run it", () => {
  const terminal = new FakeTerminal();
  sendToTerminal(terminal, approveCommand("5", "once"));
  assert.deepEqual(terminal.sent, [["crypthix approve 5 once", false]]);
});

test("text with a line break or any control character is not sent at all", () => {
  const terminal = new FakeTerminal();
  for (const text of ["a\n", "a\r", "a\u001b[2J", "a\u0000", "a\u007f", "a\u009b", "a\u2028b", "a\u200bb", "a\u202eb", "a\u061cb", "a\u2060b", "a\ufeffb", "a\u00adb"]) {
    assert.throws(() => sendToTerminal(terminal, text), /control/, JSON.stringify(text));
  }
  assert.equal(terminal.sent.length, 0);
});

test("the agent add command quotes the file and refuses a name that cannot be quoted safely", () => {
  assert.equal(agentAddCommand("/home/me/.config/x y/p.toml"), "crypthix agent add '/home/me/.config/x y/p.toml'");
  for (const file of ["", "relative.toml", "/a'b", "/a\nb", "/a\u0000b", "/" + "a".repeat(5000)]) {
    assert.throws(() => agentAddCommand(file), /file/, JSON.stringify(file));
  }
});

test("a profile section escapes every string and keeps to the fields of an [[agent]] table", () => {
  const text = buildAgentSection({
    name: "my-bot_1",
    matchAncestor: ["mybot"],
    matchScript: ["@me/bot"],
    matchEnv: ["BOT_HOME"],
    deny: ['docs/"x"\\y/**'],
    allow: ["src/**", "tab\there"],
  });
  assert.equal(
    text,
    '[[agent]]\nname = "my-bot_1"\nmatch_ancestor = ["mybot"]\nmatch_script = ["@me/bot"]\nmatch_env = ["BOT_HOME"]\ndeny = ["docs/\\"x\\"\\\\y/**"]\nallow = ["src/**", "tab\\there"]\n',
  );
});

test("empty lists are left out and a name is required", () => {
  assert.equal(buildAgentSection({ name: "a", matchAncestor: ["a"] }), '[[agent]]\nname = "a"\nmatch_ancestor = ["a"]\n');
  assert.throws(() => buildAgentSection({ name: "" }), /name/);
});

test("a bad name, an injected line, a control character or too many entries is refused", () => {
  for (const name of ["Upper", "-lead", "a b", 'a"\nb', "a".repeat(65), "x\u0000"]) {
    assert.throws(() => buildAgentSection({ name, matchAncestor: ["a"] }), /name/, JSON.stringify(name));
  }
  for (const bad of ["a\nb", "a\rb", "a\u0000b", "a\u001bb", "a\u007fb", "x".repeat(257), ""]) {
    assert.throws(() => buildAgentSection({ name: "ok", allow: [bad] }), /entry/, JSON.stringify(bad));
  }
  assert.throws(() => buildAgentSection({ name: "ok", allow: Array.from({ length: 17 }, () => "a") }), /entries/);
});

test("a revoke command takes digits only", () => {
  assert.equal(revokeCommand("3"), "crypthix revoke 3");
  for (const bad of ["", "x", "1 2", "1;id", "-1", "1\n", "1".repeat(19)]) {
    assert.throws(() => revokeCommand(bad), /approval number/, JSON.stringify(bad));
  }
});

test("a profile entry with a zero-width or direction character is refused", () => {
  for (const bad of ["a\u200bb", "a\u202eb", "a\u061cb", "a\u2060b", "a\ufeffb", "a\u00adb"]) {
    assert.throws(() => buildAgentSection({ name: "ok", allow: [bad] }), /entry/, JSON.stringify(bad));
  }
});
