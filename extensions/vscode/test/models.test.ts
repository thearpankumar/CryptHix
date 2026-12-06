import { strict as assert } from "node:assert";
import { test } from "node:test";

import { blockedModel, feedModel, incidentModel, incidentsModel, logModel, promptsModel, rulesModel, statusModel } from "../src/models";
import { ProtocolError } from "../src/protocol";

const LOCKED = {
  unlocked: false,
  mode: "full",
  mode_why: "",
  keys_level: "secret",
  buffers_level: "locked",
  minimum_level: "secret",
  core_dumps: "off",
  bpf_lsm: true,
  served_by: "crypthixd",
  connections: 1,
};

test("a daemon that is not running is said plainly", () => {
  const model = statusModel(new ProtocolError("not-running", "x"));
  assert.equal(model.state, "not-running");
  assert.match(model.barText, /daemon not running/);
});

test("a locked vault is said plainly and the hardening mode is shown", () => {
  const model = statusModel(LOCKED);
  assert.equal(model.state, "locked");
  assert.match(model.barText, /locked/);
  assert.ok(model.lines.some((line) => line === "hardening: full"), model.lines.join("|"));
});

test("a degraded mode shows its reason as text and is flagged", () => {
  const model = statusModel({ ...LOCKED, mode: "degraded", mode_why: "no BPF LSM\u001b[2J" });
  assert.equal(model.degraded, true);
  assert.ok(model.lines.some((line) => line.startsWith("hardening: degraded") && line.includes("no BPF LSM?[2J")));
  assert.match(model.barText, /degraded/);
});

test("an unlocked vault shows its root and epoch", () => {
  const model = statusModel({ ...LOCKED, unlocked: true, vault: "v1", root: 12, epoch: 3, entries: 40 });
  assert.equal(model.state, "unlocked");
  assert.ok(model.lines.includes("root: 12"));
  assert.ok(model.lines.includes("epoch: 3"));
});

test("a refusal from the daemon is an error state with its text, not a crash", () => {
  const model = statusModel(new ProtocolError("daemon-error", "no vault for this user", "no_vault"));
  assert.equal(model.state, "error");
  assert.match(model.barText, /error/);
  assert.ok(model.lines.some((line) => line.includes("no vault for this user")));
});

test("daemon strings in the status are cut of control characters and length, and odd values are dropped", () => {
  const model = statusModel({ ...LOCKED, served_by: "a\nb" + "z".repeat(1000), connections: { x: 1 }, mode_why: ["x"] });
  for (const line of model.lines) assert.ok(!/[\u0000-\u001f]/.test(line) && line.length < 400, line);
});

test("prompts become items with an id a command may use, and other lines carry no id", () => {
  const model = promptsModel({
    count: 2,
    shown: 2,
    notice: "a notice",
    lines: "7: /usr/bin/x wants to read /a/b (program /usr/bin/x ab12, pid 5, tree a < b, 4 s ago)\nnot a prompt line\n",
  });
  assert.equal(model.items.length, 2);
  assert.equal(model.items[0]?.id, "7");
  assert.match(model.items[0]?.text ?? "", /wants to read/);
  assert.equal(model.items[1]?.id, undefined);
  assert.equal(model.notice, "a notice");
});

test("a prompt id that is not digits is not an id", () => {
  const model = promptsModel({ count: 1, shown: 1, notice: "", lines: "7;rm: x wants\n99999999999999999999: x\n" });
  assert.deepEqual(
    model.items.map((item) => item.id),
    [undefined, undefined],
  );
});

test("no prompts is an empty list", () => {
  assert.deepEqual(promptsModel({ count: 0, shown: 0, notice: "", lines: "" }).items, []);
  assert.deepEqual(promptsModel(new ProtocolError("not-running", "x")).items, []);
});

test("the agent names are a list and the per-agent feed splits into time, operation, verdict and path", () => {
  assert.deepEqual(feedModel({ count: 2, shown: 2, lines: "claude\nmybot\n" }, true).names, ["claude", "mybot"]);
  const model = feedModel({ count: 2, shown: 2, lines: "1700000000 read allowed cat src/a.rs\n1700000009 read denied vim /home/me/.env x\n" }, false);
  assert.equal(model.entries.length, 2);
  assert.deepEqual(model.entries[1], { time: 1700000009, op: "read", verdict: "denied", program: "vim", path: "/home/me/.env x" });
});

test("blocked access is the denied lines of every agent, newest first, with the agent named", () => {
  const model = blockedModel([
    { agent: "claude", answer: { count: 2, shown: 2, lines: "1700000000 read allowed cat a\n1700000005 read denied cat b\n" } },
    { agent: "mybot", answer: { count: 1, shown: 1, lines: "1700000009 write denied sh c\n" } },
  ]);
  assert.deepEqual(
    model.map((entry) => [entry.agent, entry.path]),
    [
      ["mybot", "c"],
      ["claude", "b"],
    ],
  );
});

test("the log keeps its summary and the denial lines", () => {
  const model = logModel({ summary: "root 12", lines: "root 12 committed\n3 denials of program x on path y from 1 to 2\n" });
  assert.equal(model.summary, "root 12");
  assert.deepEqual(model.denials, ["3 denials of program x on path y from 1 to 2"]);
});

test("an answer with the wrong types gives empty models and no crash", () => {
  assert.deepEqual(promptsModel({ lines: 5 } as never).items, []);
  assert.deepEqual(feedModel({ lines: null } as never, false).entries, []);
  assert.deepEqual(logModel({ lines: {} } as never).denials, []);
  assert.equal(statusModel({} as never).state, "locked");
});

test("a long prompt line has a short label that keeps the operation, and the whole line for the tooltip", () => {
  const long = "x".repeat(900);
  const line = `7: program ab12cd34 (…${"d/".repeat(20)}tool) wants to read /a/b (program /${long}/tool ab12cd34ab12cd34, pid 5, tree a < b, 4 s ago)`;
  const item = promptsModel({ count: 1, shown: 1, notice: "", lines: `${line}\n` }).items[0];
  assert.match(item?.label ?? "", /wants to read \/a\/b$/);
  assert.ok((item?.label.length ?? 999) <= 140);
  assert.ok((item?.text.length ?? 0) > 600, "the tooltip has the full program path");
});

test("standing approvals are numbered lines, and a line of another shape is not offered", () => {
  const model = rulesModel({ count: 2, shown: 2, policy: "00", lines: "0: path for hash:ab12\n1: path for hash:cd34 (reads only)\nno number\n7;rm: x\n" });
  assert.deepEqual(model.items, [
    { index: "0", text: "path for hash:ab12" },
    { index: "1", text: "path for hash:cd34 (reads only)" },
  ]);
  assert.deepEqual(rulesModel(new ProtocolError("not-running", "x")).items, []);
});

test("the incident list is read line by line with its number and whether it is open", () => {
  const lines =
    "41: open, opened 1700000100 by a freeze, 5 anomalies, clean snapshot 3, program abababababab\n" +
    "40: closed at 1700000300, opened 1700000000 by alerts, 6 anomalies, clean snapshot none, program cdcdcdcdcdcd\n" +
    "not an incident\n" +
    "x41: open\n" +
    "2 more not listed\n";
  const model = incidentsModel({ count: 2, lines });
  assert.deepEqual(
    model.items.map((i) => [i.id, i.open]),
    [
      ["41", true],
      ["40", false],
    ],
  );
  assert.match(model.items[0]!.text, /by a freeze/);
  assert.deepEqual(incidentsModel(new ProtocolError("io", "x")).items, []);
});

test("an incident line from the daemon is made safe before it is shown", () => {
  const model = incidentsModel({ lines: "7: open, \u001b[2J\u202egnp.exe by alerts\n" });
  assert.equal(model.items.length, 1);
  assert.ok(!/[\u0000-\u001f\u202e]/u.test(model.items[0]!.text), JSON.stringify(model.items[0]!.text));
});

test("an incident view gives its timeline lines and the program the actions are for", () => {
  const view = incidentModel({
    incident: 41,
    open: true,
    program: "ab".repeat(32),
    text: "41: open, opened 1 by a freeze\nprogram " + "ab".repeat(32) + "\nactions taken: none\nentry 40 at 1700000050: guard operation 22 x1\n",
  });
  assert.equal(view.open, true);
  assert.equal(view.lines.length, 4);
  assert.equal(incidentModel(new ProtocolError("io", "x")).lines.length, 0);
  assert.equal(incidentModel({ open: "yes", text: 5 }).open, false, "only a real true is open");
});
