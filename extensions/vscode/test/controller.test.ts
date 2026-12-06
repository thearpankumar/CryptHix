import { strict as assert } from "node:assert";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { MAX_AGENTS, ProposalFiles, Refresher, rotateOutcome, type Ask } from "../src/controller";
import { ProtocolError } from "../src/protocol";

const STATUS = { unlocked: true, mode: "full", mode_why: "", vault: "v" };

function fake(prompts: () => string): { ask: Ask; calls: string[] } {
  const calls: string[] = [];
  const ask: Ask = async (method, params = {}) => {
    calls.push(params.agent === undefined ? method : `${method}:${params.agent}`);
    switch (method) {
      case "status":
        return STATUS;
      case "prompts":
        return { count: 1, shown: 1, notice: "", lines: prompts() };
      case "rules":
        return { count: 1, shown: 1, policy: "00", lines: "0: path for hash:ab\n" };
      case "agent_feed":
        return params.agent === undefined
          ? { count: 12, shown: 12, lines: Array.from({ length: 12 }, (_, i) => `a${i}`).join("\n") + "\n" }
          : { count: 1, shown: 1, lines: "1700000000 read denied cat .env\n" };
      case "incident_list":
        return { count: 1, lines: "41: open, opened 1 by a freeze, 5 anomalies, clean snapshot 3, program abababababab\n" };
      default:
        return { summary: "s", lines: "2 denials of program x on path y from 1 to 2\n" };
    }
  };
  return { ask, calls };
}

test("a refresh asks log only when told to, and at most eight agents' feeds", async () => {
  const { ask, calls } = fake(() => "");
  const refresher = new Refresher(ask);
  const first = await refresher.refresh(false);
  assert.ok(!calls.includes("log"));
  assert.equal(calls.filter((c) => c.startsWith("agent_feed:")).length, MAX_AGENTS);
  assert.deepEqual(first?.denials, []);
  const second = await refresher.refresh(true);
  assert.equal(calls.filter((c) => c === "log").length, 1);
  assert.equal(second?.denials.length, 1);
  assert.equal((await refresher.refresh(false))?.denials.length, 1, "the last log stays until the next one");
  assert.equal(second?.rules.items.length, 1);
});

test("a prompt is fresh once, and again after it went away", async () => {
  let lines = "7: program ab (x) wants to read /a (program /x ab, pid 1)\n";
  const refresher = new Refresher(fake(() => lines).ask);
  assert.deepEqual((await refresher.refresh(false))?.fresh.map((p) => p.id), ["7"]);
  assert.deepEqual((await refresher.refresh(false))?.fresh, []);
  lines = lines + "8: program cd (y) wants to write /b (program /y cd, pid 2)\nnot a prompt\n";
  assert.deepEqual((await refresher.refresh(false))?.fresh.map((p) => p.id), ["8"]);
  lines = "";
  assert.deepEqual((await refresher.refresh(false))?.fresh, []);
  lines = "7: program ab (x) wants to read /a (program /x ab, pid 1)\n";
  assert.deepEqual((await refresher.refresh(false))?.fresh.map((p) => p.id), ["7"]);
});

test("a daemon that is not running gives empty views and no calls beyond status", async () => {
  const calls: string[] = [];
  const refresher = new Refresher(async (method) => {
    calls.push(method);
    return new ProtocolError("not-running", "x");
  });
  const snap = await refresher.refresh(true);
  assert.equal(snap?.status.state, "not-running");
  assert.deepEqual(calls, ["status"]);
  assert.deepEqual(snap?.fresh, []);
});

test("a refresh that is running makes the next one return nothing", async () => {
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const refresher = new Refresher(async () => {
    await gate;
    return new ProtocolError("not-running", "x");
  });
  const first = refresher.refresh(false);
  assert.equal(await refresher.refresh(false), undefined);
  release();
  assert.ok(await first);
  assert.ok(await refresher.refresh(false));
});

test("a rotation that timed out is unknown, not failed", () => {
  assert.equal(rotateOutcome(new ProtocolError("timeout", "slow")).kind, "unknown");
  assert.match(rotateOutcome(new ProtocolError("timeout", "slow")).text, /may still be running/);
  assert.equal(rotateOutcome(new ProtocolError("daemon-error", "refused")).kind, "failed");
  assert.equal(rotateOutcome(new Error("x")).text, "Rotate failed.");
  const done = rotateOutcome({ epoch: 4, root: "\u001b9" });
  assert.equal(done.kind, "done");
  assert.equal(done.text, "Rotated: epoch 4, root ?9.");
});

test("a proposal is a new random file for the owner only, and the last one is removed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cx-prop-"));
  try {
    const files = new ProposalFiles(path.join(dir, "store"));
    const one = files.write("[[agent]]\n");
    assert.match(path.basename(one), /^agent-[0-9a-f]{32}\.toml$/);
    assert.equal(fs.statSync(one).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.dirname(one)).mode & 0o777, 0o700);
    const two = files.write("[[agent]]\nname = \"b\"\n");
    assert.notEqual(one, two);
    assert.ok(!fs.existsSync(one));
    assert.ok(fs.existsSync(two));
    files.remove();
    assert.ok(!fs.existsSync(two));
    files.remove();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a refresh asks the incident list once and a daemon that is not running asks nothing more", async () => {
  const { ask, calls } = fake(() => "");
  const snapshot = await new Refresher(ask).refresh(false);
  assert.equal(calls.filter((c) => c === "incident_list").length, 1);
  assert.deepEqual(snapshot?.incidents.items.map((i) => [i.id, i.open]), [["41", true]]);
  const down: string[] = [];
  const gone: Ask = async (method) => {
    down.push(method);
    return new ProtocolError("not-running", "x");
  };
  const stopped = await new Refresher(gone).refresh(false);
  assert.deepEqual(down, ["status"]);
  assert.deepEqual(stopped?.incidents.items, []);
});
